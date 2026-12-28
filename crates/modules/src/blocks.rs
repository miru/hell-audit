//! 自動で遮断したもの。カーネルのログに残ったパケットと、nftables の集合に今入っている数。
//!
//! ufw、firewalld、自分で書いた nftables の規則は、どれもカーネルのログに `接頭辞 IN=… SRC=…` の形で
//! 残る。接頭辞ごとに数えるので、道具ごとの対応は要らない。記録しない規則が落とした分は入らない。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use hell_audit_core::tools::{journal, list, top};

pub struct Blocks;

static MANIFEST: Manifest = Manifest {
    id: "blocks",
    version: 2,
    title: "自動で遮断した通信 (24 時間) と、遮断中の数",
    commands: &["journalctl", "nft"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// 接頭辞の種類の上限。超えた分は `(そのほか)` にまとめる
const MAX_GROUPS: usize = 40;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub groups: Vec<Group>,
    /// nftables の名前のある集合 (`inet portscan ban4`) と、入っている数。nft が無ければ無し
    pub sets: Option<BTreeMap<String, usize>>,
    /// そのうち、1 つのアドレスでなく範囲 (`/24` など) の要素の数。範囲の無い集合は入れない
    #[serde(default)]
    pub ranges: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    /// ログの接頭辞 (`[UFW BLOCK]` など)
    pub prefix: String,
    pub direction: Direction,
    pub count: u32,
    /// 多い相手。入る向きと通り抜けは送信元、出る向きは宛先
    pub peers: BTreeMap<String, u32>,
    /// 多い宛先のポート (`tcp/22`)
    pub ports: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
    Forward,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 無いか空なら知らせる集合 (`inet geoblock v4` など)
    required_sets: BTreeSet<String>,
    /// このサーバーから出る通信を止めた記録のうち、知らせない接頭辞。
    /// ufw は、終わった接続の残りのパケットもこの形で残す
    ignore_outbound: BTreeSet<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            required_sets: BTreeSet::new(),
            ignore_outbound: BTreeSet::from(["[UFW BLOCK]".to_owned()]),
        }
    }
}

impl Module for Blocks {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("journalctl") && host.exists("/run/systemd/system") {
            Availability::Ready
        } else {
            Availability::Missing("systemd で動いていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // `-k` は今の起動の分だけになるので使わない
        let mut raw = RawOutput::new().with(
            "kernel",
            // kernel も同じものを読む
            host.run(journal().arg("_TRANSPORT=kernel").shared())?
                .stdout,
        );
        if host.has_command("nft") {
            let sets = CommandSpec::new("nft")
                .args(["-j", "list", "sets"])
                .max_output(128 * 1024 * 1024);
            raw = raw.with("sets", host.run(sets)?.stdout);
        }
        Ok(raw)
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        #[derive(Default)]
        struct Counts {
            count: u32,
            peers: HashMap<String, u32>,
            ports: HashMap<String, u32>,
        }
        let mut groups: BTreeMap<(String, Direction), Counts> = BTreeMap::new();
        for packet in raw.require("kernel")?.lines().filter_map(parse_packet) {
            let mut key = (packet.prefix, packet.direction);
            if !groups.contains_key(&key) && groups.len() >= MAX_GROUPS {
                key.0 = "(そのほか)".into();
            }
            let group = groups.entry(key).or_default();
            group.count += 1;
            *group.peers.entry(packet.peer.to_string()).or_default() += 1;
            *group.ports.entry(packet.port).or_default() += 1;
        }
        let groups: Vec<Group> = groups
            .into_iter()
            .map(|((prefix, direction), c)| Group {
                prefix,
                direction,
                count: c.count,
                peers: top(c.peers, 10),
                ports: top(c.ports, 10),
            })
            .collect();
        let parsed = raw.get("sets").map(parse_sets).transpose()?;
        let (sets, ranges) = match parsed {
            Some((sets, ranges)) => (Some(sets), ranges),
            None => (None, BTreeMap::new()),
        };
        let inbound = groups.iter().filter(|g| g.direction != Direction::Out);
        let blocked: u32 = inbound.map(|g| g.count).sum();
        let outbound = groups.iter().filter(|g| g.direction == Direction::Out);
        let outbound: u32 = outbound.map(|g| g.count).sum();
        Ok(Facts::new(&Data {
            groups,
            sets,
            ranges,
        })?
        .metric("blocked_packets", Some(blocked))
        .metric("blocked_outbound_packets", Some(outbound)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = Vec::new();
        for g in &data.groups {
            let ports = list(&g.ports, 5);
            let peers = list(&g.peers, 5);
            if g.direction != Direction::Out {
                let message = format!(
                    "{} が {} 個のパケットを止めた。送信元は {peers}、ポートは {ports}",
                    g.prefix, g.count
                );
                out.push(Finding::new(
                    Severity::Info,
                    "blocked_traffic",
                    &g.prefix,
                    message,
                ));
            } else if !policy.ignore_outbound.contains(&g.prefix) {
                let message = format!(
                    "このサーバーから、止めている相手への通信があった: {} {} 個。宛先は {peers}、ポートは {ports}",
                    g.prefix, g.count
                );
                out.push(Finding::new(
                    Severity::Critical,
                    "outbound_blocked",
                    &g.prefix,
                    message,
                ));
            }
        }
        for name in &policy.required_sets {
            match data.sets.as_ref().and_then(|s| s.get(name)) {
                None => {
                    let message = format!("nftables の集合 {name} が無い");
                    out.push(Finding::new(
                        Severity::Critical,
                        "block_set_missing",
                        name,
                        message,
                    ));
                }
                Some(0) => {
                    let message = format!("nftables の集合 {name} が空");
                    out.push(Finding::new(
                        Severity::Warning,
                        "block_set_empty",
                        name,
                        message,
                    ));
                }
                Some(_) => {}
            }
        }
        // 名前が allow で始まる集合は、遮断しない相手の一覧とみなし、空でも数を出す
        let is_allow = |name: &str| {
            name.rsplit(' ')
                .next()
                .is_some_and(|n| n.starts_with("allow"))
        };
        let describe = |(name, n): (&String, &usize)| match data.ranges.get(name) {
            Some(r) => format!("{name} ({n}、うち範囲 {r})"),
            None => format!("{name} ({n})"),
        };
        let sets = data.sets.iter().flatten();
        let filled: Vec<String> = sets
            .clone()
            .filter(|(name, n)| **n > 0 && !is_allow(name))
            .map(describe)
            .collect();
        if !filled.is_empty() {
            let mut message = format!("nftables の集合に入っている数: {}", filled.join("、"));
            let allowed: Vec<String> = sets
                .filter(|(name, _)| is_allow(name))
                .map(describe)
                .collect();
            if !allowed.is_empty() {
                message += &format!("。許可の集合: {}", allowed.join("、"));
            }
            out.push(Finding::new(Severity::Info, "block_sets", "", message));
        }
        Ok(out)
    }
}

struct Packet {
    prefix: String,
    direction: Direction,
    peer: IpAddr,
    port: String,
}

/// `[UFW BLOCK] IN=eth0 OUT= MAC=… SRC=… DST=… LEN=40 … PROTO=TCP SPT=1 DPT=22 …`
fn parse_packet(line: &str) -> Option<Packet> {
    let at = line.find("IN=")?;
    let (prefix, rest) = line.split_at(at);
    // 通したものと、調べるための記録
    if prefix.starts_with("[UFW ALLOW") || prefix.starts_with("[UFW AUDIT") {
        return None;
    }
    let field = |name: &str| {
        rest.split(' ')
            .find_map(|w| w.strip_prefix(name)?.strip_prefix('='))
    };
    let direction = match (field("IN")?, field("OUT")?) {
        ("", "") => return None,
        ("", _) => Direction::Out,
        (_, "") => Direction::In,
        _ => Direction::Forward,
    };
    let peer = field(if direction == Direction::Out {
        "DST"
    } else {
        "SRC"
    })?;
    let proto = clean(&field("PROTO")?.to_ascii_lowercase(), 12);
    let port = match field("DPT").and_then(|p| p.parse::<u16>().ok()) {
        Some(port) => format!("{proto}/{port}"),
        None => proto,
    };
    let prefix = clean(prefix.trim_end_matches([' ', ':']), 60);
    Some(Packet {
        prefix: if prefix.is_empty() {
            "(接頭辞なし)".into()
        } else {
            prefix
        },
        direction,
        peer: peer.parse().ok()?,
        port,
    })
}

/// 名前ごとの数
type Counts = BTreeMap<String, usize>;

/// `nft -j list sets` の、集合の名前と要素の数と、そのうちの範囲の数。要素のアドレスは残さない
fn parse_sets(text: &str) -> Result<(Counts, Counts), ModuleError> {
    let doc: Value = serde_json::from_str(text)?;
    let items = doc
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| ModuleError::Parse("nft の出力".into()))?;
    let mut sets = BTreeMap::new();
    let mut ranges = BTreeMap::new();
    for set in items.iter().filter_map(|item| item.get("set")) {
        let (name, count, range) = {
            let text = |key| set.get(key).and_then(Value::as_str);
            let (Some(family), Some(table), Some(name)) =
                (text("family"), text("table"), text("name"))
            else {
                return Err(ModuleError::Parse("nft の集合".into()));
            };
            let elements = set.get("elem").and_then(Value::as_array);
            // `{"elem": {"val": …, "timeout": …}}` の中の値が、`prefix` か `range` なら範囲
            let range = elements.into_iter().flatten().filter(|e| {
                let value = e.pointer("/elem/val").unwrap_or(e);
                value.get("prefix").is_some() || value.get("range").is_some()
            });
            (
                clean(&format!("{family} {table} {name}"), 120),
                elements.map_or(0, Vec::len),
                range.count(),
            )
        };
        if range > 0 {
            ranges.insert(name.clone(), range);
        }
        sets.insert(name, count);
    }
    Ok((sets, ranges))
}
