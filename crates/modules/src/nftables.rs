//! nftables の表: あるべき表があるか、規則が変わっていないか、このサーバーから出る通信を落とした数、
//! `/etc/nftables.conf` を読み直したときにほかの道具の表を消してしまわないか。
//!
//! 規則の中身 (アドレスなど) は送らず、表ごとの SHA-256 と数だけを残す。ufw、Docker、firewalld が
//! iptables-nft で書く表は、それぞれの道具が変えるので、既定では比べない。

use std::collections::{BTreeMap, BTreeSet};

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct Nftables;

static MANIFEST: Manifest = Manifest {
    id: "nftables",
    version: 1,
    title: "nftables の表と規則の変化、出る通信を落とした数",
    commands: &["nft", "systemctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// nftables.service が起動のときに読むファイル。Ubuntu と RHEL 系
const CONFS: [&str; 2] = ["/etc/nftables.conf", "/etc/sysconfig/nftables.conf"];
const MAX_RULESET: usize = 64 * 1024 * 1024;
/// 表の数の上限。超えた分は数だけを残す
const MAX_TABLES: usize = 200;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// `inet geoblock` などの表
    pub tables: BTreeMap<String, Table>,
    /// 上限を超えて残さなかった表の数
    pub tables_omitted: usize,
    /// nftables.service が起動のときに読むファイル。無ければ無し
    pub conf: Option<Conf>,
    /// nftables.service が有効か。分からなければ無し
    pub service_enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Table {
    /// 集合の中身と数え上げた値を除いた規則の SHA-256。規則が変わったときだけ変わる
    pub rules_sha256: String,
    pub sets: usize,
    /// 出ていく通信 (output の hook の鎖) で落としたパケットの数。表を読み込んでからの合計
    pub output_drops: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conf {
    pub path: String,
    /// `flush ruleset` で、ほかの道具の表も含めて全部を消してから読む
    pub flush_ruleset: bool,
    /// そのファイルが作る表
    pub tables: BTreeSet<String>,
    /// ほかのファイルを読み込む (`include`)。その中の表は数えていない
    pub includes: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 無ければ critical にする表 (`inet cve_2026_98432` など。集合を持たない表も書ける)
    required_tables: BTreeSet<String>,
    /// 規則の変化と、出る通信を落とした数を見ない表。ufw、Docker、firewalld が書く表
    ignore_tables: BTreeSet<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let iptables = ["filter", "nat", "mangle", "raw", "security"];
        let mut ignore: BTreeSet<String> = ["ip", "ip6"]
            .iter()
            .flat_map(|family| iptables.iter().map(move |t| format!("{family} {t}")))
            .collect();
        ignore.extend(
            [
                "inet firewalld",
                "ip firewalld",
                "ip6 firewalld",
                "bridge filter",
                "arp filter",
            ]
            .map(str::to_owned),
        );
        Policy {
            required_tables: BTreeSet::new(),
            ignore_tables: ignore,
        }
    }
}

impl Module for Nftables {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("nft") {
            Availability::Ready
        } else {
            Availability::Missing("nft が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // -t: 集合の中身を出さない (数え上げた値は残る)。-s: 数え上げた値を出さない
        let json = CommandSpec::new("nft")
            .args(["-j", "-t", "list", "ruleset"])
            .max_output(MAX_RULESET);
        let text = CommandSpec::new("nft")
            .args(["-t", "-s", "list", "ruleset"])
            .max_output(MAX_RULESET);
        let mut raw = RawOutput::new()
            .with("json", host.run(json)?.stdout)
            .with("text", host.run(text)?.stdout);
        for path in CONFS {
            if host.exists(path) {
                raw = raw
                    .with("conf_path", path)
                    .with("conf", host.read(path, 4 * 1024 * 1024)?);
                break;
            }
        }
        if host.has_command("systemctl") {
            // 0 は有効、1 は無効か無い
            let enabled = CommandSpec::new("systemctl")
                .args(["is-enabled", "nftables.service"])
                .ok_codes(&[0, 1]);
            raw = raw.with_ok("enabled", host.run(enabled).map(|o| o.code.to_string()));
        }
        Ok(raw)
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let hashes = table_hashes(raw.require("text")?);
        let doc: Value = serde_json::from_str(raw.require("json")?)?;
        let items = doc
            .get("nftables")
            .and_then(Value::as_array)
            .ok_or_else(|| ModuleError::Parse("nft の出力".into()))?;
        let name = |o: &Value, key: &str| {
            let text = |k| o.get(k).and_then(Value::as_str);
            Some(clean(&format!("{} {}", text("family")?, text(key)?), 120))
        };
        let mut tables: BTreeMap<String, Table> = BTreeMap::new();
        let mut output_chains: BTreeSet<(String, String)> = BTreeSet::new();
        for item in items {
            if let Some(t) = item.get("table") {
                let key = name(t, "name").ok_or_else(|| ModuleError::Parse("nft の表".into()))?;
                let table = Table {
                    rules_sha256: hashes.get(&key).cloned().unwrap_or_default(),
                    sets: 0,
                    output_drops: 0,
                };
                tables.insert(key, table);
            } else if let Some(c) = item.get("chain") {
                if c.get("hook").and_then(Value::as_str) == Some("output")
                    && let (Some(table), Some(chain)) =
                        (name(c, "table"), c.get("name").and_then(Value::as_str))
                {
                    output_chains.insert((table, chain.to_owned()));
                }
            } else if let Some(s) = item.get("set") {
                if let Some(t) = name(s, "table").and_then(|k| tables.get_mut(&k)) {
                    t.sets += 1;
                }
            } else if let Some(r) = item.get("rule") {
                let (Some(table), Some(chain)) =
                    (name(r, "table"), r.get("chain").and_then(Value::as_str))
                else {
                    continue;
                };
                if !output_chains.contains(&(table.clone(), chain.to_owned())) {
                    continue;
                }
                if let (Some(packets), Some(t)) = (drop_counter(r), tables.get_mut(&table)) {
                    t.output_drops = t.output_drops.saturating_add(packets);
                }
            }
        }
        let tables_omitted = tables.len().saturating_sub(MAX_TABLES);
        let tables: BTreeMap<String, Table> = tables.into_iter().take(MAX_TABLES).collect();
        let conf = raw.get("conf").map(|text| Conf {
            path: raw.get("conf_path").unwrap_or_default().to_owned(),
            flush_ruleset: text
                .lines()
                .any(|l| l.split('#').next().unwrap_or_default().trim() == "flush ruleset"),
            tables: conf_tables(text),
            includes: text.lines().any(|l| l.trim_start().starts_with("include ")),
        });
        let count = u32::try_from(tables.len()).ok();
        let data = Data {
            tables,
            tables_omitted,
            conf,
            service_enabled: raw.get("enabled").map(|code| code == "0"),
        };
        Ok(Facts::new(&data)?.metric("nft_tables", count))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = Vec::new();
        for name in &policy.required_tables {
            if !data.tables.contains_key(name) {
                let message = format!("nftables の表 {name} が無い");
                out.push(Finding::new(
                    Severity::Critical,
                    "nft_table_missing",
                    name,
                    message,
                ));
            }
        }
        let watched = |name: &String| !policy.ignore_tables.contains(name);
        if let Some(before) = input.previous::<Data>() {
            let names: BTreeSet<&String> = data
                .tables
                .keys()
                .chain(before.tables.keys())
                .filter(|n| watched(n))
                .collect();
            let mut changed = Vec::new();
            for name in names {
                match (before.tables.get(name), data.tables.get(name)) {
                    (Some(a), Some(b)) if a.rules_sha256 != b.rules_sha256 => {
                        changed.push(format!("{name} (規則が変わった)"));
                    }
                    (None, Some(_)) => changed.push(format!("{name} (増えた)")),
                    (Some(_), None) => changed.push(format!("{name} (無くなった)")),
                    _ => {}
                }
            }
            if !changed.is_empty() {
                let message = format!("nftables の表が変わった: {}", changed.join("、"));
                out.push(Finding::new(
                    Severity::Warning,
                    "nftables_changed",
                    "",
                    message,
                ));
            }
        }
        // 表を読み込んでからの合計なので、前の報告より増えた分を見る。減っていれば読み込み直した
        let before = input.previous::<Data>();
        let mut dropped = Vec::new();
        for (name, table) in data.tables.iter().filter(|(n, _)| watched(n)) {
            let old = before
                .as_ref()
                .and_then(|b| b.tables.get(name))
                .map_or(0, |t| t.output_drops);
            let added = table
                .output_drops
                .checked_sub(old)
                .unwrap_or(table.output_drops);
            if added > 0 {
                dropped.push(format!("{name} {added} 個"));
            }
        }
        if !dropped.is_empty() {
            let message = format!(
                "このサーバーから出る通信を、nftables の規則が落とした (記録しない規則の分も含む): {}",
                dropped.join("、")
            );
            out.push(Finding::new(
                Severity::Warning,
                "outbound_drop_counter",
                "",
                message,
            ));
        }
        if let Some(conf) = &data.conf
            && conf.flush_ruleset
            && data.service_enabled != Some(false)
        {
            let lost: Vec<&str> = data
                .tables
                .keys()
                .filter(|t| !conf.tables.contains(*t))
                .map(String::as_str)
                .collect();
            if !lost.is_empty() {
                let mut message = format!(
                    "{} に flush ruleset があり、nftables.service を読み直すと、このファイルに無い表も消える: {}",
                    conf.path,
                    lost.join("、")
                );
                if conf.includes {
                    message += "。include したファイルの中の表は見ていない";
                }
                out.push(Finding::new(
                    Severity::Warning,
                    "nftables_flush_ruleset",
                    &conf.path,
                    message,
                ));
            }
        }
        Ok(out)
    }
}

/// 規則に数え上げと `drop` があれば、落としたパケットの数
fn drop_counter(rule: &Value) -> Option<u64> {
    let exprs = rule.get("expr")?.as_array()?;
    if !exprs.iter().any(|e| e.get("drop").is_some()) {
        return None;
    }
    exprs
        .iter()
        .find_map(|e| e.get("counter")?.get("packets")?.as_u64())
}

/// `nft -t -s list ruleset` を表ごとに分けて、それぞれの SHA-256
fn table_hashes(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<(String, Sha256)> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("table ") {
            let name = rest.trim_end().trim_end_matches('{').trim();
            current = Some((clean(name, 120), Sha256::new()));
            continue;
        }
        let Some((_, hash)) = current.as_mut() else {
            continue;
        };
        if line == "}" {
            if let Some((name, hash)) = current.take() {
                let digest = hash.finalize();
                out.insert(name, digest.iter().map(|b| format!("{b:02x}")).collect());
            }
            continue;
        }
        // 動的な集合の `size 65536\t# count 26` は、-t -s でも残る
        let line = line.split(" # count ").next().unwrap_or_default();
        let line = line.split("\t# count ").next().unwrap_or_default();
        hash.update(line.trim_end().as_bytes());
        hash.update(b"\n");
    }
    out
}

/// 設定のファイルの `table inet filter {` などの表の名前
fn conf_tables(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["table", family, name, ..] if *name != "{" => Some(clean(
                    &format!("{family} {}", name.trim_end_matches('{')),
                    120,
                )),
                // 族を書かなければ ip
                ["table", name, ..] => {
                    Some(clean(&format!("ip {}", name.trim_end_matches('{')), 120))
                }
                _ => None,
            }
        })
        .collect()
}
