//! Web の探査の自動遮断 (防御の role の webscan): nginx が要求に付けた印と、数えて遮断するサービスの記録 (24 時間)。
//!
//! nginx の行の後ろの `"<メソッド> <URI>"` は攻撃者が書ける。報告には、印、数、送信元のアドレスだけを残す。
//! 遮断中の数は blocks が nftables の集合 (`inet hell_webscan ban4` など) で数えるので、ここでは nft を呼ばない。
//!
//! 同じ形のログを書く別の道具の遮断を見るときは、その unit を `/etc/hell-audit/webscan/ban.service` のリンクで決める。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};

use hell_audit_core::tools::{journal, list, parse_network, top};

pub struct Webscan;

static MANIFEST: Manifest = Manifest {
    id: "webscan",
    version: 1,
    title: "Web の探査の印と自動遮断 (24 時間)",
    commands: &["journalctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// 防御の role が入れる nginx の設定。無ければ role を入れていないサーバー
const CONFIG: &str = "/etc/nginx/conf.d/hell-defense-webscan.conf";
/// 数えて遮断するサービス
const SERVICE: &str = "hell-defense-webscan-ban.service";
/// 防御の role でない道具が遮断しているとき、そのサービスの unit を指すリンク。あれば、こちらを見る
const UNIT_DIR: &str = "/etc/hell-audit/webscan";
const UNIT_LINK: &str = "/etc/hell-audit/webscan/ban.service";
/// 遮断のサービスが数える印
const MARKS: [&str; 5] = ["probe", "trap", "bad", "waf", "attack"];
/// 知らない印の種類の上限。超えた分は `(そのほか)` にまとめる
const MAX_UNKNOWN: usize = 10;
/// 知らない印の名前の長さの上限
const MAX_MARK: usize = 32;
/// 404 の弱い印 (`notfound`) の行を読む上限。大量に起こす相手がいても、ほかの印を読めるように分けて読む
const MAX_NOTFOUND: &str = "20000";
/// 遮断のサービスの規則のうち、記録だけにできるもの
const RULES: [&str; 5] = [
    "probe_slow",
    "bad_slow",
    "notfound",
    "notfound_slow",
    "net_slow",
];
/// 規則ごとに残す送信元の数
const MAX_WATCHED: usize = 20;
/// しきい値に届かなかった送信元を残す数
const MAX_UNBANNED: usize = 50;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 既知の印 (`probe`、`trap`、`bad`、`waf`、`attack`) ごとの要求の数。0 も入れる
    pub marks: BTreeMap<String, u32>,
    /// 知らない印が付いた要求の数
    pub unknown: u32,
    /// 知らない印の名前と数。英数字、`_`、`-` 以外を含む名前は `(読めない印)`
    pub unknown_marks: BTreeMap<String, u32>,
    /// 形の合わない nginx の行 (送信元、応答コード、ポートが読めない)。どの数にも入れない
    pub unreadable: u32,
    /// 印の付いた要求の多い送信元
    pub sources: BTreeMap<String, u32>,
    /// アドレスごとの遮断 (`[webscan ban]`)
    pub bans: u32,
    /// 範囲での遮断 (`[webscan net]`、`/24`)
    pub net_bans: u32,
    /// サービスの起動のときに、残りの時間で入れ直した遮断 (`[webscan restore]`)
    pub restored: u32,
    /// 許可の一覧、tailnet、内向きのアドレスなので遮断しなかった数 (`[webscan skip]`)
    pub skipped: u32,
    /// サービスの誤り (`[webscan error]`)
    pub errors: u32,
    /// サービスの起動 (`[webscan start]`)
    pub starts: u32,
    /// 遮断した相手 (アドレスか範囲) の多いもの
    pub banned: BTreeMap<String, u32>,
    /// 404 の弱い印の付いた要求の数。`MAX_NOTFOUND` で頭打ち。`marks` には入れない
    #[serde(default)]
    pub notfound: u32,
    /// 遮断も許可もされていない、印の付いた送信元 (IPv6 は `/64`) の多いもの
    #[serde(default)]
    pub unbanned: BTreeMap<String, u32>,
    /// 記録だけの規則 (`[webscan watch]`) ごとの、届いた送信元
    #[serde(default)]
    pub watched: BTreeMap<String, BTreeMap<String, Watched>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Watched {
    /// 規則が数えた数のうち、いちばん大きいもの
    pub count: u32,
    /// 同じ送信元に、ほかの印 (`probe` など) も付いていたか。範囲の規則では分からない
    pub also: Option<bool>,
}

impl Module for Webscan {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if !(host.has_command("journalctl") && host.exists("/run/systemd/system")) {
            Availability::Missing("systemd で動いていない".into())
        } else if host.exists(CONFIG) {
            Availability::Ready
        } else {
            // 見られなかったことや、リンクの先が無いことは「無い」にせず、collect で失敗にする
            match host.list_files(UNIT_DIR) {
                Ok(files) if files.is_empty() => {
                    Availability::Missing("webscan の防御が入っていない".into())
                }
                _ => Availability::Ready,
            }
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let unit = unit(host)?;
        // ほかのプロセスが同じ名前で書けないように、ユニットで選ぶ
        let from = ["_SYSTEMD_UNIT=nginx.service", "SYSLOG_IDENTIFIER=webscan"];
        let marked = journal().args(["-p", "info"]).args(from);
        let notfound = journal()
            .args(["-p", "debug..debug", "-n", MAX_NOTFOUND])
            .args(from);
        let service = journal().arg(format!("_SYSTEMD_UNIT={unit}"));
        Ok(RawOutput::new()
            .with("nginx", host.run(marked)?.stdout)
            .with("notfound", host.run(notfound)?.stdout)
            .with("service", host.run(service)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let mut marks: BTreeMap<String, u32> = MARKS.iter().map(|m| ((*m).into(), 0)).collect();
        let mut unknown = 0u32;
        let mut unknown_marks: BTreeMap<String, u32> = BTreeMap::new();
        let mut unreadable = 0u32;
        let mut sources: HashMap<String, u32> = HashMap::new();
        let mut unbanned: HashMap<String, u32> = HashMap::new();
        for line in raw.require("nginx")?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let Some((source, mark)) = parse_request(line) else {
                unreadable += 1;
                continue;
            };
            *sources.entry(source.to_string()).or_default() += 1;
            *unbanned.entry(subject(source)).or_default() += 1;
            if let Some(count) = marks.get_mut(mark) {
                *count += 1;
                continue;
            }
            unknown += 1;
            let mut name = mark_name(mark);
            if !unknown_marks.contains_key(&name) && unknown_marks.len() >= MAX_UNKNOWN {
                name = "(そのほか)".into();
            }
            *unknown_marks.entry(name).or_default() += 1;
        }

        let mut data = Data {
            marks,
            unknown,
            unknown_marks,
            unreadable,
            sources: top(sources, 10),
            bans: 0,
            net_bans: 0,
            restored: 0,
            skipped: 0,
            errors: 0,
            starts: 0,
            banned: BTreeMap::new(),
            notfound: raw
                .require("notfound")?
                .lines()
                .filter(|l| matches!(parse_request(l), Some((_, "notfound"))))
                .count() as u32,
            unbanned: BTreeMap::new(),
            watched: BTreeMap::new(),
        };
        let mut banned: HashMap<String, u32> = HashMap::new();
        // 遮断した相手 (起動し直して戻したものも) と、許可した相手
        let mut handled: Vec<String> = Vec::new();
        for line in raw.require("service")?.lines() {
            let Some((kind, rest)) = parse_service(line) else {
                continue;
            };
            let source = || field(rest, "SRC").and_then(network);
            match kind {
                "ban" | "net" => {
                    let Some(source) = source() else { continue };
                    handled.push(source.clone());
                    *banned.entry(source).or_default() += 1;
                    if kind == "ban" {
                        data.bans += 1;
                    } else {
                        data.net_bans += 1;
                    }
                }
                "restore" | "skip" => {
                    let Some(source) = source() else { continue };
                    handled.push(source);
                    if kind == "restore" {
                        data.restored += 1;
                    } else {
                        data.skipped += 1;
                    }
                }
                "watch" => {
                    let count = field(rest, "COUNT").and_then(|n| n.parse().ok());
                    let (Some(source), Some(count)) = (source(), count) else {
                        continue;
                    };
                    let rule = field(rest, "RULE").filter(|r| RULES.contains(r));
                    let rule = data
                        .watched
                        .entry(rule.unwrap_or("(そのほか)").to_owned())
                        .or_default();
                    let seen = rule.entry(source).or_default();
                    seen.count = seen.count.max(count);
                    seen.also = match field(rest, "ALSO") {
                        Some("yes") => Some(true),
                        Some("no") => seen.also.or(Some(false)),
                        _ => seen.also,
                    };
                }
                "error" => data.errors += 1,
                "start" => data.starts += 1,
                _ => {}
            }
        }
        data.banned = top(banned, 20);
        for source in handled {
            match source.strip_suffix(".0/24") {
                Some(net) => {
                    unbanned.retain(|s, _| s.rsplit_once('.').is_none_or(|(n, _)| n != net))
                }
                None => {
                    unbanned.remove(&source);
                }
            }
        }
        data.unbanned = top(unbanned, MAX_UNBANNED);
        for sources in data.watched.values_mut() {
            let shown: Vec<String> = most(sources)
                .into_iter()
                .take(MAX_WATCHED)
                .map(|(s, _)| s.clone())
                .collect();
            sources.retain(|s, _| shown.contains(s));
        }

        let mut facts = Facts::new(&data)?;
        for mark in MARKS {
            let name = format!("{mark}_requests");
            facts = facts.metric(&name, data.marks.get(mark).copied());
        }
        Ok(facts
            .metric("notfound_requests", Some(data.notfound))
            .metric("unknown_mark_requests", Some(data.unknown))
            .metric("bans", Some(data.bans))
            .metric("net_bans", Some(data.net_bans)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        let requests = data
            .marks
            .values()
            .fold(data.unknown, |a, b| a.saturating_add(*b));
        let bans = data.bans.saturating_add(data.net_bans);
        if requests > 0 || bans > 0 {
            let marks: Vec<String> = MARKS
                .iter()
                .map(|m| format!("{m} {}", data.marks.get(*m).copied().unwrap_or(0)))
                .collect();
            let mut message = format!(
                "Web の探査の印が付いた要求 {requests} 回 ({}",
                marks.join("、")
            );
            if data.unknown > 0 {
                message += &format!("、知らない印 {}", data.unknown);
            }
            message += &format!(
                ")。新しい遮断 {bans} 件 (アドレス {}、範囲 {})、許可などで遮断しなかったもの {} 件",
                data.bans, data.net_bans, data.skipped
            );
            if !data.banned.is_empty() {
                message += &format!("。遮断した相手は {}", list(&data.banned, 5));
            }
            if !data.sources.is_empty() {
                message += &format!("。多い送信元は {}", list(&data.sources, 5));
            }
            out.push(Finding::new(Severity::Info, "webscan_bans", "", message));
        }
        if !data.watched.is_empty() {
            let rules: Vec<String> = data.watched.iter().map(|(r, s)| watched(r, s)).collect();
            let message = format!(
                "遮断せずに記録だけにしている規則に、送信元が届いた: {}。\
                 遮断に使ってよいかは、ほかの印の無い送信元が利用者かどうかで決める",
                rules.join("、")
            );
            out.push(Finding::new(Severity::Info, "webscan_watched", "", message));
        }
        let mut persistent: Vec<(&String, usize, u32)> = data
            .unbanned
            .iter()
            .map(|(source, count)| {
                let before = input
                    .history
                    .iter()
                    .take_while(|f| {
                        f.typed::<Data>()
                            .is_ok_and(|d| d.unbanned.contains_key(source))
                    })
                    .count();
                (source, before + 1, *count)
            })
            .filter(|(_, reports, _)| *reports > 1)
            .collect();
        if !persistent.is_empty() {
            persistent.sort_by(|a, b| (b.1, b.2, a.0).cmp(&(a.1, a.2, b.0)));
            let shown: Vec<String> = persistent
                .iter()
                .take(10)
                .map(|(source, reports, count)| {
                    format!("{source} (続けて {reports} 回の報告、今回 {count} 要求)")
                })
                .collect();
            let message = format!(
                "遮断のしきい値に届かないまま、続けて来ている送信元が {} 件: {}",
                persistent.len(),
                shown.join("、")
            );
            out.push(Finding::new(
                Severity::Info,
                "webscan_persistent",
                "",
                message,
            ));
        }
        if data.errors > 0 {
            let message = format!(
                "webscan の遮断のサービスが、24 時間に {} 回誤りを記録した。\
                 そのサービスの journal (role のものなら journalctl -u {SERVICE}) を見る",
                data.errors
            );
            out.push(Finding::new(
                Severity::Warning,
                "webscan_errors",
                "",
                message,
            ));
        }
        if data.unknown > 0 {
            let message = format!(
                "nginx が、遮断のサービスの知らない印を付けた要求が {} 回: {}。数えられずに捨てられている可能性がある",
                data.unknown,
                list(&data.unknown_marks, MAX_UNKNOWN)
            );
            out.push(Finding::new(
                Severity::Warning,
                "webscan_unknown_marks",
                "",
                message,
            ));
        }
        if data.unreadable > 0 {
            let message = format!(
                "nginx の印の行のうち {} 行は形が読めない (送信元、応答コード、ポート)。\
                 webscan の log_format が role のものと違うか、ほかの設定が同じ名前で書いている",
                data.unreadable
            );
            out.push(Finding::new(
                Severity::Warning,
                "webscan_log_unreadable",
                "",
                message,
            ));
        }
        Ok(out)
    }
}

/// 遮断するときの相手の書き方。IPv4 はアドレス、IPv6 は `/64`
fn subject(source: IpAddr) -> String {
    match source.to_canonical() {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => network(&format!("{a}/64")).unwrap_or_else(|| a.to_string()),
    }
}

/// 数の多いものから。同じ数なら名前の順
fn most(sources: &BTreeMap<String, Watched>) -> Vec<(&String, &Watched)> {
    let mut all: Vec<_> = sources.iter().collect();
    all.sort_by_key(|(s, w)| (std::cmp::Reverse(w.count), *s));
    all
}

/// `notfound 2 件、うちほかの印の無いもの 1 件 (198.51.100.20 が 40、…)`
fn watched(rule: &str, sources: &BTreeMap<String, Watched>) -> String {
    let mut text = format!("{rule} {} 件", sources.len());
    if sources.values().any(|w| w.also.is_some()) {
        let alone = sources.values().filter(|w| w.also == Some(false)).count();
        text += &format!("、うちほかの印の無いもの {alone} 件");
    }
    let shown: Vec<String> = most(sources)
        .into_iter()
        .take(5)
        .map(|(s, w)| format!("{s} が {}", w.count))
        .collect();
    text + &format!(" ({})", shown.join("、"))
}

/// 遮断のサービスの unit の名前。リンクが無ければ、防御の role のもの
fn unit(host: &HostCtx) -> Result<String, ModuleError> {
    let files = host.list_files(UNIT_DIR)?;
    if files.is_empty() {
        return Ok(SERVICE.into());
    }
    // unit が無いと、journal は空で返り、「遮断 0 件」に見えてしまう
    let name = files
        .iter()
        .find(|(path, _)| path == UNIT_LINK)
        .filter(|_| host.exists(UNIT_LINK))
        .and_then(|(_, target)| target.as_deref()?.rsplit('/').next())
        .filter(|name| is_service(name));
    name.map(str::to_owned).ok_or_else(|| {
        ModuleError::Parse(format!(
            "{UNIT_LINK} が、今ある .service の unit を指すリンクでない"
        ))
    })
}

/// コマンドの引数に入れてよい unit の名前か
fn is_service(name: &str) -> bool {
    name.len() <= 128
        && name.ends_with(".service")
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
}

/// `<送信元> <印> <応答コード> <サーバーのポート> "<メソッド> <URI>"` の送信元と印。
/// 後ろの `"…"` は攻撃者が書けるので読まない
fn parse_request(line: &str) -> Option<(IpAddr, &str)> {
    let mut words = line.splitn(5, ' ');
    let source: IpAddr = words.next()?.parse().ok()?;
    let mark = words.next().filter(|m| !m.is_empty())?;
    let status: u16 = words.next()?.parse().ok()?;
    words.next()?.parse::<u16>().ok()?;
    (100..=599).contains(&status).then_some((source, mark))
}

/// 知らない印の名前。印は nginx の設定が決めるが、行が崩れていても攻撃者の文を残さない
fn mark_name(mark: &str) -> String {
    let valid = mark.len() <= MAX_MARK
        && mark
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if valid {
        clean(mark, MAX_MARK)
    } else {
        "(読めない印)".into()
    }
}

/// `[webscan ban] SRC=… CLASS=… HITS=…` の種類と残り
fn parse_service(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("[webscan ")?;
    let (kind, rest) = rest.split_once(']')?;
    Some((kind, rest))
}

fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.split(' ')
        .find_map(|w| w.strip_prefix(name)?.strip_prefix('='))
}

/// アドレスか範囲を、決まった書き方にする。範囲はホストの部分を 0 にする
fn network(text: &str) -> Option<String> {
    let (address, bits) = parse_network(text)?;
    let (network, max) = match address {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            (IpAddr::from((a.to_bits() & mask).to_be_bytes()), 32)
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            (IpAddr::from((a.to_bits() & mask).to_be_bytes()), 128)
        }
    };
    Some(if bits == max {
        network.to_string()
    } else {
        format!("{network}/{bits}")
    })
}
