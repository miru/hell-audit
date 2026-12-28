//! ModSecurity (v3、nginx): 動いているか、止めるのか見るだけか、この 24 時間に当たったルール。
//!
//! 監査ログにはリクエストの中身 (URL、ヘッダー、本文) が入り、秘密も攻撃者の文もある。
//! 報告には、数、送信元のアドレス、ルールの番号、攻撃の種類だけを残す。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};

use super::nginx::tokens;
use hell_audit_core::tools::{list, top};

pub struct ModSecurity;

static MANIFEST: Manifest = Manifest {
    id: "modsecurity",
    version: 2,
    title: "ModSecurity の状態と、当たったリクエスト (24 時間)",
    commands: &["nginx", "date"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// nginx から使うための部品
const CONNECTORS: [&str; 2] = [
    "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so",
    "/usr/lib64/nginx/modules/ngx_http_modsecurity_module.so",
];
/// 監査ログを置くことの多い所。前の日の分が先
const LOGS: [&str; 6] = [
    "/var/log/modsecurity/audit.json.1",
    "/var/log/modsecurity/audit.json",
    "/var/log/modsec_audit.log.1",
    "/var/log/modsec_audit.log",
    "/var/log/nginx/modsec_audit.log.1",
    "/var/log/nginx/modsec_audit.log",
];
const MAX_LOG: u64 = 64 * 1024 * 1024;
/// サーバーの時刻帯で書かれ、時差は付かない。`Sun Dec 13 16:28:05 2026`
const TIME: &[BorrowedFormatItem<'_>] = format_description!(
    "[weekday repr:short] [month repr:short] [day padding:none] [hour]:[minute]:[second] [year]"
);
/// 止めるときの `secrules_engine` の値
const BLOCKING: &str = "Enabled";
/// v3 が書く JSON の記録は、どれもこれで始まる
const RECORD: &str = r#"{"transaction""#;
const ENGINES: [&str; 3] = [BLOCKING, "DetectionOnly", "Disabled"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// nginx の設定のどこかに `modsecurity on` がある
    pub enabled: bool,
    /// 監査ログが無ければ無し
    pub log: Option<Log>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Log {
    /// いちばん新しい記録での動き方。`Enabled` は止める、`DetectionOnly` は見るだけ
    pub engine: Option<String>,
    /// 例: `4.31.0`
    pub crs: Option<String>,
    /// 読めなかった記録。時刻が分かるものは、この 24 時間の分だけ
    pub unreadable: u32,
    /// そのうち、記録の先頭から送信元が分かったもの
    pub unreadable_clients: BTreeMap<String, u32>,
    pub partial: bool,
    /// ルールに当たったリクエスト
    pub matched: u32,
    /// そのうち、止めるときの動き方だったものの応答
    pub status: BTreeMap<String, u32>,
    pub rules: BTreeMap<String, u32>,
    pub attacks: BTreeMap<String, u32>,
    pub clients: BTreeMap<String, u32>,
}

impl Module for ModSecurity {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if !host.has_command("nginx") {
            Availability::Missing("nginx が入っていない".into())
        } else if CONNECTORS.iter().chain(&LOGS).any(|p| host.exists(p)) {
            Availability::Ready
        } else {
            Availability::Missing("ModSecurity が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // nginx も同じものを読む
        let config = host.run(CommandSpec::new("nginx").args(["-T", "-q"]).shared())?;
        let offset = host.run(CommandSpec::new("date").arg("+%z"))?;
        let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let mut raw = RawOutput::new()
            .with("config", config.stdout)
            .with("offset", offset.stdout)
            .with("now", now);
        let mut log = String::new();
        let mut found = false;
        let mut partial = false;
        for path in LOGS {
            if host.exists(path) {
                let (text, cut) = host.read_tail(path, MAX_LOG)?;
                log.push_str(&text);
                if !log.is_empty() && !log.ends_with('\n') {
                    log.push('\n');
                }
                found = true;
                partial |= cut;
            }
        }
        if found {
            raw = raw.with("log", log).with("partial", partial.to_string());
        }
        Ok(raw)
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let wrong = |what: &str| ModuleError::Parse(what.into());
        let now = raw
            .require("now")?
            .parse()
            .ok()
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
            .ok_or_else(|| wrong("時刻"))?;
        let offset = UtcOffset::parse(
            raw.require("offset")?.trim(),
            format_description!("[offset_hour sign:mandatory][offset_minute]"),
        )
        .map_err(|_| wrong("date +%z"))?;
        let log = raw.get("log").map(|text| Log {
            partial: raw.get("partial") == Some("true"),
            ..parse_log(text, now, offset)
        });
        let matched = log.as_ref().map(|l| l.matched);
        Ok(Facts::new(&Data {
            enabled: enabled(raw.require("config")?),
            log,
        })?
        .metric("waf_matched", matched))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        let mut add = |severity, code, message: String| {
            out.push(Finding::new(severity, code, "", message));
        };
        if !data.enabled {
            let message = "ModSecurity が入っているのに、nginx の設定で有効になっていない";
            add(Severity::Warning, "waf_disabled", message.to_owned());
        }
        let Some(log) = &data.log else {
            if data.enabled {
                let message = "ModSecurity の監査ログが、決まった場所に無い";
                add(Severity::Info, "waf_log_missing", message.to_owned());
            }
            return Ok(out);
        };
        let blocking = |l: &Log| l.engine.as_deref().map(|e| e == BLOCKING);
        let before = input
            .previous::<Data>()
            .and_then(|d| d.log.as_ref().and_then(blocking));
        if data.enabled && blocking(log) == Some(false) {
            if before == Some(true) {
                let message = "ModSecurity が、止める動きから見るだけの動きに変わった";
                add(
                    Severity::Warning,
                    "waf_stopped_blocking",
                    message.to_owned(),
                );
            } else {
                let message = "ModSecurity は見るだけで、止めない動きになっている";
                add(Severity::Info, "waf_detection_only", message.to_owned());
            }
        }
        if log.unreadable > 0 {
            let mut message = format!(
                "ModSecurity の監査ログに、読めない記録が {} 件ある",
                log.unreadable
            );
            if !log.unreadable_clients.is_empty() {
                message += &format!("。送信元は {}", list(&log.unreadable_clients, 5));
            }
            add(Severity::Warning, "waf_log_unreadable", message);
        }
        if log.matched > 0 {
            let mut message = format!(
                "ModSecurity のルールに当たったリクエスト {} 回。多い送信元は {}",
                log.matched,
                list(&log.clients, 5)
            );
            if !log.attacks.is_empty() {
                message += &format!("。攻撃の種類は {}", list(&log.attacks, 5));
            }
            if !log.status.is_empty() {
                message += &format!("。返した応答は {}", list(&log.status, 5));
            }
            add(Severity::Info, "waf_matches", message);
        }
        if log.partial {
            let message = "ModSecurity の監査ログが大きく、24 時間の全部は読めていない";
            add(Severity::Info, "waf_log_partial", message.to_owned());
        }
        Ok(out)
    }
}

fn enabled(config: &str) -> bool {
    tokens(config)
        .split(|t| matches!(t.as_str(), ";" | "{" | "}"))
        .any(|line| matches!(line, [name, value] if name == "modsecurity" && value == "on"))
}

#[derive(Deserialize)]
struct Line {
    transaction: Transaction,
}

#[derive(Deserialize)]
struct Transaction {
    client_ip: String,
    time_stamp: String,
    response: Response,
    /// `SecAuditLogParts` に H が無ければ、この 2 つは無い
    #[serde(default)]
    producer: Option<Producer>,
    #[serde(default)]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Response {
    http_code: u16,
}

#[derive(Deserialize)]
struct Producer {
    secrules_engine: String,
    #[serde(default)]
    components: Vec<String>,
}

#[derive(Deserialize)]
struct Message {
    details: Details,
}

#[derive(Deserialize)]
struct Details {
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(default)]
    tags: Vec<String>,
}

fn parse_log(text: &str, now: OffsetDateTime, offset: UtcOffset) -> Log {
    let since = now - Duration::hours(24);
    let mut out = Log::default();
    let mut newest = OffsetDateTime::UNIX_EPOCH;
    let (mut rules, mut attacks, mut clients) = (HashMap::new(), HashMap::new(), HashMap::new());
    let mut unreadable = HashMap::new();
    for record in records(text, offset) {
        let (at, t) = match record {
            Ok(record) => record,
            Err((client, at)) => {
                if at.is_some_and(|at| at < since) {
                    continue;
                }
                out.unreadable += 1;
                if let Some(ip) = client {
                    *unreadable.entry(ip.to_string()).or_default() += 1;
                }
                continue;
            }
        };
        // 決まった値だけを残す
        let engine = t
            .producer
            .as_ref()
            .and_then(|p| ENGINES.into_iter().find(|e| *e == p.secrules_engine));
        if let Some(p) = &t.producer
            && at >= newest
        {
            newest = at;
            out.engine = engine.map(str::to_owned);
            out.crs = p.components.iter().find_map(|c| crs_version(c));
        }
        // 5xx は、ルールに当たっていなくても記録される
        if at < since || t.messages.is_empty() {
            continue;
        }
        out.matched += 1;
        if let Ok(ip) = t.client_ip.parse::<IpAddr>() {
            *clients.entry(ip.to_string()).or_default() += 1;
        }
        if engine == Some(BLOCKING) {
            let code = t.response.http_code.to_string();
            *out.status.entry(code).or_default() += 1;
        }
        for Message { details } in t.messages {
            let id = details.rule_id;
            if (1..=10).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) {
                *rules.entry(id).or_default() += 1;
            }
            for tag in details.tags {
                if let Some(kind) = tag.strip_prefix("attack-")
                    && kind.len() <= 30
                    && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    *attacks.entry(kind.to_owned()).or_default() += 1;
                }
            }
        }
    }
    out.rules = top(rules, 10);
    out.attacks = top(attacks, 10);
    out.clients = top(clients, 10);
    out.unreadable_clients = top(unreadable, 10);
    out
}

/// 読めなければ、分かる範囲の送信元と時刻
type Record = Result<(OffsetDateTime, Transaction), (Option<IpAddr>, Option<OffsetDateTime>)>;

/// ログを 1 件ずつに分ける。
///
/// 1 件は 1 行だが、途中で切れたり割れたりした記録を、行の数だけ数えないように、記録の始まりで
/// ない行は前の記録の続きとみなす
fn records(text: &str, offset: UtcOffset) -> impl Iterator<Item = Record> {
    let mut groups: Vec<Vec<&str>> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match groups.last_mut() {
            Some(group) if !line.starts_with(RECORD) => group.push(line),
            _ => groups.push(vec![line]),
        }
    }
    groups.into_iter().flat_map(move |group| {
        let first = group.first().copied().unwrap_or_default();
        if let Some((at, t)) = parse_line(first, offset) {
            // 読めた記録の後ろの余分な行は、その記録のころのもの
            let extra = (group.len() > 1).then_some(Err((None, Some(at))));
            return std::iter::once(Ok((at, t))).chain(extra);
        }
        // 文字列の中の改行で割れていれば、つなぐと読める
        let record = match group.len() {
            1 => None,
            _ => parse_line(&group.join("\\n"), offset),
        };
        std::iter::once(record.ok_or_else(|| parse_head(first, offset))).chain(None)
    })
}

fn parse_line(line: &str, offset: UtcOffset) -> Option<(OffsetDateTime, Transaction)> {
    let t = serde_json::from_str::<Line>(line).ok()?.transaction;
    Some((parse_time(&t.time_stamp, offset)?, t))
}

fn parse_time(text: &str, offset: UtcOffset) -> Option<OffsetDateTime> {
    // 1 桁の日は、空白 2 つで書かれる
    let words: Vec<&str> = text.split_whitespace().collect();
    let at = PrimitiveDateTime::parse(&words.join(" "), TIME).ok()?;
    Some(at.assume_offset(offset))
}

/// 読めない記録の、決まった並びの先頭から、送信元と時刻だけを取る
fn parse_head(line: &str, offset: UtcOffset) -> (Option<IpAddr>, Option<OffsetDateTime>) {
    let head = || {
        let rest = line.strip_prefix(r#"{"transaction":{"client_ip":""#)?;
        let (client, rest) = rest.split_once('"')?;
        let time = rest
            .strip_prefix(r#","time_stamp":""#)
            .and_then(|rest| rest.split_once('"'));
        Some((
            client.parse().ok(),
            time.and_then(|(time, _)| parse_time(time, offset)),
        ))
    };
    head().unwrap_or_default()
}

/// `OWASP_CRS/4.31.0` から版だけ
fn crs_version(component: &str) -> Option<String> {
    let (_, rest) = component.split_once("OWASP_CRS/")?;
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .take(20)
        .collect();
    (!version.is_empty()).then_some(version)
}
