//! サーバーのファイアウォール。Ubuntu の ufw と、RHEL 系の firewalld。

use std::collections::BTreeSet;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Firewall;

static MANIFEST: Manifest = Manifest {
    id: "firewall",
    version: 2,
    title: "ファイアウォール (ufw、firewalld)",
    commands: &["ufw", "firewall-cmd"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// `ufw`、`firewalld`。どちらも入っていなければ無し
    pub tool: Option<String>,
    pub active: bool,
    /// 道具が出した規則を、1 行に 1 つずつ
    pub rules: BTreeSet<String>,
    /// firewalld の既定の区画。どの区画にも入らない通信はここに来る
    #[serde(default)]
    pub default_zone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// このサーバーにファイアウォールが要るか。nftables を直接使うなら false にする
    required: bool,
    /// どこからでも届いてはいけないポート (`2222/tcp` など)
    internal_ports: BTreeSet<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            required: true,
            internal_ports: BTreeSet::new(),
        }
    }
}

impl Module for Firewall {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    /// 無いことも知らせたいので、いつも動かす
    fn detect(&self, _: &HostCtx) -> Availability {
        Availability::Ready
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // 252 は「動いていない」
        let state = || {
            CommandSpec::new("firewall-cmd")
                .arg("--state")
                .ok_codes(&[0, 252])
        };
        if host.has_command("firewall-cmd") {
            let running = host.run(state())?.code == 0;
            let raw = RawOutput::new().with("tool", "firewalld");
            // ufw も入っていて firewalld が止まっているなら、ufw を見る
            if running {
                let zones = CommandSpec::new("firewall-cmd").arg("--list-all-zones");
                return Ok(raw.with("zones", host.run(zones)?.stdout));
            }
            if !host.has_command("ufw") {
                return Ok(raw);
            }
        }
        if host.has_command("ufw") {
            let status = CommandSpec::new("ufw").args(["status", "verbose"]);
            return Ok(RawOutput::new()
                .with("tool", "ufw")
                .with("status", host.run(status)?.stdout));
        }
        Ok(RawOutput::new())
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let tool = raw.get("tool").map(str::to_owned);
        let (active, rules, default_zone) = match tool.as_deref() {
            Some("ufw") => {
                let (active, rules) = parse_ufw(raw.require("status")?)?;
                (active, rules, None)
            }
            Some(_) => match raw.get("zones") {
                Some(z) => {
                    let (rules, default) = parse_zones(z);
                    (true, rules, default)
                }
                None => Default::default(),
            },
            None => Default::default(),
        };
        let count = u32::try_from(rules.len()).ok();
        let data = Data {
            tool,
            active,
            rules,
            default_zone,
        };
        Ok(Facts::new(&data)?.metric("rules", count))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = Vec::new();
        match &data.tool {
            None if policy.required => out.push(Finding::new(
                Severity::Warning,
                "firewall_missing",
                "",
                "ufw も firewalld も入っていない",
            )),
            Some(tool) if !data.active && policy.required => out.push(Finding::new(
                Severity::Critical,
                "firewall_inactive",
                "",
                format!("{tool} が動いていない"),
            )),
            _ => {}
        }
        let open: Vec<(String, &String)> = match data.tool.as_deref() {
            Some("ufw") => data
                .rules
                .iter()
                .filter_map(|rule| Some((open_to_all(rule)?.to_owned(), rule)))
                .collect(),
            Some("firewalld") => open_in_default_zone(&data),
            _ => Vec::new(),
        };
        for (port, rule) in open {
            if policy.internal_ports.iter().any(|p| covers(&port, p)) {
                let message = format!("内側だけのはずのポートに、どこからでも届く: {rule}");
                out.push(Finding::new(
                    Severity::Warning,
                    "internal_port_open",
                    &port,
                    message,
                ));
            }
        }
        if let Some(before) = input.previous::<Data>()
            && before.tool == data.tool
            && before.active
            && data.active
        {
            let list = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
                let only: Vec<&str> = a.difference(b).map(String::as_str).collect();
                let shown = only
                    .iter()
                    .take(10)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" / ");
                (only.len(), shown)
            };
            let (added, shown_added) = list(&data.rules, &before.rules);
            let (removed, shown_removed) = list(&before.rules, &data.rules);
            if added + removed > 0 {
                let message = format!(
                    "ファイアウォールの規則が変わった: 増えた {added} 件 [{shown_added}]、減った {removed} 件 [{shown_removed}]"
                );
                out.push(Finding::new(
                    Severity::Warning,
                    "firewall_changed",
                    "",
                    message,
                ));
            }
        }
        Ok(out)
    }
}

/// 空白をそろえ、`#` から後のコメントを除く
fn normalize(line: &str) -> String {
    let rule = line.split(" #").next().unwrap_or_default();
    clean(&rule.split_whitespace().collect::<Vec<_>>().join(" "), 300)
}

fn parse_ufw(text: &str) -> Result<(bool, BTreeSet<String>), ModuleError> {
    let status = text.lines().find_map(|l| l.strip_prefix("Status: "));
    match status.map(str::trim) {
        Some("active") => {}
        Some("inactive") => return Ok((false, BTreeSet::new())),
        _ => return Err(ModuleError::Parse("ufw の状態".into())),
    }
    let rules = text
        .lines()
        .filter(|l| {
            l.contains(" ALLOW ")
                || l.contains(" DENY ")
                || l.contains(" REJECT ")
                || l.contains(" LIMIT ")
                || l.starts_with("Default: ")
        })
        .map(normalize)
        .collect();
    Ok((true, rules))
}

/// 使われている区画の、空でない項目を `区画: 項目: 値` にする。2 つ目は既定の区画
fn parse_zones(text: &str) -> (BTreeSet<String>, Option<String>) {
    let mut zone: Option<&str> = None;
    let mut default = None;
    let mut rules = BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if !line.starts_with(char::is_whitespace) {
            let (name, state) = line.split_once(' ').unwrap_or((line, ""));
            zone = state.contains("active").then_some(name);
            if state.contains("default") {
                default = Some(clean(name, 100));
            }
            continue;
        }
        let Some(zone) = zone else { continue };
        let line = line.trim();
        // rich rules は、次の行から 1 行に 1 つずつ続く
        if !line.ends_with(':') {
            rules.insert(normalize(&format!("{zone}: {line}")));
        }
    }
    (rules, default)
}

/// firewalld の既定の区画で、送信元を絞らずに開けているポート (`9090/tcp`、範囲は `9000:9100/tcp`)。
///
/// 既定の区画は、ほかの区画に入らない全部の通信を受ける。送信元 (`sources`) を書いた区画と、
/// 既定でない区画 (`tailscale0` だけを入れた区画など) は、ufw の `on <口>` と同じく除く。
/// `services` はポートの一覧を持たないので、ここでは見ない
fn open_in_default_zone(data: &Data) -> Vec<(String, &String)> {
    let Some(zone) = &data.default_zone else {
        return Vec::new();
    };
    let prefix = format!("{zone}: ");
    let items: Vec<(&str, &String)> = data
        .rules
        .iter()
        .filter_map(|r| Some((r.strip_prefix(&prefix)?, r)))
        .collect();
    if items.iter().any(|(item, _)| item.starts_with("sources:")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (item, rule) in items {
        if item == "target: ACCEPT" {
            // 全部のポートに届く
            out.push(("Anywhere".to_owned(), rule));
        } else if let Some(ports) = item.strip_prefix("ports: ") {
            out.extend(ports.split(' ').map(|p| (p.replace('-', ":"), rule)));
        } else if let Some(rich) = item.strip_prefix("rule ")
            && rich.ends_with(" accept")
            && !rich.contains("source ")
            && let (Some(port), Some(proto)) = (quoted(rich, "port="), quoted(rich, "protocol="))
        {
            out.push((format!("{}/{proto}", port.replace('-', ":")), rule));
        }
    }
    out
}

/// `port port="9090" protocol="tcp"` の、名前の付いた値
fn quoted<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.split(' ')
        .find_map(|w| w.strip_prefix(name)?.strip_prefix('"')?.strip_suffix('"'))
}

/// `22/tcp ALLOW IN Anywhere` のように、どこからでも届く規則のポート
fn open_to_all(rule: &str) -> Option<&str> {
    let (to, from) = rule
        .split_once(" ALLOW IN ")
        .or_else(|| rule.split_once(" LIMIT IN "))?;
    // `2222/tcp on tailscale0` のように、届く口を絞ったものは除く
    (from.starts_with("Anywhere") && !to.contains(" on ")).then(|| to.trim_end_matches(" (v6)"))
}

/// ufw の `22,80:90/tcp` や `22` が、`22/tcp` の形のポートを含むか
fn covers(rule: &str, port: &str) -> bool {
    let (Some((number, proto)), (rule_ports, rule_proto)) = (
        port.split_once('/'),
        rule.split_once('/')
            .map_or((rule, None), |(p, r)| (p, Some(r))),
    ) else {
        return false;
    };
    let Ok(number) = number.parse::<u16>() else {
        return false;
    };
    // `Anywhere` は全部のポート
    rule_ports == "Anywhere"
        || (rule_proto.is_none_or(|r| r == proto)
            && rule_ports.split(',').any(|part| {
                let (from, to) = part.split_once(':').unwrap_or((part, part));
                matches!((from.parse::<u16>(), to.parse::<u16>()), (Ok(a), Ok(b)) if (a..=b).contains(&number))
            }))
}
