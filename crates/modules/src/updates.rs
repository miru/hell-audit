//! 残っているパッケージの更新と、再起動待ち。Ubuntu は apt、RHEL 系は dnf。
//!
//! どちらも手元にある一覧だけを見る (root のまま外へ取りに行かない)。一覧を新しくするのは
//! OS のタイマーの仕事で、止まっていれば `updates_metadata_stale` で知らせる。
//!
//! ほかに、古いライブラリを使ったまま動いているサービス (needrestart、needs-restarting)、
//! どのリポジトリにも無いパッケージ、この 24 時間に入れ替えたパッケージを見る。

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use time::format_description::well_known::Iso8601;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Updates;

static MANIFEST: Manifest = Manifest {
    id: "updates",
    version: 2,
    title: "残っているパッケージの更新と再起動待ち (apt、dnf)",
    commands: &[
        "apt",
        "apt-mark",
        "dnf",
        "rpm",
        "needs-restarting",
        "needrestart",
        "date",
    ],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub manager: String,
    pub packages: Vec<Package>,
    pub held: Vec<String>,
    /// どれがセキュリティ更新かを、このサーバーで見分けられるか
    pub security_known: bool,
    /// 調べられなければ無し
    pub reboot_required: Option<bool>,
    /// パッケージの一覧を最後に新しくしてからの時間。分からなければ無し
    pub metadata_age_hours: Option<f64>,
    /// 更新の後、起動し直すのを待っているもの。調べられなければ無し
    pub restart: Option<Restart>,
    /// 設定したどのリポジトリにも無いパッケージ (更新が届かない)。調べられなければ無し
    pub without_source: Option<BTreeSet<String>>,
    /// この 24 時間に入れ替えたパッケージ。`install`、`upgrade`、`remove` などごとの名前。
    /// 記録を読めなければ無し
    pub activity: Option<BTreeMap<String, BTreeSet<String>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Restart {
    /// 古いライブラリを使ったまま動いているサービス
    pub services: BTreeSet<String>,
    /// 入れた版と違うカーネルで動いている (`動いている版 -> 入れた版`)。needrestart だけが分かる
    pub kernel: Option<String>,
    /// CPU のマイクロコードが古いまま。needrestart だけが分かる
    pub microcode: bool,
    /// 古いものを使ったまま動いているコンテナの数
    pub containers: u32,
}

impl Restart {
    /// 起動し直しを待っているもの。サービスの名前と `カーネル`、`マイクロコード`
    fn items(&self) -> BTreeSet<String> {
        let mut items = self.services.clone();
        if self.kernel.is_some() {
            items.insert("カーネル".into());
        }
        if self.microcode {
            items.insert("マイクロコード".into());
        }
        items
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    /// `名前.アーキテクチャ`
    pub name: String,
    pub from: Option<String>,
    pub to: String,
    pub security: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 同じセキュリティ更新が、この回数だけ続けて残っていたら warning にする
    security_pending_reports: usize,
    metadata_max_age_hours: f64,
    /// 同じサービスが、この回数だけ続けて再起動を待っていたら warning にする
    restart_pending_reports: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            security_pending_reports: 3,
            metadata_max_age_hours: 72.0,
            restart_pending_reports: 3,
        }
    }
}

const QUERY_FORMAT: &str = "%{name}|%{arch}|%{evr}\\n";

impl Module for Updates {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        let needed = match host.os().family {
            OsFamily::Debian => "apt",
            _ => "dnf",
        };
        if host.has_command(needed) {
            Availability::Ready
        } else {
            Availability::Missing(format!("{needed} が無い"))
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        match host.os().family {
            OsFamily::Debian => collect_apt(host),
            _ => collect_dnf(host),
        }
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let mut data = match raw.require("manager")? {
            "apt" => parse_apt(raw)?,
            _ => parse_dnf(raw)?,
        };
        data.manager = raw.require("manager")?.to_owned();
        data.metadata_age_hours = raw
            .get("metadata_age_seconds")
            .and_then(|s| s.parse::<u32>().ok())
            .map(|s| (f64::from(s) / 360.0).round() / 10.0);
        data.restart = match (raw.get("needrestart"), raw.get("needs_restarting")) {
            (Some(text), _) => parse_needrestart(text),
            (None, Some(text)) => Some(parse_needs_restarting(text)),
            (None, None) => None,
        };
        // 一覧が無いと、全部のパッケージが「どこにも無い」に見える
        if data.metadata_age_hours.is_some() {
            data.without_source = match (raw.get("apt_installed"), raw.get("extras")) {
                (Some(text), _) => Some(parse_apt_local(text)),
                (None, Some(text)) => Some(parse_dnf_extras(text)),
                (None, None) => None,
            };
        }
        data.activity = parse_activity(raw)?;
        let count = |n: usize| u32::try_from(n).ok();
        let security = data.packages.iter().filter(|p| p.security).count();
        Ok(Facts::new(&data)?
            .metric("updates", count(data.packages.len()))
            .metric("security_updates", count(security)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = security_findings(&data, input, policy.security_pending_reports);
        if !data.security_known {
            let message = "どれがセキュリティ更新かを、このサーバーでは見分けられない";
            out.push(Finding::new(
                Severity::Warning,
                "security_updates_unknown",
                "",
                message,
            ));
        }
        match data.reboot_required {
            Some(true) => {
                let message = "更新を反映するための再起動が残っている";
                out.push(Finding::new(
                    Severity::Warning,
                    "reboot_required",
                    "",
                    message,
                ));
            }
            Some(false) => {}
            None => {
                let message = "再起動が要るか調べられない (RHEL 系では needs-restarting が要る)";
                out.push(Finding::new(Severity::Info, "reboot_unknown", "", message));
            }
        }
        match data.metadata_age_hours {
            Some(age) if age > policy.metadata_max_age_hours => out.push(Finding::new(
                Severity::Warning,
                "updates_metadata_stale",
                "",
                format!("パッケージの一覧が {age} 時間前のまま。更新の有無を信用できない"),
            )),
            Some(_) => {}
            None => out.push(Finding::new(
                Severity::Info,
                "updates_metadata_unknown",
                "",
                "パッケージの一覧をいつ新しくしたか分からない",
            )),
        }
        out.extend(restart_findings(
            &data,
            input,
            policy.restart_pending_reports,
        ));
        if let Some(names) = data.without_source.as_ref().filter(|n| !n.is_empty()) {
            let shown: Vec<&str> = names.iter().map(String::as_str).collect();
            let message = format!(
                "設定したどのリポジトリにも無いパッケージ (更新が届かない) が {} 件: {}",
                names.len(),
                list(&shown)
            );
            out.push(Finding::new(
                Severity::Info,
                "package_without_source",
                "",
                message,
            ));
        }
        if let Some(activity) = data.activity.as_ref().filter(|a| !a.is_empty()) {
            let parts: Vec<String> = activity
                .iter()
                .map(|(action, names)| {
                    let shown: Vec<&str> = names.iter().map(String::as_str).collect();
                    let more = if names.len() >= MAX_ACTIVITY {
                        " 以上"
                    } else {
                        ""
                    };
                    format!("{action} {}{more} 件 ({})", names.len(), list(&shown))
                })
                .collect();
            let message = format!("この 24 時間のパッケージの入れ替え: {}", parts.join("。"));
            out.push(Finding::new(
                Severity::Info,
                "package_activity",
                "",
                message,
            ));
        }
        Ok(out)
    }
}

/// 起動し直しを待っているもの。前の報告から続けて待っているものだけを warning にする
fn restart_findings(data: &Data, input: &EvalInput<'_>, reports: usize) -> Vec<Finding> {
    let Some(restart) = &data.restart else {
        let message = "サービスが起動し直しを待っているか調べられない (needrestart か needs-restarting が要る)";
        return vec![Finding::new(Severity::Info, "restart_unknown", "", message)];
    };
    let current = restart.items();
    let before = reports.saturating_sub(1);
    let past: Vec<BTreeSet<String>> = input
        .history
        .iter()
        .take(before)
        .filter_map(|f| f.typed::<Data>().ok())
        .filter_map(|d| d.restart.map(|r| r.items()))
        .collect();
    let (pending, fresh): (Vec<&str>, Vec<&str>) = current
        .iter()
        .map(String::as_str)
        .partition(|item| past.len() == before && past.iter().all(|p| p.contains(*item)));
    let detail = |items: &[&str]| {
        let mut text = list(items);
        if let Some(kernel) = restart
            .kernel
            .as_ref()
            .filter(|_| items.contains(&"カーネル"))
        {
            text += &format!("。カーネルは {kernel}");
        }
        if restart.containers > 0 {
            text += &format!("。古いものを使っているコンテナ {} 個", restart.containers);
        }
        text
    };
    let mut out = Vec::new();
    if !pending.is_empty() {
        let message = format!(
            "更新の後、{reports} 回続けて起動し直しを待っている ({} 件): {}",
            pending.len(),
            detail(&pending)
        );
        out.push(Finding::new(
            Severity::Warning,
            "restart_pending",
            "",
            message,
        ));
    }
    if !fresh.is_empty() {
        let message = format!(
            "更新の後、起動し直しを待っている ({} 件): {}",
            fresh.len(),
            detail(&fresh)
        );
        out.push(Finding::new(Severity::Info, "restart_needed", "", message));
    }
    out
}

fn list(names: &[&str]) -> String {
    let shown = names
        .iter()
        .take(20)
        .copied()
        .collect::<Vec<_>>()
        .join("、");
    match names.len().saturating_sub(20) {
        0 => shown,
        more => format!("{shown} ほか {more} 件"),
    }
}

fn security_findings(data: &Data, input: &EvalInput<'_>, reports: usize) -> Vec<Finding> {
    let names = |d: &Data| -> BTreeSet<String> {
        d.packages
            .iter()
            .filter(|p| p.security)
            .map(|p| p.name.clone())
            .collect()
    };
    let current = names(data);
    let before = reports.saturating_sub(1);
    let past: Vec<BTreeSet<String>> = input
        .history
        .iter()
        .take(before)
        .filter_map(|f| f.typed::<Data>().ok())
        .map(|d| names(&d))
        .collect();
    let (pending, fresh): (Vec<_>, Vec<_>) = current
        .iter()
        .map(String::as_str)
        .partition(|name| past.len() == before && past.iter().all(|p| p.contains(*name)));
    let mut out = Vec::new();
    if !pending.is_empty() {
        out.push(Finding::new(
            Severity::Warning,
            "security_updates_pending",
            "",
            format!(
                "セキュリティ更新が {reports} 回続けて残っている ({} 件): {}",
                pending.len(),
                list(&pending)
            ),
        ));
    }
    if !fresh.is_empty() {
        out.push(Finding::new(
            Severity::Info,
            "security_updates_available",
            "",
            format!(
                "セキュリティ更新がある ({} 件): {}",
                fresh.len(),
                list(&fresh)
            ),
        ));
    }
    out
}

fn unreadable(line: &str) -> ModuleError {
    ModuleError::Parse(format!("パッケージの行: {}", clean(line, 100)))
}

fn age_seconds(at: Option<SystemTime>) -> Option<String> {
    let age = SystemTime::now()
        .duration_since(at?)
        .unwrap_or(Duration::ZERO);
    Some(age.as_secs().to_string())
}

// --- Ubuntu ---

fn collect_apt(host: &HostCtx) -> Result<RawOutput, ModuleError> {
    let list = CommandSpec::new("apt")
        .args(["list", "--upgradable"])
        .timeout(Duration::from_secs(180));
    let stamp = host
        .modified("/var/lib/apt/periodic/update-success-stamp")
        .max(host.modified("/var/lib/apt/periodic/update-stamp"));
    let reboot = host.exists("/run/reboot-required") || host.exists("/var/run/reboot-required");
    let raw = RawOutput::new()
        .with("manager", "apt")
        .with("upgradable", host.run(list)?.stdout)
        .with_ok(
            "held",
            host.run(CommandSpec::new("apt-mark").arg("showhold"))
                .map(|o| o.stdout),
        )
        .with("reboot", if reboot { "yes" } else { "no" })
        .with_some("metadata_age_seconds", age_seconds(stamp));
    let installed = CommandSpec::new("apt")
        .args(["list", "--installed"])
        .timeout(Duration::from_secs(180));
    let mut raw = raw.with_ok("apt_installed", host.run(installed).map(|o| o.stdout));
    if host.has_command("needrestart") {
        // -r l: 一覧を出すだけで、起動し直さない
        let list = CommandSpec::new("needrestart")
            .args(["-b", "-r", "l"])
            .timeout(Duration::from_secs(300));
        raw = raw.with_ok("needrestart", host.run(list).map(|o| o.stdout));
    }
    // dpkg の記録の時刻は、サーバーの時間帯で書かれている
    let offset = host.run(CommandSpec::new("date").arg("+%z"));
    raw = raw.with_ok("offset", offset.map(|o| o.stdout));
    read_log(host, raw, "dpkg_log", &DPKG_LOGS)
}

/// 古いものから
const DPKG_LOGS: [&str; 2] = ["/var/log/dpkg.log.1", "/var/log/dpkg.log"];
/// RHEL 9 の dnf 4 だけが書く。dnf 5 (RHEL 10) は別の場所に書くので、まだ読まない
const DNF_LOGS: [&str; 2] = ["/var/log/dnf.rpm.log.1", "/var/log/dnf.rpm.log"];
const MAX_LOG: u64 = 16 * 1024 * 1024;

/// 有るものをつないで読む。1 つも無ければ入れない (入れ替えの記録は分からない)
fn read_log(
    host: &HostCtx,
    raw: RawOutput,
    name: &'static str,
    paths: &[&'static str],
) -> Result<RawOutput, ModuleError> {
    let mut log = String::new();
    let mut found = false;
    for path in paths {
        if host.exists(path) {
            found = true;
            let (text, _) = host.read_tail(path, MAX_LOG)?;
            log.push_str(&text);
            if !log.ends_with('\n') {
                log.push('\n');
            }
        }
    }
    let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
    Ok(if found {
        raw.with(name, log).with("now", now)
    } else {
        raw
    })
}

fn parse_apt(raw: &RawOutput) -> Result<Data, ModuleError> {
    Ok(Data {
        packages: raw
            .require("upgradable")?
            .lines()
            .filter(|l| l.contains("[upgradable from: "))
            // 読めない行を捨てると、残っている更新を見落とす
            .map(|l| parse_apt_line(l).ok_or_else(|| unreadable(l)))
            .collect::<Result<_, _>>()?,
        held: raw
            .get("held")
            .unwrap_or_default()
            .lines()
            .map(|l| clean(l, 100))
            .filter(|l| !l.is_empty())
            .collect(),
        security_known: true,
        reboot_required: raw.get("reboot").map(|r| r == "yes"),
        ..Data::default()
    })
}

/// `openssl/resolute-updates,resolute-security 3.5.5-1ubuntu3.9 amd64 [upgradable from: 3.5.5-1ubuntu3.8]`
fn parse_apt_line(line: &str) -> Option<Package> {
    let (left, from) = line.split_once(" [upgradable from: ")?;
    let mut words = left.split_whitespace();
    let (name, suites) = words.next()?.split_once('/')?;
    let (to, arch) = (words.next()?, words.next()?);
    Some(Package {
        name: clean(&format!("{name}.{arch}"), 120),
        from: Some(clean(from.trim_end().trim_end_matches(']'), 80)),
        to: clean(to, 80),
        security: suites
            .split(',')
            .any(|s| s.ends_with("-security") || s.contains("-security/")),
    })
}

// --- RHEL 系 ---

fn collect_dnf(host: &HostCtx) -> Result<RawOutput, ModuleError> {
    // -C: 手元の一覧だけを使う
    let query = |security: bool| {
        CommandSpec::new("dnf")
            .args(["-q", "-C", "repoquery", "--upgrades"])
            .args(security.then_some("--security"))
            .args(["--qf", QUERY_FORMAT])
            .timeout(Duration::from_secs(300))
    };
    let installed = CommandSpec::new("rpm").args(["-qa", "--qf", "%{NAME}|%{ARCH}|%{EVR}\\n"]);
    // dnf は、中身が変わっていなければ一部のファイルの時刻だけを新しくするので、全部のうち最新を見る
    let stamp = host
        .newest_modified("/var/cache/dnf", "repodata")
        .max(host.newest_modified("/var/cache/libdnf5", "repodata"));
    let raw = RawOutput::new()
        .with("manager", "dnf")
        // CentOS Stream のリポジトリは、どれがセキュリティ更新かの情報 (updateinfo) を配っていない
        .with(
            "advisories",
            if host.os().id == "centos" {
                "no"
            } else {
                "yes"
            },
        )
        .with("upgradable", host.run(query(false))?.stdout)
        // 取れなければ「セキュリティ更新は 0 件」ではなく失敗にする
        .with("security", host.run(query(true))?.stdout)
        .with_ok("installed", host.run(installed).map(|o| o.stdout))
        .with_some("metadata_age_seconds", age_seconds(stamp));
    // どのリポジトリにも無いもの。-C で手元の一覧と比べる
    let extras = CommandSpec::new("dnf")
        .args(["-q", "-C", "list", "--extras"])
        .timeout(Duration::from_secs(300));
    let mut raw = raw.with_ok("extras", host.run(extras).map(|o| o.stdout));
    if host.has_command("needs-restarting") {
        // 終了コード 1 は「再起動が要る」
        let reboot = CommandSpec::new("needs-restarting")
            .arg("-r")
            .ok_codes(&[0, 1]);
        let services = CommandSpec::new("needs-restarting")
            .arg("-s")
            .timeout(Duration::from_secs(300));
        raw = raw
            .with_ok("reboot", host.run(reboot).map(|o| o.stdout))
            .with_ok("needs_restarting", host.run(services).map(|o| o.stdout));
    }
    read_log(host, raw, "dnf_log", &DNF_LOGS)
}

fn parse_dnf(raw: &RawOutput) -> Result<Data, ModuleError> {
    let security = parse_rpm_list(raw.require("security")?)?;
    let upgradable = parse_rpm_list(raw.require("upgradable")?)?;
    let installed = parse_rpm_list(raw.get("installed").unwrap_or_default())?;
    let packages = upgradable
        .iter()
        .map(|(name, versions)| Package {
            name: name.clone(),
            // カーネルのように複数の版が入っているものは、どれからとは言えない
            from: match installed.get(name).map(Vec::as_slice) {
                Some([one]) => Some(one.clone()),
                _ => None,
            },
            to: versions.last().cloned().unwrap_or_default(),
            security: security.contains_key(name),
        })
        .collect();
    Ok(Data {
        packages,
        security_known: raw.get("advisories") == Some("yes"),
        reboot_required: raw.get("reboot").and_then(|text| {
            if text.contains("Reboot is required") {
                Some(true)
            } else if text.contains("Reboot should not be necessary") {
                Some(false)
            } else {
                None
            }
        }),
        ..Data::default()
    })
}

/// `名前|アーキテクチャ|版` の行を、`名前.アーキテクチャ` ごとにまとめる
fn parse_rpm_list(text: &str) -> Result<BTreeMap<String, Vec<String>>, ModuleError> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split('|');
        let (Some(name), Some(arch), Some(evr), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(unreadable(line));
        };
        out.entry(clean(&format!("{name}.{arch}"), 120))
            .or_default()
            .push(clean(evr, 80));
    }
    Ok(out)
}

// --- 再起動待ち、リポジトリに無いもの、入れ替えの記録 ---

/// systemd のユニットの名前として読めるか
fn is_unit(name: &str) -> bool {
    (1..=120).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '-' | '\\'))
}

/// `needrestart -b` の `NEEDRESTART-SVC: nginx.service` など。読めなければ無し
fn parse_needrestart(text: &str) -> Option<Restart> {
    let mut restart = Restart::default();
    let (mut version, mut status, mut running, mut expected) = (false, None, "", "");
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "NEEDRESTART-VER" => version = true,
            // 0 分からない、1 新しい、2 と 3 は入れたカーネルと違う
            "NEEDRESTART-KSTA" => status = value.parse::<u8>().ok(),
            "NEEDRESTART-KCUR" => running = value,
            "NEEDRESTART-KEXP" => expected = value,
            // 0 分からない、1 新しい、2 古い
            "NEEDRESTART-UCSTA" => restart.microcode = value == "2",
            "NEEDRESTART-SVC" if is_unit(value) => {
                restart.services.insert(value.to_owned());
            }
            "NEEDRESTART-CONT" => restart.containers += 1,
            _ => {}
        }
    }
    if matches!(status, Some(2 | 3)) {
        restart.kernel = Some(clean(&format!("{running} -> {expected}"), 200));
    }
    version.then_some(restart)
}

/// `needs-restarting -s` は 1 行に 1 つのサービス
fn parse_needs_restarting(text: &str) -> Restart {
    let services = text
        .lines()
        .map(str::trim)
        .filter(|l| is_unit(l))
        .map(str::to_owned)
        .collect();
    Restart {
        services,
        ..Restart::default()
    }
}

/// `apt list --installed` の `name/now 1.0 amd64 [installed,local]`
fn parse_apt_local(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once('/')?;
            let flags = rest.rsplit_once('[')?.1.trim_end().strip_suffix(']')?;
            flags
                .split(',')
                .any(|f| f == "local")
                .then(|| clean(name, 100))
        })
        .collect()
}

/// `dnf list --extras` の `name.arch  1.0-1.el9  @commandline`
fn parse_dnf_extras(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [name, _, _] = words.as_slice() else {
                return None;
            };
            name.contains('.').then(|| clean(name, 120))
        })
        .collect()
}

/// 1 つの操作で名前を残す上限
const MAX_ACTIVITY: usize = 200;

fn parse_activity(
    raw: &RawOutput,
) -> Result<Option<BTreeMap<String, BTreeSet<String>>>, ModuleError> {
    let since = || -> Result<OffsetDateTime, ModuleError> {
        let now: i64 = raw
            .require("now")?
            .parse()
            .map_err(|_| ModuleError::Parse("時刻".into()))?;
        OffsetDateTime::from_unix_timestamp(now - 24 * 60 * 60)
            .map_err(|_| ModuleError::Parse("時刻".into()))
    };
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add = |action: &str, name: Option<String>| {
        if let Some(name) = name {
            let names = found.entry(action.to_owned()).or_default();
            if names.len() < MAX_ACTIVITY {
                names.insert(name);
            }
        }
    };
    if let Some(log) = raw.get("dpkg_log") {
        let Some(offset) = raw.get("offset").and_then(|o| {
            UtcOffset::parse(
                o.trim(),
                format_description!("[offset_hour sign:mandatory][offset_minute]"),
            )
            .ok()
        }) else {
            // 時間帯が分からないと、24 時間の窓を決められない
            return Ok(None);
        };
        let since = since()?;
        for line in log.lines() {
            // `2026-12-15 06:09:24 upgrade libc6:amd64 2.43-1 2.43-2`
            let words: Vec<&str> = line.split_whitespace().collect();
            let [day, clock, action, package, ..] = words.as_slice() else {
                continue;
            };
            if !matches!(*action, "install" | "upgrade" | "remove" | "purge") {
                continue;
            }
            let at = PrimitiveDateTime::parse(
                &format!("{day} {clock}"),
                format_description!("[year]-[month]-[day] [hour]:[minute]:[second]"),
            );
            if at.is_ok_and(|at| at.assume_offset(offset) >= since) {
                let name = package.split(':').next().unwrap_or_default();
                add(action, is_package(name).then(|| name.to_owned()));
            }
        }
        return Ok(Some(found));
    }
    if let Some(log) = raw.get("dnf_log") {
        let since = since()?;
        for line in log.lines() {
            // `2026-12-13T23:32:31+0000 SUBDEBUG Installed: aide-0.19.2-7.el9.aarch64`
            let mut words = line.split_whitespace();
            let (Some(stamp), Some(_), Some(action), Some(package)) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                continue;
            };
            let action = match action {
                "Installed:" => "install",
                "Upgrade:" => "upgrade",
                "Downgrade:" => "downgrade",
                "Erase:" | "Erased:" | "Removed:" => "remove",
                "Reinstall:" => "reinstall",
                // `Upgraded:` などは、入れ替えた前の版
                _ => continue,
            };
            let at = OffsetDateTime::parse(stamp, &Iso8601::DEFAULT).or_else(|_| {
                OffsetDateTime::parse(
                    stamp,
                    format_description!(
                        "[year]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory][offset_minute]"
                    ),
                )
            });
            if at.is_ok_and(|at| at >= since) {
                add(action, rpm_name(package));
            }
        }
        return Ok(Some(found));
    }
    Ok(None)
}

fn is_package(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
}

/// `name-[epoch:]version-release.arch` の名前
fn rpm_name(nevra: &str) -> Option<String> {
    let (rest, _arch) = nevra.rsplit_once('.')?;
    let (rest, _release) = rest.rsplit_once('-')?;
    let (name, _version) = rest.rsplit_once('-')?;
    let valid = (1..=100).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-' | '_'));
    valid.then(|| name.to_owned())
}
