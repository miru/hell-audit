//! AppArmor: 動いているか、プロファイルのモード、この 24 時間に止めた操作と、止めるはずだった操作。
//!
//! enforce のプロファイルが止めた操作は `DENIED`、complain のプロファイルが記録だけした操作は
//! `ALLOWED` として残る。記録は auditd が動いていれば監査のログに、いなければカーネルのログに出る。
//! どちらかにしか出ないが、auditd を途中で止めた日もあるので両方を読み、両方にある番号は監査のログだけを数える。

use std::collections::{BTreeMap, BTreeSet, HashMap};

use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::auditd;
use hell_audit_core::tools::journal;

pub struct Apparmor;

static MANIFEST: Manifest = Manifest {
    id: "apparmor",
    version: 1,
    title: "AppArmor の状態と、止めた操作 (24 時間)",
    commands: &["journalctl"],
    families: &[OsFamily::Debian],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const AUDIT_LOG: &str = "type=AVC msg=audit(";
const KERNEL_LOG: &str = "audit: type=1400 audit(";
const DAY: i64 = 24 * 60 * 60;
/// 残す種類の数。多いものから
const MAX_KINDS: usize = 50;
/// 名前を残す complain のプロファイルの数
const MAX_NAMES: usize = 100;
/// 残すプロファイルごとの件数の数
const MAX_PROFILES: usize = 50;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub enabled: bool,
    /// モード (`enforce`、`complain` など) ごとの、読み込まれているプロファイルの数。読めなければ無し
    pub modes: Option<BTreeMap<String, u32>>,
    /// 記録だけで止めないプロファイル
    pub complain: BTreeSet<String>,
    /// 止めた操作の、プロファイルごとの数
    pub denied: BTreeMap<String, u32>,
    /// 記録だけした (enforce なら止めた) 操作の、プロファイルごとの数
    pub allowed: BTreeMap<String, u32>,
    /// 操作の種類。多いものから
    pub kinds: Vec<Kind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Kind {
    /// 止めたか。記録だけなら false
    pub denied: bool,
    pub profile: String,
    pub operation: String,
    /// ファイルのパスか、ケーパビリティの名前。無ければ空
    pub name: String,
    pub program: String,
    /// 求めた権限 (`r`、`w` など)。無ければ空
    pub mask: String,
    pub count: u32,
}

impl Module for Apparmor {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.exists(ENABLED) {
            Availability::Ready
        } else {
            Availability::Missing("カーネルに AppArmor が無い".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let mut raw = RawOutput::new()
            .with("enabled", host.read(ENABLED, 16)?)
            .with("now", now);
        if host.exists(PROFILES) {
            raw = raw.with("profiles", host.read(PROFILES, 4 * 1024 * 1024)?);
        }
        // 監査のログは大きいので、AppArmor の行だけを渡す
        let mut log = auditd::read_logs(host)?;
        if host.has_command("journalctl") && host.exists("/run/systemd/system") {
            // kernel と blocks も同じものを読む
            log.push_str(
                &host
                    .run(journal().arg("_TRANSPORT=kernel").shared())?
                    .stdout,
            );
        }
        let records: Vec<&str> = log.lines().filter(|l| l.contains("apparmor=")).collect();
        Ok(raw.with("records", records.join("\n")))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let enabled = match raw.require("enabled")?.trim() {
            "Y" => true,
            "N" => false,
            _ => return Err(ModuleError::Parse("AppArmor が有効か".into())),
        };
        let now: i64 = raw
            .require("now")?
            .parse()
            .map_err(|_| ModuleError::Parse("時刻".into()))?;
        let mut complain = BTreeSet::new();
        let modes = raw.get("profiles").map(|text| {
            let mut modes: BTreeMap<String, u32> = BTreeMap::new();
            for line in text.lines() {
                // `/usr/sbin/nginx (enforce)`。名前に空白と括弧が入ることがある
                let Some((name, mode)) = line.rsplit_once(" (") else {
                    continue;
                };
                let mode = plain(mode.trim_end_matches(')'));
                if mode == "complain" && complain.len() < MAX_NAMES {
                    complain.insert(plain(name));
                }
                *modes.entry(mode).or_default() += 1;
            }
            modes
        });
        let kinds = count(raw.require("records")?, now - DAY);
        let total = |denied: bool| -> u32 {
            kinds
                .iter()
                .filter(|k| k.denied == denied)
                .map(|k| k.count)
                .sum()
        };
        let by_profile = |denied: bool| {
            let mut counts: HashMap<String, u32> = HashMap::new();
            for kind in kinds.iter().filter(|k| k.denied == denied) {
                *counts.entry(kind.profile.clone()).or_default() += kind.count;
            }
            hell_audit_core::tools::top(counts, MAX_PROFILES)
        };
        let (denied_total, allowed_total) = (total(true), total(false));
        let data = Data {
            enabled,
            complain,
            denied: by_profile(true),
            allowed: by_profile(false),
            kinds: kinds.iter().take(MAX_KINDS).cloned().collect(),
            modes,
        };
        let in_mode = |mode: &str| {
            data.modes
                .as_ref()
                .map(|m| m.get(mode).copied().unwrap_or(0))
        };
        let (enforce, complain) = (in_mode("enforce"), in_mode("complain"));
        Ok(Facts::new(&data)?
            .metric("apparmor_denied", Some(denied_total))
            .metric("apparmor_allowed", Some(allowed_total))
            .metric("apparmor_enforce", enforce)
            .metric("apparmor_complain", complain))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        if !data.enabled {
            let message = "AppArmor が止まっている".to_owned();
            out.push(Finding::new(
                Severity::Warning,
                "apparmor_disabled",
                "",
                message,
            ));
        }
        // プロファイルごとに出す。理由の分かっているものだけを承認できるように (D71)
        for (profile, n) in &data.denied {
            let message = format!(
                "AppArmor のプロファイル {profile} が止めた操作が 24 時間に {n} 回{}",
                examples(&data.kinds, profile, true)
            );
            out.push(Finding::new(
                Severity::Warning,
                "apparmor_denied",
                profile,
                message,
            ));
        }
        for (profile, n) in &data.allowed {
            let message = format!(
                "AppArmor のプロファイル {profile} (complain) が、enforce なら止めた操作が 24 時間に {n} 回{}",
                examples(&data.kinds, profile, false)
            );
            out.push(Finding::new(
                Severity::Info,
                "apparmor_complain",
                profile,
                message,
            ));
        }
        Ok(out)
    }
}

/// `。多いもの: who の open /etc/passwd r (2 回)、…`
fn examples(kinds: &[Kind], profile: &str, denied: bool) -> String {
    let shown: Vec<String> = kinds
        .iter()
        .filter(|k| k.denied == denied && k.profile == profile)
        .take(3)
        .map(|k| {
            let what: Vec<&str> = [&k.operation, &k.name, &k.mask]
                .into_iter()
                .map(String::as_str)
                .filter(|w| !w.is_empty())
                .collect();
            format!("{} の {} ({} 回)", k.program, what.join(" "), k.count)
        })
        .collect();
    if shown.is_empty() {
        String::new()
    } else {
        format!("。多いもの: {}", shown.join("、"))
    }
}

/// 記録の中の名前は、止められたプロセスが決められる。ふつうの名前とパスの字だけの値を残す
fn plain(value: &str) -> String {
    let ok = (1..=200).contains(&value.len())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./+@:,=&-".contains(c));
    if ok {
        value.to_owned()
    } else {
        "(other)".to_owned()
    }
}

/// 監査のログの `type=AVC msg=audit(1797704690.410:1330): apparmor="DENIED" operation="open" …` と、
/// カーネルのログの `audit: type=1400 audit(1797704690.410:1330): apparmor="DENIED" …`。
/// プロファイルの読み込みの記録 (`apparmor="STATUS"`) は数えない
fn count(records: &str, since: i64) -> Vec<Kind> {
    // 1 つのシステムコールが 2 つ止められると、同じ番号の行が 2 つ出る。どちらも数える
    let audited: BTreeSet<&str> = records
        .lines()
        .filter_map(|l| Some(l.strip_prefix(AUDIT_LOG)?.split_once("): ")?.0))
        .collect();
    let mut counts: HashMap<Kind, u32> = HashMap::new();
    for line in records.lines() {
        let kernel = line.strip_prefix(KERNEL_LOG);
        let Some((id, rest)) = kernel
            .or_else(|| line.strip_prefix(AUDIT_LOG))
            .and_then(|l| l.split_once("): "))
        else {
            continue;
        };
        let recent = id
            .split('.')
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .is_some_and(|at| at >= since);
        // 0x1d より後ろは、人が読むために足された部分
        let rest = rest.split('\u{1d}').next().unwrap_or_default();
        let field = |name: &str| {
            rest.split(' ')
                .find_map(|w| w.strip_prefix(name)?.strip_prefix('='))
        };
        let denied = match field("apparmor") {
            Some("\"DENIED\"") => true,
            Some("\"ALLOWED\"") => false,
            _ => continue,
        };
        if !recent || (kernel.is_some() && audited.contains(id)) {
            continue;
        }
        let text = |name: &str| {
            field(name).map(|v| plain(auditd::decode(v).first().map_or("", String::as_str)))
        };
        let kind = Kind {
            denied,
            profile: text("profile").unwrap_or_else(|| "(other)".to_owned()),
            operation: text("operation").unwrap_or_default(),
            name: text("name").or_else(|| text("capname")).unwrap_or_default(),
            program: text("comm").unwrap_or_else(|| "(other)".to_owned()),
            mask: text("requested_mask").unwrap_or_default(),
            count: 0,
        };
        *counts.entry(kind).or_default() += 1;
    }
    let mut kinds: Vec<Kind> = counts
        .into_iter()
        .map(|(kind, count)| Kind { count, ..kind })
        .collect();
    kinds.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.cmp(b)));
    kinds
}
