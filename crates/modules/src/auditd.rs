//! カーネルの監査 (auditd): 動いているか、規則が変わっていないか、規則の名前ごとの件数。
//!
//! `ausearch` は日付の書き方がロケールで変わるので使わず、ログを直接読む。動かしたコマンドの
//! 引数には秘密が入ることがあるので、報告にはプログラムのパスと利用者だけを残す。
//! ログインの失敗は、打ち間違えたパスワードが入ることのある名前を残さず、送信元だけを数える。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::logins::is_user;
use hell_audit_core::tools::{contains, list, parse_network, top};

pub struct Auditd;

static MANIFEST: Manifest = Manifest {
    id: "auditd",
    version: 3,
    title: "カーネルの監査の状態と、規則ごとの件数、ログインと人が動かしたコマンド (24 時間)",
    commands: &["auditctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// 古いものから
const LOGS: [&str; 5] = [
    "/var/log/audit/audit.log.4",
    "/var/log/audit/audit.log.3",
    "/var/log/audit/audit.log.2",
    "/var/log/audit/audit.log.1",
    "/var/log/audit/audit.log",
];
const MAX_LOG: u64 = 64 * 1024 * 1024;
/// 残すログインと送信元の数
const MAX_LOGINS: usize = 20;
/// 残す (利用者、プログラム、root か) の組の数。超えたら、新しいコマンドの判定をしない
const MAX_COMMANDS: usize = 1000;
/// 新しいコマンドかを、前のいくつの報告と比べるか
const COMMAND_HISTORY: usize = 7;
const DAY: i64 = 24 * 60 * 60;
/// `lsmod`、`modprobe`、`insmod` などの実体
const KMOD: [&str; 4] = ["/usr/bin/kmod", "/usr/sbin/kmod", "/bin/kmod", "/sbin/kmod"];
/// 監査の `arch` ごとの、システムコールの番号
const SYSCALLS: [Syscalls; 3] = [
    // x86_64
    Syscalls {
        arch: "c000003e",
        exec: [59, 322],
        load: [175, 313],
        unload: 176,
    },
    // i386
    Syscalls {
        arch: "40000003",
        exec: [11, 358],
        load: [128, 350],
        unload: 129,
    },
    // aarch64
    Syscalls {
        arch: "c00000b7",
        exec: [221, 281],
        load: [105, 273],
        unload: 106,
    },
];

struct Syscalls {
    arch: &'static str,
    /// execve、execveat
    exec: [u32; 2],
    /// init_module、finit_module
    load: [u32; 2],
    /// delete_module
    unload: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// auditctl があるか。無ければ、ほかの値は空
    pub installed: bool,
    /// 0 は止まっている、1 は動いている、2 は動いていて、再起動まで規則を変えられない
    pub enabled: u32,
    /// 記録しきれずに捨てた数。起動してからの合計
    pub lost: u64,
    pub rules: BTreeSet<String>,
    /// 規則の名前 (`-k`) ごとの、この 24 時間の出来事
    pub keys: BTreeMap<String, Events>,
    /// 24 時間より前まで読めたか。読めていなければ、件数は少なめに出ている
    pub complete: bool,
    /// カーネルを `audit=1` で起動したか。分からなければ無し
    pub boot_param: Option<bool>,
    /// 起動してからの秒数。分からなければ無し
    pub uptime_seconds: Option<u64>,
    /// 監査の設定の変更 (規則の読み込み、止める、動かす) の数
    pub config_changes: u32,
    /// 成功したログイン (`USER_LOGIN`)。利用者と送信元ごと
    pub logins: Vec<Login>,
    /// 失敗したログインの、送信元ごとの数。利用者の名前は残さない
    pub failed_logins: BTreeMap<IpAddr, u32>,
    /// ログインした人が動かしたプログラム (execve)。ログインと関係ないものは入らない
    pub commands: Vec<Command>,
    /// 上限を超えて、残さなかった組がある
    pub commands_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Login {
    pub user: String,
    pub source: IpAddr,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Command {
    /// ログインしたときの利用者 (auid)。名前が分からなければ `uid 1000`
    pub user: String,
    pub program: String,
    /// root の権限で動いたか (euid が 0)
    pub as_root: bool,
    pub count: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Events {
    pub count: u32,
    /// そのうち、カーネルモジュールを読み込んだもの
    pub module_loads: u32,
    /// そのうち、カーネルモジュールを外したもの
    pub module_unloads: u32,
    /// そのうち、ログインと関係なく `kmod` を動かしただけのもの。lynis が `lsmod` で一覧を
    /// 見たときなどに出る。下の 2 つには数えない
    pub kmod_by_service: u32,
    /// 多いプログラム
    pub programs: BTreeMap<String, u32>,
    /// 多い利用者。ログインしたときの uid で、ログインと関係なければ `-`
    pub users: BTreeMap<String, u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 出来事があれば知らせる規則の名前
    alert_keys: Vec<String>,
    /// 再起動まで規則を変えられないようにしてあるはずか
    immutable: bool,
    /// auditd と規則が無ければ critical にするか。しなければ info
    required: bool,
    /// カーネルを `audit=1` で起動していなければ知らせるか
    boot_param: bool,
    /// ログインに失敗してよい送信元 (`100.64.0.0/10` など)。書かなければ見ない
    trusted_networks: Option<Vec<String>>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            alert_keys: Vec::new(),
            immutable: false,
            required: false,
            boot_param: true,
            trusted_networks: None,
        }
    }
}

impl Module for Auditd {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, _host: &HostCtx) -> Availability {
        // 入っていないことも、方針によっては問題なので、判定に回す
        Availability::Ready
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        if !host.has_command("auditctl") {
            return Ok(RawOutput::new().with("installed", "false"));
        }
        let auditctl = |arg: &str| host.run(CommandSpec::new("auditctl").arg(arg));
        let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let mut raw = RawOutput::new()
            .with("status", auditctl("-s")?.stdout)
            .with("rules", auditctl("-l")?.stdout)
            .with("now", now);
        let log = read_logs(host)?;
        if !log.is_empty() {
            raw = raw.with("log", log);
        }
        for (key, path) in [
            ("cmdline", "/proc/cmdline"),
            ("uptime", "/proc/uptime"),
            ("passwd", "/etc/passwd"),
        ] {
            if host.exists(path) {
                raw = raw.with(key, host.read(path, 16 * 1024 * 1024)?);
            }
        }
        Ok(raw)
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        if raw.get("installed") == Some("false") {
            let data = Data {
                installed: false,
                enabled: 0,
                lost: 0,
                rules: BTreeSet::new(),
                keys: BTreeMap::new(),
                complete: true,
                boot_param: None,
                uptime_seconds: None,
                config_changes: 0,
                logins: Vec::new(),
                failed_logins: BTreeMap::new(),
                commands: Vec::new(),
                commands_truncated: false,
            };
            return Facts::new(&data);
        }
        let status = raw.require("status")?;
        let value = |name: &str| {
            status
                .lines()
                .filter_map(|l| l.split_once(' '))
                .find(|(k, _)| *k == name)
                .and_then(|(_, v)| v.trim().parse::<u64>().ok())
                .ok_or_else(|| ModuleError::Parse(format!("auditctl -s の {name}")))
        };
        let rules = raw
            .require("rules")?
            .lines()
            .map(|l| clean(l, 500))
            .filter(|l| !l.is_empty() && l != "No rules")
            .collect();
        let now: i64 = raw
            .require("now")?
            .parse()
            .map_err(|_| ModuleError::Parse("時刻".into()))?;
        let users = users(raw.get("passwd").unwrap_or_default());
        let counted = count(raw.get("log").unwrap_or_default(), now - DAY, &users);
        let events: u32 = counted.keys.values().map(|e| e.count).sum();
        let boot_param = raw
            .get("cmdline")
            .map(|c| c.split_whitespace().any(|w| w == "audit=1"));
        let uptime_seconds = raw
            .get("uptime")
            .and_then(|u| u.split(['.', ' ']).next()?.parse().ok());
        Ok(Facts::new(&Data {
            installed: true,
            enabled: u32::try_from(value("enabled")?).unwrap_or(u32::MAX),
            lost: value("lost")?,
            rules,
            keys: counted.keys,
            complete: counted.complete,
            boot_param,
            uptime_seconds,
            config_changes: counted.config_changes,
            logins: counted.logins,
            failed_logins: counted.failed_logins,
            commands: counted.commands,
            commands_truncated: counted.commands_truncated,
        })?
        .metric("audit_events", Some(events)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let trusted = policy
            .trusted_networks
            .as_ref()
            .map(|all| {
                all.iter()
                    .map(|n| {
                        parse_network(n).ok_or_else(|| {
                            ModuleError::Parse(format!("trusted_networks の {}", clean(n, 60)))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let before = input.previous::<Data>();
        let mut out = Vec::new();
        let mut add = |severity, code, subject: &str, message: String| {
            out.push(Finding::new(severity, code, subject, message));
        };
        if !data.installed {
            let (severity, message) = if policy.required {
                (Severity::Critical, "auditd が入っていない")
            } else if before.as_ref().is_some_and(|b| b.installed) {
                (Severity::Warning, "前の報告にあった auditd が無くなった")
            } else {
                (Severity::Info, "auditd が入っていない")
            };
            add(severity, "audit_unavailable", "", message.to_owned());
            return Ok(out);
        }
        if data.enabled == 0 {
            let message = "カーネルの監査が止まっている".to_owned();
            add(Severity::Critical, "audit_disabled", "", message);
        } else if policy.immutable && data.enabled != 2 {
            let message = "監査の規則を、再起動なしで変えられる状態になっている".to_owned();
            add(Severity::Critical, "audit_not_immutable", "", message);
        }
        if data.rules.is_empty() {
            let message = "監査の規則が 1 つも無い".to_owned();
            let severity = if policy.required {
                Severity::Critical
            } else {
                Severity::Info
            };
            add(severity, "audit_no_rules", "", message);
        }
        if policy.boot_param && data.boot_param == Some(false) {
            let message =
                "カーネルを audit=1 で起動していない (auditd が動くまでの出来事が残らない)"
                    .to_owned();
            add(Severity::Warning, "audit_cmdline", "", message);
        }
        // 起動の直後は、規則を読み込んだ分が必ず出る
        if data.config_changes > 0 && data.uptime_seconds.is_some_and(|u| u >= 86_400) {
            let message = format!(
                "監査の設定の変更 (規則の読み込み、止める、動かす) が 24 時間に {} 回",
                data.config_changes
            );
            add(Severity::Warning, "audit_config_changed", "", message);
        }
        if let Some(trusted) = &trusted {
            for (source, n) in &data.failed_logins {
                if !trusted.iter().any(|t| contains(*t, *source)) {
                    let message =
                        format!("信頼する範囲の外の {source} から、ログインの失敗が {n} 回");
                    add(
                        Severity::Warning,
                        "audit_failed_login_outside_trusted",
                        &source.to_string(),
                        message,
                    );
                }
            }
        }
        // 前の報告のどれかが上限で切れていれば、見えなかっただけかもしれない
        let past: Vec<Data> = input
            .history
            .iter()
            .take(COMMAND_HISTORY)
            .filter_map(|f| f.typed().ok())
            .collect();
        if !past.is_empty() && past.iter().all(|d| d.installed && !d.commands_truncated) {
            let known: BTreeSet<(&str, &str)> = past
                .iter()
                .flat_map(|d| d.commands.iter())
                .map(|c| (c.user.as_str(), c.program.as_str()))
                .collect();
            let new: BTreeSet<String> = data
                .commands
                .iter()
                .filter(|c| !known.contains(&(c.user.as_str(), c.program.as_str())))
                .map(|c| format!("{} {}", c.user, c.program))
                .collect();
            if !new.is_empty() {
                let shown: Vec<&str> = new.iter().take(15).map(String::as_str).collect();
                let message = format!(
                    "前の {} 回の報告に無かった、人が動かしたコマンド ({} 件): {}",
                    past.len(),
                    new.len(),
                    shown.join("、")
                );
                add(Severity::Info, "new_human_command", "", message);
            }
        }
        if let Some(before) = before.filter(|b| b.installed) {
            let added = data.rules.difference(&before.rules).count();
            let removed = before.rules.difference(&data.rules).count();
            if added + removed > 0 {
                let message = format!("監査の規則が変わった (増えた {added}、減った {removed})");
                add(Severity::Warning, "audit_rules_changed", "", message);
            }
            // 起動し直すと 0 に戻るので、減っていれば今の数がそのまま増えた分
            let lost = data.lost.checked_sub(before.lost).unwrap_or(data.lost);
            if lost > 0 {
                let message = format!("監査の記録を {lost} 件、書ききれずに捨てた");
                add(Severity::Warning, "audit_events_lost", "", message);
            }
        }
        let loads_alerted = alerts_on_module_loads(&data.rules, &policy.alert_keys);
        for key in &policy.alert_keys {
            let Some(e) = data.keys.get(key) else {
                continue;
            };
            // 読み込みそのものが別に知らされるときだけ、`lsmod` などの実行を除く
            let left_out = if loads_alerted { e.kmod_by_service } else { 0 };
            let count = e.count.saturating_sub(left_out);
            if count == 0 {
                continue;
            }
            let mut message = format!("監査の規則 {key} に当たる出来事が 24 時間に {count} 回");
            if !e.programs.is_empty() {
                message += &format!(
                    "。プログラム: {}。利用者の uid: {}",
                    list(&e.programs, 5),
                    list(&e.users, 5)
                );
            }
            if e.module_loads > 0 || e.module_unloads > 0 {
                message += &format!(
                    "。カーネルモジュールの読み込み {} 回、取り外し {} 回",
                    e.module_loads, e.module_unloads
                );
            }
            if e.kmod_by_service > 0 {
                let how = if loads_alerted { "ほかに" } else { "うち" };
                message += &format!(
                    "。{how}、サービスが kmod (lsmod など) を動かしたもの {} 回",
                    e.kmod_by_service
                );
            }
            add(Severity::Warning, "audit_key_event", key, message);
        }
        if !data.complete {
            let message =
                "監査のログが 24 時間分残っていないので、件数は少なめに出ている".to_owned();
            add(Severity::Info, "audit_log_short", "", message);
        }
        Ok(out)
    }
}

/// 監査のログを、古いものからつなげたもの。無ければ空。apparmor も読む
pub(crate) fn read_logs(host: &HostCtx) -> Result<String, ModuleError> {
    let mut log = String::new();
    for path in LOGS {
        if host.exists(path) {
            let (text, _) = host.read_tail(path, MAX_LOG)?;
            log.push_str(&text);
            if !log.ends_with('\n') {
                log.push('\n');
            }
        }
    }
    Ok(log)
}

/// カーネルモジュールの読み込みを、誰によるものでも記録する規則があり、その名前が知らせる一覧に
/// あるか。`auid>=1000` などの条件が付いた規則は、サービスによる読み込みを見逃すので数えない
fn alerts_on_module_loads(rules: &BTreeSet<String>, alert_keys: &[String]) -> bool {
    let mut recorded: BTreeSet<&str> = BTreeSet::new();
    for rule in rules {
        // `-a always,exit -F arch=b64 -S init_module,finit_module -F key=modules`
        let words: Vec<&str> = rule.split_whitespace().collect();
        let [_, "always,exit" | "exit,always", options @ ..] = words.as_slice() else {
            continue;
        };
        let mut calls = Vec::new();
        let (mut everyone, mut alerted) = (true, false);
        for pair in options.chunks(2) {
            match pair {
                ["-S", names] => calls.extend(names.split(',')),
                ["-F", "arch=b64"] => {}
                ["-F", field] if field.starts_with("key=") => {
                    alerted |= alert_keys.iter().any(|k| field[4..] == **k);
                }
                _ => everyone = false,
            }
        }
        if everyone && alerted {
            recorded.extend(calls);
        }
    }
    ["init_module", "finit_module"]
        .iter()
        .all(|c| recorded.contains(c))
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Load,
    Unload,
    KmodByService,
    Other,
}

/// 知らない `arch` や読めない番号は `Other` にして、除かずに知らせる
fn classify(arch: Option<&str>, syscall: Option<&str>, program: &str, user: &str) -> Kind {
    let known = SYSCALLS.iter().find(|s| Some(s.arch) == arch);
    let (Some(known), Some(number)) = (known, syscall.and_then(|s| s.parse().ok())) else {
        return Kind::Other;
    };
    if known.load.contains(&number) {
        Kind::Load
    } else if known.unload == number {
        Kind::Unload
    } else if known.exec.contains(&number) && user == "-" && KMOD.contains(&program) {
        Kind::KmodByService
    } else {
        Kind::Other
    }
}

/// `/etc/passwd` の uid と名前
fn users(passwd: &str) -> HashMap<String, String> {
    passwd
        .lines()
        .filter_map(|l| {
            let mut parts = l.split(':');
            let name = parts.next()?;
            let uid = parts.nth(1)?;
            (is_user(name) && uid.bytes().all(|b| b.is_ascii_digit()))
                .then(|| (uid.to_owned(), name.to_owned()))
        })
        .collect()
}

fn user_name(users: &HashMap<String, String>, uid: &str) -> String {
    users
        .get(uid)
        .cloned()
        .unwrap_or_else(|| format!("uid {}", clean(uid, 20)))
}

struct Counted {
    keys: BTreeMap<String, Events>,
    complete: bool,
    config_changes: u32,
    logins: Vec<Login>,
    failed_logins: BTreeMap<IpAddr, u32>,
    commands: Vec<Command>,
    commands_truncated: bool,
}

/// `type=SYSCALL msg=audit(1733950000.123:456): … auid=1000 … exe="/usr/bin/sudo" … key="root_cmd"`
fn count(log: &str, since: i64, users: &HashMap<String, String>) -> Counted {
    struct Event<'a> {
        program: String,
        user: &'a str,
        kind: Kind,
        keys: Vec<String>,
        exec: bool,
        as_root: bool,
    }
    let mut logins: HashMap<(String, IpAddr), u32> = HashMap::new();
    let mut failed_logins: BTreeMap<IpAddr, u32> = BTreeMap::new();
    let mut complete = false;
    // 1 つの出来事は、同じ番号の何行かに分かれる
    let mut events: HashMap<&str, Event> = HashMap::new();
    let mut rule_changes: BTreeSet<&str> = BTreeSet::new();
    for line in log.lines() {
        let Some((kind, rest)) = line
            .strip_prefix("type=")
            .and_then(|l| l.split_once(" msg=audit("))
        else {
            continue;
        };
        let Some((id, rest)) = rest.split_once(')') else {
            continue;
        };
        let Some(at) = id.split('.').next().and_then(|s| s.parse::<i64>().ok()) else {
            continue;
        };
        if at < since {
            complete = true;
            continue;
        }
        match kind {
            // 規則を読み込んだ記録にも、その規則の名前が付いている
            "CONFIG_CHANGE" => {
                rule_changes.insert(id);
            }
            // `msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=? addr=192.0.2.1 terminal=ssh res=success'`
            "USER_LOGIN" => {
                let rest = rest.split('\u{1d}').next().unwrap_or_default();
                let field = |name: &str| {
                    rest.split(' ').find_map(|w| {
                        let value = w.strip_prefix(name)?.strip_prefix('=')?;
                        Some(value.trim_end_matches('\''))
                    })
                };
                let Some(source) = field("addr").and_then(|a| a.parse::<IpAddr>().ok()) else {
                    continue;
                };
                match field("res") {
                    Some("success") => {
                        let Some(uid) =
                            field("id").filter(|u| u.bytes().all(|b| b.is_ascii_digit()))
                        else {
                            continue;
                        };
                        *logins.entry((user_name(users, uid), source)).or_default() += 1;
                    }
                    Some("failed") => *failed_logins.entry(source).or_default() += 1,
                    _ => {}
                }
            }
            "SYSCALL" => {
                // 0x1d より後ろは、人が読むために足された部分
                let rest = rest.split('\u{1d}').next().unwrap_or_default();
                let field = |name: &str| {
                    rest.split(' ')
                        .find_map(|w| w.strip_prefix(name)?.strip_prefix('='))
                };
                let keys = field("key").map(decode).unwrap_or_default();
                if !keys.is_empty() {
                    let program = field("exe").map(decode).unwrap_or_default();
                    let program = program.into_iter().next().unwrap_or_default();
                    let user = match field("auid") {
                        None | Some("4294967295" | "-1" | "unset") => "-",
                        Some(uid) => uid,
                    };
                    let event = Event {
                        kind: classify(field("arch"), field("syscall"), &program, user),
                        exec: is_exec(field("arch"), field("syscall")),
                        as_root: field("euid") == Some("0"),
                        program,
                        user,
                        keys,
                    };
                    events.insert(id, event);
                }
            }
            _ => {}
        }
    }
    #[derive(Default)]
    struct Tally {
        count: u32,
        loads: u32,
        unloads: u32,
        kmod_by_service: u32,
        programs: HashMap<String, u32>,
        users: HashMap<String, u32>,
    }
    let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
    let mut commands: HashMap<(String, String, bool), u32> = HashMap::new();
    for (id, event) in &events {
        if rule_changes.contains(id) {
            continue;
        }
        if event.exec && event.user != "-" && !event.program.is_empty() {
            let user = user_name(users, event.user);
            *commands
                .entry((user, event.program.clone(), event.as_root))
                .or_default() += 1;
        }
    }
    let config_changes = u32::try_from(rule_changes.len()).unwrap_or(u32::MAX);
    for (id, event) in events {
        if rule_changes.contains(id) {
            continue;
        }
        for key in event.keys {
            let tally = tallies.entry(key).or_default();
            tally.count += 1;
            match event.kind {
                Kind::Load => tally.loads += 1,
                Kind::Unload => tally.unloads += 1,
                Kind::KmodByService => {
                    tally.kmod_by_service += 1;
                    continue;
                }
                Kind::Other => {}
            }
            *tally.programs.entry(event.program.clone()).or_default() += 1;
            *tally.users.entry(clean(event.user, 20)).or_default() += 1;
        }
    }
    let keys = tallies
        .into_iter()
        .map(|(key, tally)| {
            let events = Events {
                count: tally.count,
                module_loads: tally.loads,
                module_unloads: tally.unloads,
                kmod_by_service: tally.kmod_by_service,
                programs: top(tally.programs, 10),
                users: top(tally.users, 10),
            };
            (key, events)
        })
        .collect();
    let mut logins: Vec<Login> = logins
        .into_iter()
        .map(|((user, source), count)| Login {
            user,
            source,
            count,
        })
        .collect();
    logins.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.cmp(b)));
    logins.truncate(MAX_LOGINS);
    let mut failed: Vec<(IpAddr, u32)> = failed_logins.into_iter().collect();
    failed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    failed.truncate(MAX_LOGINS);
    let mut commands: Vec<Command> = commands
        .into_iter()
        .map(|((user, program, as_root), count)| Command {
            user,
            program,
            as_root,
            count,
        })
        .collect();
    commands.sort();
    let commands_truncated = commands.len() > MAX_COMMANDS;
    commands.truncate(MAX_COMMANDS);
    Counted {
        keys,
        complete,
        config_changes,
        logins,
        failed_logins: failed.into_iter().collect(),
        commands,
        commands_truncated,
    }
}

/// execve か execveat か
fn is_exec(arch: Option<&str>, syscall: Option<&str>) -> bool {
    let known = SYSCALLS.iter().find(|s| Some(s.arch) == arch);
    match (known, syscall.and_then(|s| s.parse::<u32>().ok())) {
        (Some(known), Some(number)) => known.exec.contains(&number),
        _ => false,
    }
}

/// `"値"` か、記号が入るときの 16 進数。名前が 2 つ以上ある規則は 0x01 でつながっている
pub(crate) fn decode(value: &str) -> Vec<String> {
    let text = if let Some(quoted) = value.strip_prefix('"') {
        quoted.trim_end_matches('"').to_owned()
    } else {
        let nibbles: Option<Vec<u32>> = value.chars().map(|c| c.to_digit(16)).collect();
        match nibbles {
            Some(n) if n.len() % 2 == 0 => {
                let bytes: Vec<u8> = n
                    .chunks(2)
                    .filter_map(|pair| match pair {
                        [high, low] => u8::try_from(high * 16 + low).ok(),
                        _ => None,
                    })
                    .collect();
                String::from_utf8_lossy(&bytes).into_owned()
            }
            // `(null)` など
            _ => return Vec::new(),
        }
    };
    text.split('\u{1}')
        .map(|t| clean(t, 200))
        .filter(|t| !t.is_empty())
        .collect()
}
