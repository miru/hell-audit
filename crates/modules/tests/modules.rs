//! 決めた出力を使った、組み込みモジュールの試験。
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;

use hell_audit_core::collect::Collector;
use hell_audit_core::policy::Policy;
use hell_audit_core::report::{CollectionError, Outcome, Report};
use hell_audit_core::runner::CommandOutput;
use hell_audit_core::testing::contract;
use hell_audit_core::testing::{FakeHost, FakeRunner};
use hell_audit_core::{EvalInput, Facts, Finding, Module, Severity, audit};
use hell_audit_modules::bundled::{aide, cargo, modsecurity, nginx, tailscale, webscan};
use hell_audit_modules::{
    access, apparmor, auditd, blocks, builtin, configs, exposure, firewall, integrity, kernel,
    logins, nftables, packages, ports, pro, updates,
};
use time::{Duration, OffsetDateTime};

const UBUNTU: (&str, &str) = (
    "/etc/os-release",
    "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\n",
);
const ROCKY: (&str, &str) = (
    "/etc/os-release",
    "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.1\"\n",
);
const PASSWD: (&str, &str) = (
    "/etc/passwd",
    "root:x:0:0:root:/root:/bin/bash\nweb:x:33:33::/srv:/usr/sbin/nologin\nalice:x:1000:1000:A:/home/alice:/bin/bash\n",
);
const GROUP: (&str, &str) = (
    "/etc/group",
    "root:x:0:\nsudo:x:27:alice\nusers:x:100:alice\n",
);
const PROC: [(&str, &str); 4] = [
    ("/proc/sys/kernel/osrelease", "7.0.0-44-generic\n"),
    ("/proc/uptime", "86400.12 1234.5\n"),
    ("/proc/loadavg", "0.10 0.20 0.30 1/234 5678\n"),
    (
        "/proc/meminfo",
        "MemTotal: 4000000 kB\nMemFree: 1 kB\nMemAvailable: 3000000 kB\nSwapTotal: 1000000 kB\nSwapFree: 900000 kB\n",
    ),
];
const DF: &str = "\
Filesystem     Type 1024-blocks     Used Available Capacity Mounted on
/dev/vda1      ext4   100000000 85000000  15000000      85% /
/dev/vdb1      xfs     50000000 47500000   2500000      95% /srv/my data
";
const DF_INODES: &str = "\
Filesystem      Inodes  IUsed   IFree IUse% Mounted on
/dev/vda1      6400000 640000 5760000   10% /
/dev/vdb1            0      0       0     - /srv/my data
";
const LYNIS: &str = "\
lynis_version=3.1.6
lynis_tests_done=260
hardening_index=72
warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|
suggestion[]=SSH-7408|Consider hardening SSH configuration|LogLevel (set INFO to VERBOSE)|-|
suggestion[]=SSH-7408|Consider hardening SSH configuration|MaxSessions (set 10 to 2)|-|
suggestion[]=SSH-7408|Consider hardening SSH configuration|MaxSessions (set 10 to 2)|-|
";

fn at(hours: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::days(20_000) + Duration::hours(hours)
}

fn base() -> FakeRunner {
    FakeRunner::new()
        .on("df -PTk", 0, DF)
        .on("df -Pi", 0, DF_INODES)
        .on("ufw status verbose", 0, "Status: active\n")
}

fn ubuntu(upgradable: &str) -> FakeRunner {
    base()
        .on("apt list --upgradable", 0, upgradable)
        .on("apt list --installed", 0, "Listing...\n")
        .on("apt-mark showhold", 0, "nginx\n")
        .on("date +%z", 0, "+0900\n")
}

fn collect(os: (&str, &str), runner: FakeRunner, hours: i64) -> Report {
    let mut files = vec![os];
    files.extend(PROC);
    files.extend([PASSWD, GROUP]);
    let host = FakeHost::new(&files).unwrap();
    Collector {
        os: host.os(),
        hostname: "liar".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(runner),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(&builtin(), &[], at(hours))
}

fn evaluate(report: &Report, history: &[Report]) -> Vec<Finding> {
    audit::evaluate(
        &builtin(),
        "web1",
        report,
        history,
        &Policy::default(),
        report.generated_at,
    )
}

fn codes(findings: &[Finding], severity: Severity) -> Vec<&str> {
    findings
        .iter()
        .filter(|f| f.severity == severity)
        .map(|f| f.code.as_str())
        .collect()
}

fn updates(report: &Report) -> updates::Data {
    match &report.modules["updates"].outcome {
        Outcome::Ok { facts } => facts.typed().unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn ubuntu_report_and_findings() {
    let list = "Listing...\n\
        openssl/resolute-updates,resolute-security 3.5.5-1ubuntu3.9 amd64 [upgradable from: 3.5.5-1ubuntu3.8]\n\
        vim/resolute-updates 2:9.1-2 amd64 [upgradable from: 2:9.1-1]\n";
    let report = collect(UBUNTU, ubuntu(list), 0);
    let data = updates(&report);
    assert_eq!(data.packages.len(), 2);
    assert_eq!(data.packages[0].name, "openssl.amd64");
    assert_eq!(data.packages[0].from.as_deref(), Some("3.5.5-1ubuntu3.8"));
    assert_eq!(
        (data.packages[0].security, data.packages[1].security),
        (true, false)
    );
    assert_eq!(
        (data.held, data.reboot_required),
        (vec!["nginx".to_owned()], Some(false))
    );

    let findings = evaluate(&report, &[]);
    assert_eq!(codes(&findings, Severity::Critical), ["disk_full"]);
    assert_eq!(codes(&findings, Severity::Warning), ["disk_high"]);
    assert_eq!(findings[0].subject, "/srv/my data");
    // 名乗った名前ではなく、監査サーバーが知っている名前になる
    assert!(
        findings
            .iter()
            .all(|f| f.host == "web1" && f.id.len() == 16)
    );
    let info = codes(&findings, Severity::Info);
    for code in [
        "module_skipped",
        "security_updates_available",
        "updates_metadata_unknown",
    ] {
        assert!(info.contains(&code), "{code} が無い: {info:?}");
    }
}

#[test]
fn security_updates_become_a_problem_when_they_stay() {
    let list = "openssl/resolute-security 2 amd64 [upgradable from: 1]\n";
    let reports: Vec<_> = (0..3)
        .map(|d| collect(UBUNTU, ubuntu(list), d * 24))
        .collect();
    let pending = |report, history| {
        codes(&evaluate(report, history), Severity::Warning).contains(&"security_updates_pending")
    };
    assert!(!pending(&reports[1], &reports[..1]));
    assert!(pending(&reports[2], &reports));
    // 間に 1 度消えていれば、数え直す
    let clean = collect(UBUNTU, ubuntu("Listing...\n"), 24);
    assert!(!pending(&reports[2], &[reports[0].clone(), clean]));
}

#[test]
fn rhel_report() {
    let runner = base()
        .on("dnf -q -C repoquery --upgrades --qf", 0, "\nkernel|x86_64|6.12.0-200.el10\n\nopenssl|x86_64|1:3.5.1-7.el10\n")
        .on("dnf -q -C repoquery --upgrades --security", 0, "openssl|x86_64|1:3.5.1-7.el10\n")
        .on("rpm -qa", 0, "kernel|x86_64|6.12.0-100.el10\nkernel|x86_64|6.12.0-124.el10\nopenssl|x86_64|1:3.5.1-4.el10\n")
        .on("needs-restarting -r", 1, "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n");
    let report = collect(ROCKY, runner, 0);
    let data = updates(&report);
    assert_eq!(
        (data.manager.as_str(), data.reboot_required),
        ("dnf", Some(true))
    );
    let [kernel, openssl] = data.packages.as_slice() else {
        panic!("{:?}", data.packages)
    };
    assert_eq!((kernel.from.as_deref(), kernel.security), (None, false));
    assert_eq!(
        (openssl.from.as_deref(), openssl.security),
        (Some("1:3.5.1-4.el10"), true)
    );
    assert!(codes(&evaluate(&report, &[]), Severity::Warning).contains(&"reboot_required"));
}

#[test]
fn a_failed_command_is_reported_and_not_read_as_no_updates() {
    let runner = base().on("dnf -q -C repoquery --upgrades --qf", 0, "").on(
        "dnf -q -C repoquery --upgrades --security",
        1,
        "",
    );
    let report = collect(ROCKY, runner, 0);
    assert!(matches!(
        report.modules["updates"].outcome,
        Outcome::Failed { .. }
    ));
    assert!(matches!(report.modules["host"].outcome, Outcome::Ok { .. }));
    let findings = evaluate(&report, &[]);
    let warnings = codes(&findings, Severity::Warning);
    assert!(warnings.contains(&"module_failed") && warnings.contains(&"collection_error"));
}

#[test]
fn an_unreadable_package_line_is_a_failure() {
    let report = collect(UBUNTU, ubuntu("openssl 2 amd64 [upgradable from: 1]\n"), 0);
    assert!(matches!(
        report.modules["updates"].outcome,
        Outcome::Failed { .. }
    ));
}

fn with_lynis(report: &'static str) -> FakeRunner {
    ubuntu("")
        .on("lynis audit system --cronjob", 0, "")
        .hook(move |spec| {
            if spec.program == "lynis" {
                std::fs::write(spec.args.last().unwrap(), report).unwrap();
            }
        })
}

#[test]
fn lynis_compares_with_the_previous_report() {
    const WORSE: &str = "hardening_index=65\n\
        warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|\n\
        warning[]=FIRE-4512|iptables module(s) loaded, but no rules active|-|-|\n\
        suggestion[]=BOOT-5122|Set a password on GRUB boot loader|-|-|\n";
    let first = collect(UBUNTU, with_lynis(LYNIS), 0);
    let Outcome::Ok { facts } = &first.modules["lynis"].outcome else {
        panic!("{:?}", first.modules["lynis"])
    };
    assert_eq!(facts.metrics["suggestions"], 2.0);
    assert!(
        !codes(&evaluate(&first, &[]), Severity::Warning)
            .iter()
            .any(|c| c.starts_with("lynis"))
    );

    let second = collect(UBUNTU, with_lynis(WORSE), 24);
    let findings = evaluate(&second, &[first]);
    let lynis: Vec<_> = findings
        .iter()
        .filter(|f| f.module == "lynis")
        .map(|f| (f.code.as_str(), f.subject.as_str()))
        .collect();
    assert_eq!(
        lynis,
        [
            ("lynis_index_dropped", ""),
            ("lynis_new_warning", "FIRE-4512"),
            ("lynis_new_suggestion", "BOOT-5122"),
            ("lynis_warning", "PKGS-7392"),
        ]
    );
}

#[test]
fn an_unfinished_lynis_report_is_a_failure() {
    let report = collect(UBUNTU, with_lynis("lynis_version=3.1.6\n"), 0);
    assert!(matches!(
        report.modules["lynis"].outcome,
        Outcome::Failed { .. }
    ));
}

#[test]
fn says_so_when_it_cannot_judge() {
    let mut report = collect(UBUNTU, ubuntu(""), 0);
    report.modules.get_mut("host").unwrap().version = 99;
    report.modules.remove("lynis");
    let policy = Policy::parse("[modules.updates]\nno_such_setting = 1\n").unwrap();
    let late = report.generated_at + Duration::hours(40);
    let findings = audit::evaluate(&builtin(), "web1", &report, &[], &policy, late);
    let got: Vec<_> = findings
        .iter()
        .filter(|f| f.severity > Severity::Info)
        .map(|f| (f.code.as_str(), f.subject.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("evaluation_failed", "host"),
            ("evaluation_failed", "updates"),
            ("module_absent", "lynis"),
            ("report_stale", ""),
        ]
    );
    let early = report.generated_at - Duration::hours(1);
    let findings = audit::evaluate(&builtin(), "web1", &report, &[], &Policy::default(), early);
    assert!(codes(&findings, Severity::Warning).contains(&"report_from_future"));
}

#[test]
fn a_module_no_longer_used_is_reported_once() {
    let before = collect(UBUNTU, ubuntu(""), 0);
    let mut now = collect(UBUNTU, ubuntu(""), 1);
    assert!(matches!(before.modules["host"].outcome, Outcome::Ok { .. }));
    now.modules.get_mut("host").unwrap().outcome = Outcome::Skipped {
        reason: "systemd で動いていない".into(),
    };
    let policy = Policy::default();
    let codes_of = |report: &Report, past: &[Report]| {
        let findings = audit::evaluate(&builtin(), "web1", report, past, &policy, at(1));
        findings
            .into_iter()
            .filter(|f| f.code == "module_disappeared")
            .map(|f| (f.subject, f.severity))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        codes_of(&now, std::slice::from_ref(&before)),
        [("host".to_owned(), Severity::Warning)]
    );
    // 続けて使っていなければ、もう知らせない
    assert_eq!(codes_of(&now, std::slice::from_ref(&now)), []);
}

#[test]
fn one_host_cannot_flood_the_findings() {
    let mut report = collect(UBUNTU, ubuntu(""), 0);
    let module = report.modules.get_mut("host").unwrap();
    module.errors = (0..500)
        .map(|n| CollectionError {
            what: n.to_string(),
            error: String::new(),
        })
        .collect();
    let now = report.generated_at;
    let findings = audit::evaluate(&builtin(), "web1", &report, &[], &Policy::default(), now);
    let count = |code| findings.iter().filter(|f| f.code == code).count();
    assert_eq!(count("collection_error"), 100);
    let omitted: Vec<_> = findings
        .iter()
        .filter(|f| f.code == "findings_omitted")
        .collect();
    assert_eq!(omitted.len(), 1);
    assert_eq!(omitted[0].severity, Severity::Warning);
    assert!(
        omitted[0].message.contains("400 件"),
        "{}",
        omitted[0].message
    );
}

#[test]
fn reports_survive_json_and_reject_other_schemas() {
    let report = collect(UBUNTU, ubuntu(""), 0);
    let json = serde_json::to_vec(&report).unwrap();
    assert_eq!(Report::parse(&json).unwrap(), report);
    assert!(
        Report::parse(br#"{"schema":2}"#)
            .unwrap_err()
            .to_string()
            .contains('2')
    );
    assert!(Report::parse(b"[]").is_err());
}

#[test]
fn centos_stream_does_not_claim_to_know_security_updates() {
    let os = (
        "/etc/os-release",
        "ID=\"centos\"\nID_LIKE=\"rhel fedora\"\n",
    );
    let runner = base()
        .on("dnf -q -C repoquery --upgrades", 0, "")
        .on("rpm -qa", 0, "");
    let findings = evaluate(&collect(os, runner, 0), &[]);
    assert!(codes(&findings, Severity::Warning).contains(&"security_updates_unknown"));
    assert!(codes(&findings, Severity::Info).contains(&"reboot_unknown"));
}

/// 乗っ取られたサーバーの報告は、端末を操作する文字を所見に持ち込めない
#[test]
fn hostile_strings_are_cleaned() {
    let mut report = collect(UBUNTU, ubuntu(""), 0);
    let Outcome::Ok { facts } = &mut report.modules.get_mut("host").unwrap().outcome else {
        panic!()
    };
    facts.data["filesystems"][1]["mount"] = "/\u{1b}]0;x\u{7}\u{202e}srv".into();
    report.modules.get_mut("updates").unwrap().outcome = Outcome::Failed {
        reason: "\u{1b}[2J消した".into(),
    };
    let extra = report.modules["lynis"].clone();
    report.modules.insert("\u{1b}[0mevil".into(), extra);
    let findings = evaluate(&report, &[]);
    assert!(codes(&findings, Severity::Warning).contains(&"module_unknown"));
    for f in &findings {
        let text = format!("{}{}{}", f.code, f.subject, f.message);
        assert!(!text.contains(['\u{1b}', '\u{7}', '\u{202e}']), "{text:?}");
    }
}

#[test]
fn needs_root_and_a_supported_os() {
    let files: Vec<_> = std::iter::once(("/etc/os-release", "ID=arch\n"))
        .chain(PROC)
        .collect();
    let host = FakeHost::new(&files).unwrap();
    let mut collector = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(ubuntu("")),
        is_root: false,
        disabled: Default::default(),
    };
    let report = collector.collect(&builtin(), &[], at(0));
    assert!(
        report
            .modules
            .values()
            .all(|m| matches!(m.outcome, Outcome::Skipped { .. }))
    );

    collector.os = hell_audit_core::OsInfo::parse(UBUNTU.1);
    let report = collector.collect(&builtin(), &["host".into(), "updates".into()], at(0));
    assert!(matches!(report.modules["host"].outcome, Outcome::Ok { .. }));
    assert!(matches!(
        report.modules["updates"].outcome,
        Outcome::Failed { .. }
    ));
}

/// 1 つのモジュールだけを動かし、事実と所見を見る
fn judged(
    id: &str,
    files: &[(&str, &str)],
    runner: FakeRunner,
    policy: &str,
    past: &[Report],
) -> (Report, Vec<Finding>) {
    let mut all = vec![UBUNTU];
    all.extend(files);
    let host = FakeHost::new(&all).unwrap();
    let hours = i64::try_from(past.len()).unwrap();
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(runner),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(&builtin(), &[id.to_owned()], at(hours));
    let policy = Policy::parse(policy).unwrap();
    let modules = builtin();
    if let Outcome::Ok { facts } = &report.modules[id].outcome {
        let module = modules.get(id).unwrap();
        let huge = contract::check_huge_numbers(module, facts, &policy.module("web1", id));
        assert_eq!(huge, None);
    }
    let findings = audit::evaluate(&modules, "web1", &report, past, &policy, at(hours));
    let own = findings.into_iter().filter(|f| f.module == id);
    (report.clone(), own.collect())
}

fn judge(
    id: &str,
    files: &[(&str, &str)],
    runner: FakeRunner,
    policy: &str,
    past: &[Report],
) -> (Report, Vec<(String, String, Severity)>) {
    let (report, findings) = judged(id, files, runner, policy, past);
    let short = findings
        .into_iter()
        .map(|f| (f.code, f.subject, f.severity));
    (report, short.collect())
}

fn facts<T: serde::de::DeserializeOwned>(report: &Report, id: &str) -> T {
    match &report.modules[id].outcome {
        Outcome::Ok { facts, .. } => facts.typed().unwrap(),
        other => panic!("{other:?}"),
    }
}

fn found(code: &str, subject: &str, severity: Severity) -> (String, String, Severity) {
    (code.into(), subject.into(), severity)
}

fn failed(report: &Report, id: &str) -> bool {
    matches!(report.modules[id].outcome, Outcome::Failed { .. })
}

const SYSTEMD: (&str, &str) = ("/run/systemd/system/x", "");

#[test]
fn services() {
    const UNITS: &str = "\
nginx.service loaded active running A high performance web server
● backup.service loaded failed failed Backup
apt-daily.timer loaded active waiting Daily apt download activities
chrony.service loaded inactive dead chrony
";
    let policy = "[modules.services]\nrequired = [\"nginx.service\", \"chrony.service\", \"gone.service\", \"backup.service\"]\n";
    let runner = || FakeRunner::new().on("systemctl list-units", 0, UNITS);
    let (_, findings) = judge("services", &[SYSTEMD], runner(), policy, &[]);
    assert_eq!(
        findings,
        [
            found(
                "required_unit_inactive",
                "chrony.service",
                Severity::Critical
            ),
            found("required_unit_inactive", "gone.service", Severity::Critical),
            found("unit_failed", "backup.service", Severity::Critical),
        ]
    );
    // コンテナなど、systemd で動いていない所では使わない
    let (report, _) = judge("services", &[], runner(), "", &[]);
    assert!(matches!(
        report.modules["services"].outcome,
        Outcome::Skipped { .. }
    ));
    let empty = FakeRunner::new().on("systemctl list-units", 0, "");
    assert!(failed(
        &judge("services", &[SYSTEMD], empty, "", &[]).0,
        "services"
    ));
}

#[test]
fn ports() {
    const BEFORE: &str = "\
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=1,fd=2))
tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=2,fd=2))
tcp LISTEN 0 4096 [::]:22 [::]:* users:((\"sshd\",pid=3,fd=2))
";
    const AFTER: &str = "\
tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:((\"postgres\",pid=2,fd=2))
tcp LISTEN 0 4096 [::ffff:127.0.0.1]:8080 *:* users:((\"java\",pid=4,fd=2))
tcp LISTEN 0 4096 [::]:22 [::]:* users:((\"sshd\",pid=3,fd=2))
udp UNCONN 0 0 *:41641 *:* users:((\"tailscaled\",pid=5,fd=2))
tcp LISTEN 0 4096 0.0.0.0:4444 0.0.0.0:* users:((\"tailscaled\",pid=6,fd=3))
";
    // pid 6 は名前だけを tailscaled にした裏口
    let exe = [
        ("/proc/5/exe", "/usr/sbin/tailscaled"),
        ("/proc/6/exe", "/tmp/tailscaled"),
    ];
    let ss = |out| FakeRunner::new().on("ss -H", 0, out);
    let (before, findings) = judge("ports", &exe, ss(BEFORE), "", &[]);
    // 最初の報告は基準にするだけ
    assert_eq!(findings, []);
    // 同じポートでも、外から届くようになれば知らせる
    let (after, findings) = judge("ports", &exe, ss(AFTER), "", std::slice::from_ref(&before));
    assert_eq!(
        findings,
        [
            found("new_listening_port", "tcp/4444", Severity::Warning),
            found("new_listening_port", "tcp/5432", Severity::Warning),
        ]
    );
    let data: ports::Data = facts(&after, "ports");
    let exes: Vec<_> = data.listeners.iter().map(|l| l.exe.as_deref()).collect();
    assert!(exes.contains(&Some("/tmp/tailscaled")));

    let policy = "[modules.ports]\nallowed = [\"tcp/5432\"]\n";
    let (_, findings) = judge("ports", &exe, ss(AFTER), policy, &[]);
    assert_eq!(
        findings,
        [
            found("port_not_allowed", "tcp/22", Severity::Warning),
            found("port_not_allowed", "tcp/4444", Severity::Warning),
        ]
    );
    // 実行ファイルが分からなければ、名前が合っても見ないことにはしない
    let (_, findings) = judge("ports", &[], ss(AFTER), policy, &[]);
    assert!(findings.contains(&found("port_not_allowed", "udp/41641", Severity::Warning)));
    // 場所で書けば、その場所のものだけを見ない
    let policy = "[modules.ports]\nallowed = [\"tcp/5432\", \"tcp/22\"]\nignore_processes = [\"/tmp/tailscaled\"]\n";
    let (_, findings) = judge("ports", &exe, ss(AFTER), policy, &[]);
    assert_eq!(
        findings,
        [found("port_not_allowed", "udp/41641", Severity::Warning)]
    );
    assert!(failed(
        &judge("ports", &[], ss("tcp LISTEN\n"), "", &[]).0,
        "ports"
    ));
}

#[test]
fn time_sync() {
    let chrony = |offset: &str, leap: &str| {
        let line = format!(
            "A29FC87B,203.0.113.1,3,1796000000.1,{offset},0.1,0.1,1.0,0.0,0.1,0.01,0.001,64.0,{leap}\n"
        );
        FakeRunner::new().on("chronyc -c tracking", 0, &line)
    };
    let systemd = |value: &str| {
        FakeRunner::new().on("timedatectl show", 0, &format!("NTPSynchronized={value}\n"))
    };
    let run = |runner| judge("time", &[SYSTEMD], runner, "", &[]);
    assert_eq!(run(chrony("0.000012", "Normal")).1, []);
    // うるう秒の予告は問題ではない
    assert_eq!(run(chrony("-0.5", "Insert second")).1, []);
    let lost = [found("time_not_synchronized", "", Severity::Warning)];
    assert_eq!(run(chrony("0.0", "Not synchronised")).1, lost);
    assert_eq!(
        run(chrony("-3.5", "Normal")).1,
        [found("time_offset", "", Severity::Warning)]
    );
    assert_eq!(run(systemd("yes")).1, []);
    assert_eq!(run(systemd("no")).1, lost);
    assert!(failed(&run(systemd("")).0, "time"));
}

#[test]
fn certificates() {
    // 期限は 2036-12-10
    const PEM: &str = include_str!("fixtures/cert.pem.txt");
    let path = "/etc/letsencrypt/live/example.test/fullchain.pem";
    let (report, findings) = judge("certs", &[(path, PEM)], FakeRunner::new(), "", &[]);
    assert_eq!(findings, []);
    let at_days_left = |days: i64| {
        let now = time::macros::datetime!(2036-12-10 14:03:49 UTC)
            - Duration::days(days)
            - Duration::hours(1);
        audit::evaluate(&builtin(), "web1", &report, &[], &Policy::default(), now)
            .into_iter()
            .find(|f| f.module == "certs")
            .map(|f| (f.code, f.severity))
    };
    assert_eq!(at_days_left(22), None);
    assert_eq!(
        at_days_left(21),
        Some(("cert_expiring".into(), Severity::Warning))
    );
    assert_eq!(
        at_days_left(7),
        Some(("cert_expiring".into(), Severity::Critical))
    );
    assert_eq!(
        at_days_left(-1),
        Some(("cert_expired".into(), Severity::Critical))
    );

    let (report, _) = judge("certs", &[(path, "壊れている")], FakeRunner::new(), "", &[]);
    assert!(failed(&report, "certs"));
    // 読めない証明書があれば、残りだけを見て記録する
    let readme = ("/etc/letsencrypt/live/README", "");
    let other = ("/etc/letsencrypt/live/empty/cert.pem", "");
    let (report, _) = judge(
        "certs",
        &[(path, PEM), readme, other],
        FakeRunner::new(),
        "",
        &[],
    );
    assert!(matches!(
        report.modules["certs"].outcome,
        Outcome::Ok { .. }
    ));
    assert_eq!(report.modules["certs"].errors.len(), 1);
}

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAoiI7i/l3dCqNrJVgnD5iYJdvqb39B879Zh8u9I229y";
/// `ssh-keygen -lf` が出した、`KEY` の指紋
const KEY_FINGERPRINT: &str = "SHA256:HtjJSJoEoLnl4wUppEIY0VH95XveGO1RI0O7I0zB1H0";
const ALICE_KEYS: &str = "/home/alice/.ssh/authorized_keys";

#[test]
fn access() {
    let run = |files: &[(&str, &str)], past: &[Report]| {
        judge("access", files, FakeRunner::new(), "", past)
    };
    let plain = format!("# note\n{KEY} SECRET-COMMENT\n");
    let (before, findings) = run(&[PASSWD, GROUP, (ALICE_KEYS, &plain)], &[]);
    assert_eq!(findings, []);
    let data: access::Data = facts(&before, "access");
    let names = |set: &std::collections::BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>();
    assert_eq!(names(&data.login_users), ["alice", "root"]);
    assert_eq!(names(&data.privileged_members), ["sudo:alice"]);
    let key = data.keys.first().unwrap();
    assert_eq!(key.fingerprint, KEY_FINGERPRINT);
    assert_eq!(key.user, "alice");

    // 制限が付いただけでも、鍵の変更として知らせる。コマンドの中身とコメントは送らない
    let limited = format!(
        "restrict,command=\"echo \\\"a b\\\", SECRET-COMMAND\",from=\"203.0.113.1\" {KEY} SECRET-COMMENT\nbroken line\n"
    );
    let passwd = format!("{}eve:x:0:0::/root:/bin/sh\n", PASSWD.1);
    let files = [
        ("/etc/passwd", passwd.as_str()),
        ("/etc/group", "sudo:x:27:alice\ndocker:x:999:web\n"),
        (ALICE_KEYS, limited.as_str()),
    ];
    let (after, findings) = run(&files, std::slice::from_ref(&before));
    let data: access::Data = facts(&after, "access");
    assert_eq!(
        names(&data.keys.first().unwrap().options),
        ["command", "from", "restrict"]
    );
    assert!(!serde_json::to_string(&after).unwrap().contains("SECRET"));
    let has = |code, subject: &str, severity| findings.contains(&found(code, subject, severity));
    assert!(has("extra_root_user", "eve", Severity::Critical));
    assert!(has("login_user_added", "eve", Severity::Warning));
    assert!(has(
        "privileged_member_added",
        "docker:web",
        Severity::Warning
    ));
    assert!(has("authorized_keys_unreadable", "alice", Severity::Info));
    let old = format!("alice {KEY_FINGERPRINT} []");
    let new = format!("alice {KEY_FINGERPRINT} [command,from,restrict]");
    assert!(has("authorized_key_added", &new, Severity::Warning));
    assert!(has("authorized_key_removed", &old, Severity::Info));

    assert!(failed(
        &run(&[("/etc/passwd", "broken\n"), GROUP], &[]).0,
        "access"
    ));
}

#[test]
fn sshd() {
    const GOOD: &str = "\
port 22
permitrootlogin prohibit-password
passwordauthentication no
kbdinteractiveauthentication no
permitemptypasswords no
gatewayports no
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com
kexalgorithms mlkem768x25519-sha256,curve25519-sha256
banner /etc/SECRET
";
    let run = |out: &str, past: &[Report]| {
        judge(
            "sshd",
            &[],
            FakeRunner::new().on("sshd -T", 0, out),
            "",
            past,
        )
    };
    let (before, findings) = run(GOOD, &[]);
    assert_eq!(findings, []);
    assert!(!serde_json::to_string(&before).unwrap().contains("SECRET"));

    let bad = GOOD
        .replace("passwordauthentication no", "passwordauthentication yes")
        .replace("aes256-gcm@openssh.com", "aes128-cbc")
        .replace(".ssh/authorized_keys2", "/etc/ssh/keys/%u");
    let (_, findings) = run(&bad, std::slice::from_ref(&before));
    for (code, subject, severity) in [
        (
            "ssh_weak_setting",
            "passwordauthentication",
            Severity::Warning,
        ),
        ("ssh_weak_algorithms", "ciphers", Severity::Warning),
        ("ssh_keys_elsewhere", "authorizedkeysfile", Severity::Info),
        ("sshd_changed", "passwordauthentication", Severity::Warning),
        ("sshd_changed", "ciphers", Severity::Warning),
    ] {
        assert!(
            findings.contains(&found(code, subject, severity)),
            "{code} {subject}"
        );
    }
    assert!(failed(&run("port 22\n", &[]).0, "sshd"));
}

#[test]
fn firewall_ufw() {
    const RULES: &str = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere                   # ssh
9000:9100/tcp              ALLOW IN    Anywhere
8080/tcp on tailscale0     ALLOW IN    Anywhere
3000/tcp                   ALLOW IN    192.0.2.0/24
";
    let policy = "[modules.firewall]\ninternal_ports = [\"9090/tcp\", \"9090/udp\", \"8080/tcp\", \"3000/tcp\"]\n";
    let ufw = |out: &str| FakeRunner::new().on("ufw status verbose", 0, out);
    let (before, findings) = judge("firewall", &[], ufw(RULES), policy, &[]);
    assert_eq!(
        findings,
        [found(
            "internal_port_open",
            "9000:9100/tcp",
            Severity::Warning
        )]
    );
    // コメントだけの変更は知らせない
    let past = std::slice::from_ref(&before);
    let commented = RULES.replace("# ssh", "# other");
    assert_eq!(judge("firewall", &[], ufw(&commented), "", past).1, []);
    let opened = RULES.replace(
        "3000/tcp                   ALLOW IN    192.0.2.0/24",
        "3000/tcp  ALLOW IN  Anywhere",
    );
    assert_eq!(
        judge("firewall", &[], ufw(&opened), "", past).1,
        [found("firewall_changed", "", Severity::Warning)]
    );
    assert_eq!(
        judge("firewall", &[], ufw("Status: inactive\n"), "", past).1,
        [found("firewall_inactive", "", Severity::Critical)]
    );
    assert!(failed(
        &judge("firewall", &[], ufw("?\n"), "", &[]).0,
        "firewall"
    ));

    let missing = [found("firewall_missing", "", Severity::Warning)];
    assert_eq!(
        judge("firewall", &[], FakeRunner::new(), "", &[]).1,
        missing
    );
    let off = "[modules.firewall]\nrequired = false\n";
    assert_eq!(judge("firewall", &[], FakeRunner::new(), off, &[]).1, []);
}

#[test]
fn firewall_firewalld() {
    const ZONES: &str = "\
drop
  target: DROP
  services: 

public (default, active)
  target: default
  interfaces: eth0
  services: cockpit ssh
  ports: 
  rich rules: 
\trule family=\"ipv4\" source address=\"192.0.2.1\" accept
";
    let run = |state: i32, zones: &str, past: &[Report]| {
        let runner = FakeRunner::new().on("firewall-cmd --state", state, "").on(
            "firewall-cmd --list-all-zones",
            0,
            zones,
        );
        judge("firewall", &[], runner, "", past)
    };
    let (before, findings) = run(0, ZONES, &[]);
    assert_eq!(findings, []);
    let data: firewall::Data = facts(&before, "firewall");
    assert_eq!(
        data.rules.into_iter().collect::<Vec<_>>(),
        [
            "public: interfaces: eth0",
            "public: rule family=\"ipv4\" source address=\"192.0.2.1\" accept",
            "public: services: cockpit ssh",
            "public: target: default",
        ]
    );
    let past = std::slice::from_ref(&before);
    let opened = ZONES.replace("  ports: ", "  ports: 8080/tcp");
    assert_eq!(
        run(0, &opened, past).1,
        [found("firewall_changed", "", Severity::Warning)]
    );
    assert_eq!(
        run(252, "", past).1,
        [found("firewall_inactive", "", Severity::Critical)]
    );

    // 既定の区画で開けたポートと、送信元を絞らない rich rule は、内側だけのポートなら知らせる
    let internal = "[modules.firewall]\ninternal_ports = [\"9090/tcp\", \"5432/tcp\", \"6379/tcp\", \"3000/tcp\"]\n";
    let zones = |public: &str| {
        format!(
            "\
internal (active)
  target: default
  interfaces: tailscale0
  ports: 3000/tcp

public (default, active)
  target: {public}
  interfaces: eth0
  ports: 9000-9100/tcp
  rich rules: 
\trule family=\"ipv4\" source address=\"192.0.2.1\" port port=\"5432\" protocol=\"tcp\" accept
\trule family=\"ipv4\" port port=\"6379\" protocol=\"tcp\" accept
"
        )
    };
    let runner = |zones: &str| {
        FakeRunner::new().on("firewall-cmd --state", 0, "").on(
            "firewall-cmd --list-all-zones",
            0,
            zones,
        )
    };
    let mut findings = judge("firewall", &[], runner(&zones("default")), internal, &[]).1;
    findings.sort();
    assert_eq!(
        findings,
        [
            found("internal_port_open", "6379/tcp", Severity::Warning),
            found("internal_port_open", "9000:9100/tcp", Severity::Warning),
        ]
    );
    // 区画が全部を受け入れるなら、どのポートにも届く
    let all = judge("firewall", &[], runner(&zones("ACCEPT")), internal, &[]).1;
    assert!(all.contains(&found("internal_port_open", "Anywhere", Severity::Warning)));
    // 送信元を絞った区画は除く
    let limited = zones("default").replace("  interfaces: eth0", "  sources: 192.0.2.0/24");
    assert_eq!(
        judge("firewall", &[], runner(&limited), internal, &[]).1,
        []
    );
}

#[test]
fn docker() {
    const SOCKET: (&str, &str) = ("/run/docker.sock", "");
    let row = |name: &str, image: &str, state: &str, status: &str| {
        format!(
            "{{\"name\":\"{name}\",\"image\":\"{image}\",\"state\":\"{state}\",\"status\":\"{status}\"}}\n"
        )
    };
    let run = |out: &str, past: &[Report]| {
        let runner = FakeRunner::new().on("docker ps -a", 0, out);
        judge("docker", &[SOCKET], runner, "", past)
    };
    let before = row("web", "nginx:1", "running", "Up 2 days")
        + &row("db", "pg:17", "running", "Up 2 days (healthy)")
        + &row("job", "job:1", "exited", "Exited (0) 2 days ago")
        + &row("old", "old:1", "running", "Up 2 days");
    let (before, findings) = run(&before, &[]);
    let job = found("container_not_running", "job", Severity::Info);
    assert_eq!(findings, std::slice::from_ref(&job));

    let after = row("web", "nginx:2", "running", "Up 1 hour")
        + &row("db", "pg:17", "exited", "Exited (1) 1 hour ago")
        + &row("job", "job:1", "exited", "Exited (0) 2 days ago")
        + &row("new", "new:1", "running", "Up 1 hour (unhealthy)");
    let (_, mut findings) = run(&after, std::slice::from_ref(&before));
    findings.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    assert_eq!(
        findings,
        [
            found("container_added", "new", Severity::Warning),
            found("container_image_changed", "web", Severity::Warning),
            found("container_not_running", "db", Severity::Warning),
            job,
            found("container_removed", "old", Severity::Warning),
            found("container_unhealthy", "new", Severity::Warning),
        ]
    );
    assert!(failed(&run("not json\n", &[]).0, "docker"));
    // 入っているが動いていない
    let stopped = FakeRunner::new().on("docker ps -a", 1, "");
    assert!(matches!(
        judge("docker", &[], stopped, "", &[]).0.modules["docker"].outcome,
        Outcome::Skipped { .. }
    ));
}

#[test]
fn integrity_deb() {
    const FILES: [(&str, &str); 6] = [
        (
            "/var/lib/dpkg/info/a.list",
            "/.\n/usr/bin/a\n/bin/old\n/usr/bin/moved\n",
        ),
        ("/var/lib/dpkg/info/a.md5sums", "x"),
        ("/usr/bin/a", ""),
        ("/usr/bin/old", ""),
        ("/usr/bin/moved.real", ""),
        ("/usr/lib/systemd/system/a.service.d/x.conf", ""),
    ];
    let run = |verify: &str, files: &[(&str, &str)], past: &[Report]| {
        let runner = FakeRunner::new().on("dpkg --verify", 1, verify).on(
            "dpkg-divert --list",
            0,
            "diversion of /usr/bin/moved to /usr/bin/moved.real by a\n",
        );
        judge("integrity", files, runner, "", past)
    };
    let first = "??5?????? c /etc/a.conf\nmissing     /usr/share/doc/a\nmissing   c /etc/b.conf\n??5??????   /usr/bin/a\n";
    let (before, findings) = run(first, &FILES, &[]);
    // 最初の報告は基準にするだけ
    assert_eq!(
        findings,
        [found("package_file_modified", "", Severity::Info)]
    );
    let data: integrity::Data = facts(&before, "integrity");
    assert_eq!(data.modified.count, 1);
    assert_eq!(data.missing.count, 1);
    assert_eq!(data.config_modified.count, 1);
    assert_eq!(data.unowned.count, 0);

    let mut files = FILES.to_vec();
    files.push(("/usr/bin/dropped", ""));
    let second = format!("{first}??5??????   /usr/bin/old\n");
    let (_, findings) = run(&second, &files, std::slice::from_ref(&before));
    assert_eq!(
        findings,
        [
            found("package_file_modified", "", Severity::Warning),
            found("unowned_system_file", "", Severity::Warning),
        ]
    );
    assert!(failed(&run("garbage\n", &FILES, &[]).0, "integrity"));
    // 一覧が取れないときに、全部を持ち主無しと数えない
    assert!(failed(&run("", &[("/usr/bin/a", "")], &[]).0, "integrity"));
}

/// 方針で外すのは、書いたパスだけ。ほかに増えたファイルは、外したものがあっても知らせる
#[test]
fn integrity_expected_unowned() {
    const MASK: (&str, &str) = ("/usr/lib/systemd/system/a-cleanup.service", "");
    const LIST: (&str, &str) = ("/var/lib/dpkg/info/a.list", "/.\n/usr/bin/a\n");
    let policy =
        "[modules.integrity]\nexpected_unowned = [\"/usr/lib/systemd/system/a-cleanup.service\"]\n";
    let run = |files: &[(&str, &str)], policy: &str, past: &[Report]| {
        let runner = FakeRunner::new()
            .on("dpkg --verify", 0, "")
            .on("dpkg-divert --list", 0, "");
        judged("integrity", files, runner, policy, past)
    };
    let (first, findings) = run(&[LIST, MASK], "", &[]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "unowned_system_file");
    assert_eq!(run(&[LIST, MASK], policy, &[]).1, []);
    // 事実には残す。外すのは判定だけ
    let data: integrity::Data = facts(&first, "integrity");
    assert_eq!(data.unowned.count, 1);

    let past = std::slice::from_ref(&first);
    assert_eq!(run(&[LIST, MASK], policy, past).1, []);
    let near = "/usr/lib/systemd/system/a-cleanup.service2";
    let (second, findings) = run(&[LIST, MASK, (near, "")], policy, past);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(findings[0].message.contains(&format!("1 件 ({near})")));
    // 続いているときの数にも入れない
    let (_, findings) = run(
        &[LIST, MASK, (near, "")],
        policy,
        std::slice::from_ref(&second),
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].message.contains(&format!("1 件 ({near})")));

    // フォルダを書いても、中のファイルは外れない
    let folder = "[modules.integrity]\nexpected_unowned = [\"/usr/lib/systemd/system/\"]\n";
    assert_eq!(run(&[LIST, MASK], folder, &[]).1.len(), 1);
}

#[test]
fn integrity_rpm() {
    let runner = FakeRunner::new()
        .on(
            "rpm -Va --nodeps --noscripts",
            1,
            "S.5....T.  c /etc/ssh/sshd_config\n.M.......  g /run/x\nS.5....T.    /usr/bin/a\n",
        )
        .on("rpm -qa --list", 0, "/usr/bin/a\n");
    let report = collect(ROCKY, runner, 0);
    let data: integrity::Data = facts(&report, "integrity");
    assert_eq!(data.modified.paths.first().unwrap(), "/usr/bin/a");
    assert_eq!((data.modified.count, data.config_modified.count), (1, 1));
}

#[test]
fn logins() {
    let run = |ssh: &str, policy: &str, past: &[Report]| {
        let runner = FakeRunner::new()
            .on("journalctl --since -24h --no-pager -q -o cat -u ssh -u sshd", 0, ssh)
            .on(
                "journalctl --since -24h --no-pager -q -o cat -u tailscaled",
                0,
                "ssh-session(x): handling new SSH connection from a@example.test (100.64.0.9) to ssh-user \"bob\"\n",
            )
            .on(
                "journalctl --since -24h --no-pager -q -o cat _EXE=/usr/bin/sudo _EXE=/usr/lib/cargo/bin/sudo _EXE=/usr/bin/sudo.ws",
                0,
                "   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/SECRET\npam_unix(sudo:session): session opened\n",
            );
        judge("logins", &[SYSTEMD], runner, policy, past)
    };
    const OLD: &str =
        "Accepted publickey for alice from 192.0.2.1 port 50000 ssh2: ED25519 SHA256:x\n";
    let (before, findings) = run(OLD, "", &[]);
    // 最初の報告は基準にするだけ。Tailscale SSH のログインは、毎回知らせる
    let tailscale = found("tailscale_ssh_login", "bob 100.64.0.9", Severity::Info);
    assert_eq!(findings, std::slice::from_ref(&tailscale));
    let data: logins::Data = facts(&before, "logins");
    assert_eq!(data.accepted.len(), 2);
    assert_eq!(data.sudo["alice"], 1);

    // ユーザー名に送信元らしい文を入れても、本当の送信元を数える
    let attack = format!(
        "{OLD}Accepted publickey for alice from 198.51.100.7 port 1 ssh2: x\n\
         Invalid user SECRET from 192.0.2.99 port 1 from 203.0.113.5 port 4000\n\
         Failed password for invalid user SECRET from 203.0.113.5 port 4000 ssh2\n"
    );
    let (report, findings) = run(&attack, "", std::slice::from_ref(&before));
    assert_eq!(
        findings,
        [
            found("new_login_source", "alice 198.51.100.7", Severity::Warning),
            found("ssh_login_failures", "", Severity::Info),
            tailscale.clone(),
        ]
    );
    let data: logins::Data = facts(&report, "logins");
    assert_eq!((data.failed, data.invalid_users), (1, 1));
    assert_eq!(
        data.failed_sources.into_iter().collect::<Vec<_>>(),
        [("203.0.113.5".into(), 2)]
    );
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));

    let policy = "[modules.logins]\ntrusted_networks = [\"100.64.0.0/10\", \"198.51.100.7\"]\n";
    let (_, findings) = run(&attack, policy, &[]);
    assert!(findings.contains(&found(
        "login_outside_trusted",
        "alice 192.0.2.1",
        Severity::Warning
    )));
    assert_eq!(findings.len(), 3);
    assert!(findings.contains(&tailscale));
}

#[test]
fn blocks() {
    const KERNEL: &str = "\
[UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.5 DST=192.0.2.1 LEN=40 TTL=1 PROTO=TCP SPT=1 DPT=23 WINDOW=1
[UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.5 DST=192.0.2.1 LEN=40 TTL=1 PROTO=TCP SPT=1 DPT=22 WINDOW=1
[UFW AUDIT] IN=eth0 OUT= MAC=00 SRC=192.0.2.8 DST=192.0.2.1 LEN=40 TTL=1 PROTO=TCP SPT=1 DPT=443 WINDOW=1
[UFW BLOCK] IN= OUT=eth0 SRC=192.0.2.1 DST=192.0.2.9 LEN=40 TTL=1 PROTO=TCP SPT=443 DPT=5 WINDOW=1
[nft scanblock out] IN= OUT=eth0 SRC=192.0.2.1 DST=203.0.113.9 LEN=40 TTL=1 PROTO=UDP SPT=1 DPT=53 LEN=1
filter_IN_public_REJECT: IN=eth0 OUT= MAC=00 SRC=2001:db8::1 DST=2001:db8::2 LEN=40 PROTO=ICMPv6 TYPE=128
usb 1-1: new device IN=broken
";
    const SETS: &str = r#"{"nftables":[{"metainfo":{"version":"1.1.6"}},
        {"set":{"family":"inet","name":"ban4","table":"portscan","type":"ipv4_addr","elem":["203.0.113.5",{"elem":{"val":"203.0.113.6","timeout":1}}]}},
        {"set":{"family":"inet","name":"v4","table":"geoblock","type":"ipv4_addr"}},
        {"set":{"family":"inet","name":"scan24","table":"portscan","type":"ipv4_addr","flags":["interval"],"elem":[{"prefix":{"addr":"198.51.100.0","len":24}},{"elem":{"val":{"range":["198.51.100.10","198.51.100.20"]},"timeout":1}}]}},
        {"set":{"family":"inet","name":"allow4","table":"portscan","type":"ipv4_addr"}}]}"#;
    let policy = "[modules.blocks]\nrequired_sets = [\"inet geoblock v4\", \"inet gone v4\", \"inet portscan ban4\"]\n";
    let runner = FakeRunner::new()
        .on(
            "journalctl --since -24h --no-pager -q -o cat _TRANSPORT=kernel",
            0,
            KERNEL,
        )
        .on("nft -j list sets", 0, SETS);
    let (report, findings) = judge("blocks", &[SYSTEMD], runner, policy, &[]);
    let mut findings = findings;
    findings.sort();
    let mut expected = [
        found("blocked_traffic", "[UFW BLOCK]", Severity::Info),
        found("blocked_traffic", "filter_IN_public_REJECT", Severity::Info),
        found(
            "outbound_blocked",
            "[nft scanblock out]",
            Severity::Critical,
        ),
        found("block_set_missing", "inet gone v4", Severity::Critical),
        found("block_set_empty", "inet geoblock v4", Severity::Warning),
        found("block_sets", "", Severity::Info),
    ];
    expected.sort();
    assert_eq!(findings, expected);
    let data: blocks::Data = facts(&report, "blocks");
    let ufw = data
        .groups
        .iter()
        .find(|g| g.prefix == "[UFW BLOCK]" && g.direction == blocks::Direction::In)
        .unwrap();
    assert_eq!(ufw.count, 2);
    assert_eq!(ufw.peers["203.0.113.5"], 2);
    assert_eq!(ufw.ports["tcp/23"], 1);
    // 範囲の要素は数を分けて残し、許可の集合は空でも数を出す
    assert_eq!(data.sets.as_ref().unwrap()["inet portscan scan24"], 2);
    assert_eq!(
        data.ranges.into_iter().collect::<Vec<_>>(),
        [("inet portscan scan24".to_owned(), 2)]
    );
    let (_, findings) = judged(
        "blocks",
        &[SYSTEMD],
        FakeRunner::new()
            .on("journalctl", 0, "")
            .on("nft -j list sets", 0, SETS),
        "",
        &[],
    );
    let sets = findings.iter().find(|f| f.code == "block_sets").unwrap();
    assert_eq!(
        sets.message,
        "nftables の集合に入っている数: inet portscan ban4 (2)、inet portscan scan24 (2、うち範囲 2)。許可の集合: inet portscan allow4 (0)"
    );

    // nft が無いサーバーでも、ログは読む
    let runner = FakeRunner::new().on("journalctl", 0, "");
    let (report, findings) = judge("blocks", &[SYSTEMD], runner, "", &[]);
    assert_eq!(findings, []);
    assert_eq!(facts::<blocks::Data>(&report, "blocks").sets, None);
    let runner = FakeRunner::new()
        .on("journalctl", 0, "")
        .on("nft -j", 0, "{}");
    assert!(failed(
        &judge("blocks", &[SYSTEMD], runner, "", &[]).0,
        "blocks"
    ));
}

#[test]
fn nftables_tables() {
    // `nft -t -s list ruleset`: ufw などが書く表と、自分で書いた表。count は数え上げた値
    const TEXT: &str = "\
# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter {
\tchain ufw-user-input {
\t\ttcp dport 22 accept
\t}
}
table inet portscan {
\tset ban4 {
\t\ttype ipv4_addr
\t\tsize 65536\t# count 26
\t\tflags dynamic,timeout
\t}
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tip daddr 203.0.113.0/24 counter drop
\t}
}
";
    let json = |drops: u64| {
        format!(
            r#"{{"nftables":[{{"metainfo":{{"version":"1.1.6"}}}},
            {{"table":{{"family":"ip","name":"filter","handle":1}}}},
            {{"table":{{"family":"inet","name":"portscan","handle":2}}}},
            {{"chain":{{"family":"ip","table":"filter","name":"ufw-user-input","handle":1}}}},
            {{"chain":{{"family":"inet","table":"portscan","name":"output","handle":2,"type":"filter","hook":"output","prio":0,"policy":"accept"}}}},
            {{"set":{{"family":"inet","name":"ban4","table":"portscan","type":"ipv4_addr","handle":3}}}},
            {{"rule":{{"family":"inet","table":"portscan","chain":"output","handle":4,"expr":[
              {{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"daddr"}}}},"right":{{"prefix":{{"addr":"203.0.113.0","len":24}}}}}}}},
              {{"counter":{{"packets":{drops},"bytes":0}}}},{{"drop":null}}]}}}}]}}"#
        )
    };
    const CONF: &str = "#!/usr/sbin/nft -f\nflush ruleset\n\ntable inet portscan {\n}\n";
    let runner = |text: &str, drops: u64, enabled: i32| {
        FakeRunner::new()
            .on("nft -j -t list ruleset", 0, &json(drops))
            .on("nft -t -s list ruleset", 0, text)
            .on("systemctl is-enabled nftables.service", enabled, "")
    };
    let files = [SYSTEMD, ("/etc/nftables.conf", CONF)];
    let policy = "[modules.nftables]\nrequired_tables = [\"inet portscan\", \"inet geoblock\"]\n";
    let mut first = judge("nftables", &files, runner(TEXT, 0, 0), policy, &[]);
    first.1.sort();
    assert_eq!(
        first.1,
        [
            found("nft_table_missing", "inet geoblock", Severity::Critical),
            found(
                "nftables_flush_ruleset",
                "/etc/nftables.conf",
                Severity::Warning
            ),
        ]
    );
    let data: nftables::Data = facts(&first.0, "nftables");
    assert_eq!(data.tables["inet portscan"].sets, 1);
    assert_eq!(data.tables["inet portscan"].output_drops, 0);
    assert_eq!(data.tables["inet portscan"].rules_sha256.len(), 64);
    let conf = data.conf.unwrap();
    assert!(conf.flush_ruleset);
    assert_eq!(
        conf.tables.into_iter().collect::<Vec<_>>(),
        ["inet portscan"]
    );

    // nftables.service を使っていなければ、読み直されないので知らせない
    let past = std::slice::from_ref(&first.0);
    let off = judge("nftables", &files, runner(TEXT, 0, 1), "", past).1;
    assert_eq!(off, []);
    // 集合の数え上げと ufw の表が変わっても知らせない。落とした数が増えたら知らせる
    let counted = TEXT
        .replace("# count 26", "# count 99")
        .replace("tcp dport 22", "tcp dport 2222");
    assert_eq!(
        judge("nftables", &files, runner(&counted, 3, 1), "", past).1,
        [found("outbound_drop_counter", "", Severity::Warning)]
    );
    // 自分で書いた表の規則が変わったら知らせる
    let changed = TEXT.replace("203.0.113.0/24", "203.0.113.0/25");
    assert_eq!(
        judge("nftables", &files, runner(&changed, 0, 1), "", past).1,
        [found("nftables_changed", "", Severity::Warning)]
    );
}

#[test]
fn systemd_exposure() {
    let out = |nginx: &str| {
        format!(
            "UNIT                                 EXPOSURE PREDICATE HAPPY\n\
             auditd.service                            9.4 UNSAFE    😨\n\
             nginx.service                             {nginx} MEDIUM    😐\n\
             user@1000.service                         9.4 UNSAFE    😨\n\
             \n→ Overall exposure level for nothing: 1.0\n"
        )
    };
    let run = |nginx: &str, past: &[Report]| {
        let runner = FakeRunner::new().on("systemd-analyze security", 0, &out(nginx));
        judge("exposure", &[SYSTEMD], runner, "", past)
    };
    let (before, findings) = run("5.2", &[]);
    assert_eq!(findings, []);
    let data: exposure::Data = facts(&before, "exposure");
    assert_eq!(data.units["nginx.service"], 52);
    assert_eq!(data.units.len(), 3);
    let past = std::slice::from_ref(&before);
    assert_eq!(run("5.2", past).1, []);
    // 良くなったものは知らせない
    assert_eq!(run("4.0", past).1, []);
    assert_eq!(
        run("5.3", past).1,
        [found("systemd_exposure_increased", "", Severity::Warning)]
    );
    // 見出しが違えば、列の意味も違うかもしれない
    let runner = FakeRunner::new().on("systemd-analyze security", 0, "NAME VALUE\n");
    assert!(failed(
        &judge("exposure", &[SYSTEMD], runner, "", &[]).0,
        "exposure"
    ));
}

#[test]
fn config_files() {
    let run = |sshd: &str, extra: &[(&str, &str)], policy: &str, past: &[Report]| {
        let mut files = vec![
            ("/etc/sudoers", "root ALL=(ALL) ALL\n"),
            ("/etc/sudoers.d/admins", "%sudo ALL=(ALL) ALL\n"),
            ("/etc/ssh/sshd_config", sshd),
            ("/etc/systemd/system/app.service", "[Service]\n"),
            ("/etc/systemd/system/app.conf", "not watched\n"),
            (
                "/etc/letsencrypt/renewal/example.conf",
                "authenticator = webroot\nari_retry_after = 2026-12-15T00:00:00\n",
            ),
        ];
        files.extend(extra);
        judge("configs", &files, FakeRunner::new(), policy, past)
    };
    let (before, findings) = run("PasswordAuthentication no\n", &[], "", &[]);
    assert_eq!(findings, []);
    let data: configs::Data = facts(&before, "configs");
    assert_eq!(
        data.files.keys().collect::<Vec<_>>(),
        [
            "/etc/letsencrypt/renewal/example.conf",
            "/etc/ssh/sshd_config",
            "/etc/sudoers",
            "/etc/sudoers.d/admins",
            "/etc/systemd/system/app.service",
        ]
    );
    assert!(data.files.values().all(Option::is_some));
    let past = std::slice::from_ref(&before);
    assert_eq!(run("PasswordAuthentication no\n", &[], "", past).1, []);
    let mut findings = run(
        "PasswordAuthentication yes\n",
        &[("/etc/cron.d/job", "* * * * * root /tmp/x\n")],
        "",
        past,
    )
    .1;
    findings.sort();
    assert_eq!(
        findings,
        [
            found("config_file_changed", "/etc/cron.d/job", Severity::Warning),
            found(
                "config_file_changed",
                "/etc/ssh/sshd_config",
                Severity::Warning
            ),
        ]
    );
    let policy = "[modules.configs]\nignore = [\"/etc/ssh/\", \"/etc/cron.d/job\"]\n";
    let ignored = run(
        "PasswordAuthentication yes\n",
        &[("/etc/cron.d/job", "x\n")],
        policy,
        past,
    );
    assert_eq!(ignored.1, []);
}

/// 防御の role の設定と、手動の遮断の鍵。鍵の `from=` の中身だけが変わっても気付く
#[test]
fn config_files_of_the_defense_roles() {
    const KEY: &str = "/home/hell-block/.ssh/authorized_keys";
    let key = |from: &str| {
        format!(
            "restrict,from=\"{from}\",command=\"/usr/local/sbin/hell-defense-manual gate\" ssh-ed25519 AAAA x\n"
        )
    };
    let run = |before_conf: &str, key: &str, socket: &str, past: &[Report]| {
        let files = [
            ("/etc/hell-defense/allow.txt", "192.0.2.1\n"),
            ("/etc/hell-defense/modsecurity/before.conf", before_conf),
            (
                "/etc/hell-defense/modsecurity/crs-4.32.0/rules/a.conf",
                "x\n",
            ),
            ("/etc/hell-defense/backup/password", "secret\n"),
            ("/etc/systemd/system/hell-defense-manual.socket", socket),
            (KEY, key),
        ];
        judge("configs", &files, FakeRunner::new(), "", past)
    };
    let (before, findings) = run("a\n", &key("192.0.2.9"), "[Socket]\n", &[]);
    assert_eq!(findings, []);
    let data: configs::Data = facts(&before, "configs");
    assert_eq!(
        data.files.keys().collect::<Vec<_>>(),
        [
            "/etc/hell-defense/allow.txt",
            "/etc/hell-defense/modsecurity/before.conf",
            "/etc/systemd/system/hell-defense-manual.socket",
            KEY,
        ]
    );
    let past = std::slice::from_ref(&before);
    assert_eq!(run("a\n", &key("192.0.2.9"), "[Socket]\n", past).1, []);
    let mut findings = run("b\n", &key("0.0.0.0/0"), "[Socket]\nx\n", past).1;
    findings.sort();
    let changed = |path| found("config_file_changed", path, Severity::Warning);
    assert_eq!(
        findings,
        [
            changed("/etc/hell-defense/modsecurity/before.conf"),
            changed("/etc/systemd/system/hell-defense-manual.socket"),
            changed(KEY),
        ]
    );
}

/// `systemctl mask` は、ユニットを /dev/null へのリンクにする。読めなかったことにしない
#[test]
fn masked_units_are_not_errors() {
    let collect = |links: &[(&str, &str)]| {
        let files = [UBUNTU, ("/etc/systemd/system/app.service", "[Service]\n")];
        let host = FakeHost::new(&files).unwrap();
        for (path, target) in links {
            std::os::unix::fs::symlink(target, host.root().join(path)).unwrap();
        }
        let report = Collector {
            os: host.os(),
            hostname: "x".into(),
            agent_version: "0".into(),
            root: host.root(),
            runner: Arc::new(FakeRunner::new()),
            is_root: true,
            disabled: Default::default(),
        }
        .collect(&builtin(), &["configs".to_owned()], at(0));
        let data: configs::Data = facts(&report, "configs");
        let errors = report.modules["configs"].errors.iter();
        (data, errors.map(|e| e.what.clone()).collect::<Vec<_>>())
    };
    let (before, _) = collect(&[]);
    let mask = ("etc/systemd/system/motd-news.timer", "/dev/null");
    let (masked, errors) = collect(&[mask]);
    assert_eq!(errors, [""; 0]);
    // 空のファイルの SHA-256。systemd は空のユニットも mask として扱う
    assert_eq!(
        masked.files["/etc/systemd/system/motd-news.timer"].as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    let path = "/etc/systemd/system/motd-news.timer".to_owned();
    assert_eq!(configs::changes(&masked, &masked), []);
    assert_eq!(
        configs::changes(&before, &masked),
        [(path.clone(), "増えた")]
    );
    assert_eq!(configs::changes(&masked, &before), [(path, "無くなった")]);

    // 先が無いリンクと、ほかのデバイスへのリンクは、今までどおり読めなかったことにする
    let (broken, errors) = collect(&[
        ("etc/systemd/system/gone.service", "/nowhere/gone.service"),
        ("etc/systemd/system/zero.service", "/dev/zero"),
    ]);
    let unread = [
        "/etc/systemd/system/gone.service",
        "/etc/systemd/system/zero.service",
    ];
    assert_eq!(errors, unread);
    assert!(unread.iter().all(|path| broken.files[*path].is_none()));
}

#[test]
fn nginx_config() {
    const CONFIG: &str = r#"
# configuration file /etc/nginx/nginx.conf:
http {
    server_tokens off; # autoindex on;
    ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
    log_format main '$remote_addr "{;}" ${status}';
    include /etc/nginx/conf.d/*.conf;
}
# configuration file /etc/nginx/conf.d/site.conf:
server {
    listen 443 ssl;
    server_name secure.test www.secure.test;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    location / { proxy_set_header Authorization "SECRET"; }
}
server {
    listen 80;
    server_name secure.test;
    return 301 https://$host$request_uri;
}
server {
    listen 8080;
    server_name files.test;
    server_tokens on;
    location /pub { autoindex on; }
}
"#;
    let runner = FakeRunner::new().on("nginx -T -q", 0, CONFIG);
    let (report, findings) = judge("nginx", &[], runner, "", &[]);
    assert_eq!(
        findings,
        [
            found("nginx_autoindex", "", Severity::Warning),
            found("nginx_weak_tls", "", Severity::Warning),
            found("nginx_plain_http", "", Severity::Info),
            found("nginx_shows_version", "", Severity::Info),
        ]
    );
    let data: nginx::Data = facts(&report, "nginx");
    let names: Vec<&str> = data.servers.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        ["secure.test www.secure.test", "secure.test", "files.test"]
    );
    assert!(data.servers[0].tls && data.servers[0].hsts);
    assert!(data.servers[1].redirects_to_https);
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));
}

#[test]
fn nginx_access() {
    let format = time::macros::format_description!(
        "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] +0000"
    );
    // 窓はサーバーの今の時刻から数える
    let now = OffsetDateTime::now_utc();
    let line = |ago: i64, client: &str, path: &str, status: u16| {
        let time = (now - Duration::hours(ago)).format(format).unwrap();
        format!("{client} - - [{time}] \"GET {path} HTTP/1.1\" {status} 12 \"-\" \"SECRET\"\n")
    };
    let old = line(30, "192.0.2.1", "/.env", 200) + &line(20, "192.0.2.1", "/?token=SECRET", 200);
    let new = line(2, "203.0.113.5", "/.ENV?x", 200)
        + &line(1, "203.0.113.5", "/wp-login.php", 404)
        + &line(1, "203.0.113.6", "/site/.git/config", 403)
        // 名前に ` [` を入れても、パーセント表記にしても、探査として数える
        + &line(1, "203.0.113.7", "/.%67it/HEAD", 200).replacen(" - - ", " - x [ ", 1)
        + "broken\n";
    let files = [
        ("/var/log/nginx/access.log.1", old.as_str()),
        ("/var/log/nginx/access.log", new.as_str()),
    ];
    let runner = || FakeRunner::new().on("nginx -T -q", 0, "");
    let (report, findings) = judge("nginx", &files, runner(), "", &[]);
    assert_eq!(
        findings,
        [
            found("access_log_unreadable", "", Severity::Warning),
            found("secret_path_served", "/.env", Severity::Warning),
            found("secret_path_served", "/.git/", Severity::Warning),
            found("web_probes", "", Severity::Info),
        ]
    );
    let data: nginx::Data = facts(&report, "nginx");
    let access = data.access.unwrap();
    assert_eq!(
        (access.requests, access.unreadable, access.probes),
        (5, 1, 4)
    );
    assert_eq!(access.denied_clients["203.0.113.6"], 1);
    assert_eq!(access.probe_clients["203.0.113.5"], 2);
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));

    // 機器やアプリの名前は、区切りまで合い、エラーを返したときだけ数える
    let paths = [
        ("/GponForm/diag_Form?images/", 404, true),
        ("/blog/wp-login.php", 403, true),
        ("/pma", 444, true),
        ("/owa/", 200, false),
        ("/pma2/", 404, false),
        ("/xpma/", 404, false),
        ("/api/users", 404, false),
        ("/wp-content/uploads/a.jpg", 404, false),
        ("/boaform/admin/formLogin", 200, true),
    ];
    for (path, status, probe) in paths {
        let log = line(1, "192.0.2.1", path, status);
        let files = [("/var/log/nginx/access.log", log.as_str())];
        let (report, _) = judge("nginx", &files, runner(), "", &[]);
        let data: nginx::Data = facts(&report, "nginx");
        assert_eq!(data.access.unwrap().probes, u32::from(probe), "{path}");
    }

    // ログの形が違えば、0 件とは言わずに失敗にする
    let json = [("/var/log/nginx/access.log", "{\"a\":1}\n")];
    assert!(failed(&judge("nginx", &json, runner(), "", &[]).0, "nginx"));
}

#[test]
fn packages_deb() {
    let list = "\
installed\topenssl\topenssl\t3.5.5-1ubuntu3.8\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
installed\tlibssl3t64\topenssl\t3.5.5-1ubuntu3.8\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
config-files\told\told\t1\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
installed\ttailscale\ttailscale\t1.90.1\tExample <info@example.com>
installed\tfake\tfake\t1\tX <x@notubuntu.com>
installed\tliblzma5\txz-utils\t5.8.1-2\tSomeone <someone@example.com>
installed\tlinux-image-7.0.0-44-generic\tlinux-signed\t7.0.0-44.44\tCanonical Kernel Team <kernel-team@lists.ubuntu.com>
installed\tlinux-modules-7.0.0-44-generic\tlinux\t7.0.0-44.44\tUbuntu Kernel Team <kernel-team@lists.ubuntu.com>
installed\tlinux-modules-7.0.0-40-generic\tlinux\t7.0.0-40.40\tUbuntu Kernel Team <kernel-team@lists.ubuntu.com>
installed\tlinux-generic\tlinux-meta\t7.0.0-44.44\tUbuntu Kernel Team <kernel-team@lists.ubuntu.com>
installed\tlinux-firmware\tlinux-firmware\t2026\tUbuntu Kernel Team <kernel-team@lists.ubuntu.com>
";
    let apt = "Listing...\nliblzma5/resolute,now 5.8.1-2 amd64 [installed]\n";
    let snap = "\
Name      Version     Rev    Tracking       Publisher     Notes
certbot   5.1.0       4990   latest/stable  certbot-eff✓  classic
core24    20250526    1006   latest/stable  canonical✓    base
Bad_Name  1.0         1      latest/stable  someone       -
lxd       6.5/beta    35000  6/stable       canonical✓    -
broken
";
    let runner = FakeRunner::new()
        .on("dpkg-query -W", 0, list)
        .on("apt list ?narrow", 0, apt)
        .on("snap list", 0, snap);
    let report = collect(UBUNTU, runner, 0);
    let data: packages::Data = facts(&report, "packages");
    // 形の違う行は捨てずに数える
    let snaps = data.snaps.as_ref().unwrap();
    let installed: Vec<_> = snaps
        .installed
        .as_ref()
        .unwrap()
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    assert_eq!(installed, [("certbot", "5.1.0"), ("core24", "20250526")]);
    assert_eq!(snaps.unreadable, 3);
    let short: Vec<_> = data
        .packages
        .iter()
        .map(|p| {
            (
                p.source.as_str(),
                p.version.as_deref().unwrap(),
                p.official,
                p.kernel,
            )
        })
        .collect();
    assert_eq!(
        short,
        [
            ("fake", "1", false, false),
            ("linux-firmware", "2026", true, false),
            ("openssl", "3.5.5-1ubuntu3.8", true, false),
            ("tailscale", "1.90.1", false, false),
            ("xz-utils", "5.8.1-2", true, false),
            ("linux", "7.0.0-44.44", true, true),
        ]
    );
    // 連絡先は人の名前とアドレスなので、報告に残さない
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("example.com")
    );

    for bad in ["installed\tx\n", ""] {
        let report = collect(UBUNTU, FakeRunner::new().on("dpkg-query -W", 0, bad), 0);
        assert!(failed(&report, "packages"), "{bad:?}");
    }

    // snap があるのに一覧を取れなければ、snap が無いのと区別する
    let runner = FakeRunner::new()
        .on("dpkg-query -W", 0, list)
        .on("snap list", 1, "");
    let report = collect(UBUNTU, runner, 0);
    let data: packages::Data = facts(&report, "packages");
    assert_eq!(data.snaps.unwrap().installed, None);
    let errors = &report.modules["packages"].errors;
    assert!(errors.iter().any(|e| e.what.contains("snap")), "{errors:?}");
    let runner = FakeRunner::new().on("dpkg-query -W", 0, list).on(
        "snap list",
        0,
        "No snaps are installed yet. Try 'snap install hello-world'.\n",
    );
    let report = collect(UBUNTU, runner, 0);
    let snaps = facts::<packages::Data>(&report, "packages").snaps.unwrap();
    assert_eq!((snaps.installed.unwrap().len(), snaps.unreadable), (0, 0));
    // snap が入っていない
    let report = collect(UBUNTU, FakeRunner::new().on("dpkg-query -W", 0, list), 0);
    assert_eq!(facts::<packages::Data>(&report, "packages").snaps, None);
}

#[test]
fn packages_rpm() {
    let list = "\
openssl-libs\t1:3.5.5-1.el10\tx86_64\topenssl-3.5.5-1.el10.src.rpm\tRocky Enterprise Software Foundation\t(none)
perl-Errno\t1.38-5.el10\tx86_64\tperl-5.40-5.el10.src.rpm\tRocky Enterprise Software Foundation\t(none)
nodejs\t1:22.1-1.module+el10\tx86_64\tnodejs-22.1-1.module+el10.src.rpm\tRocky Enterprise Software Foundation\tnodejs:22:1002025:abcd
htop\t3.3-1.el10\tx86_64\thtop-3.3-1.el10.src.rpm\tFedora Project\t(none)
gpg-pubkey\t1-2\t(none)\t(none)\t(none)\t(none)
kernel-core\t7.0.0-40\tgeneric\tkernel-7.0.0-40.src.rpm\tRocky Enterprise Software Foundation\t(none)
kernel-core\t7.0.0-44\tgeneric\tkernel-7.0.0-44.src.rpm\tRocky Enterprise Software Foundation\t(none)
";
    // RPM のカーネルの名前は 版.アーキテクチャ
    let host = [ROCKY, ("/proc/sys/kernel/osrelease", "7.0.0-44.generic\n")];
    let runner = FakeRunner::new().on("rpm -qa --qf", 0, list);
    let (report, _) = judge("packages", &host, runner, "", &[]);
    let data: packages::Data = facts(&report, "packages");
    let short: Vec<_> = data
        .packages
        .iter()
        .map(|p| {
            (
                p.source.as_str(),
                p.version.as_deref(),
                p.official,
                p.stream.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        short,
        [
            ("htop", Some("3.3-1.el10"), false, None),
            ("kernel", Some("7.0.0-44"), true, None),
            (
                "nodejs",
                Some("1:22.1-1.module+el10"),
                true,
                Some("nodejs:22")
            ),
            ("openssl", Some("1:3.5.5-1.el10"), true, None),
            // 部品の版がソースの版と違う
            ("perl", None, true, None),
        ]
    );
    assert_eq!(data.packages[4].binaries["perl-Errno"], "1.38-5.el10");
}

#[test]
fn audit_log() {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (old, new) = (now - 90_000, now - 100);
    let log = format!(
        "\
type=SYSCALL msg=audit({old}.1:1): arch=c000003e auid=1000 exe=\"/usr/bin/vim\" key=\"identity\"
type=SYSCALL msg=audit({new}.1:2): arch=c000003e auid=1000 exe=\"/usr/bin/vim\" key=\"identity\"\u{1d}ARCH=x86_64 AUID=\"alice\"
type=PATH msg=audit({new}.1:2): item=0 name=\"/etc/passwd\"
type=SYSCALL msg=audit({new}.2:3): auid=4294967295 exe=2F746D702F6120622F78 key=6964656E7469747901737368
type=SYSCALL msg=audit({new}.3:4): auid=0 exe=\"/usr/sbin/auditctl\" key=\"ssh\"
type=CONFIG_CHANGE msg=audit({new}.3:4): auid=0 op=add_rule key=\"ssh\" list=4 res=1
type=SYSCALL msg=audit({new}.4:5): auid=1000 exe=\"/usr/bin/ls\" key=(null)
type=EXECVE msg=audit({new}.4:5): argc=2 a0=\"mysql\" a1=\"-psecret\"
"
    );
    let files = [("/var/log/audit/audit.log", log.as_str())];
    let runner = |enabled: u32, lost: u32, rules: &str| {
        let status = format!("enabled {enabled}\nfailure 1\npid 5\nlost {lost}\nbacklog 0\n");
        FakeRunner::new()
            .on("auditctl -s", 0, &status)
            .on("auditctl -l", 0, rules)
    };
    let rule = "-w /etc/passwd -p wa -k identity\n";
    let policy = "[modules.auditd]\nalert_keys = [\"identity\", \"sudoers\"]\nimmutable = true\n";
    let (first, findings) = judge("auditd", &files, runner(2, 0, rule), policy, &[]);
    assert_eq!(
        findings,
        [found("audit_key_event", "identity", Severity::Warning)]
    );
    let data: auditd::Data = facts(&first, "auditd");
    assert!(data.complete);
    let identity = &data.keys["identity"];
    assert_eq!(identity.count, 2);
    assert_eq!(identity.programs["/tmp/a b/x"], 1);
    assert_eq!(identity.users["-"], 1);
    assert_eq!(data.keys["ssh"].count, 1);
    let text = serde_json::to_string(&first).unwrap();
    assert!(!text.contains("secret") && !text.contains("alice"));

    let past = [first];
    let (_, findings) = judge("auditd", &[], runner(1, 7, "No rules\n"), policy, &past);
    assert_eq!(
        findings,
        [
            found("audit_not_immutable", "", Severity::Critical),
            found("audit_events_lost", "", Severity::Warning),
            found("audit_rules_changed", "", Severity::Warning),
            found("audit_log_short", "", Severity::Info),
            found("audit_no_rules", "", Severity::Info),
        ]
    );
    let (_, findings) = judge("auditd", &files, runner(0, 0, rule), "", &[]);
    assert_eq!(findings, [found("audit_disabled", "", Severity::Critical)]);
    let (report, _) = judge(
        "auditd",
        &files,
        FakeRunner::new().on("auditctl", 0, "?"),
        "",
        &[],
    );
    assert!(failed(&report, "auditd"));
}

/// auditd の `auditctl` の答え
fn auditctl(rules: &str) -> FakeRunner {
    FakeRunner::new()
        .on(
            "auditctl -s",
            0,
            "enabled 1\nfailure 1\npid 5\nlost 0\nbacklog 0\n",
        )
        .on("auditctl -l", 0, rules)
}

#[test]
fn audit_logins_commands_and_boot() {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (old, new) = (now - 90_000, now - 100);
    // aarch64 の execve は 221。euid=0 は root の権限で動いたもの
    let exec = |n: u32, program: &str, euid: u32| {
        format!(
            "type=SYSCALL msg=audit({new}.{n}:{n}): arch=c00000b7 syscall=221 success=yes auid=1000 uid=1000 euid={euid} exe=\"{program}\" key=\"t_exec\"\n"
        )
    };
    let log = format!(
        "type=SYSCALL msg=audit({old}.1:1): arch=c00000b7 syscall=221 auid=1000 euid=0 exe=\"/usr/bin/old\" key=\"t_exec\"\n\
         type=CONFIG_CHANGE msg=audit({new}.1:2): auid=4294967295 op=add_rule key=\"t_exec\" list=4 res=1\n\
         type=USER_LOGIN msg=audit({new}.2:3): pid=9 uid=0 auid=1000 ses=3 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.1 terminal=ssh res=success'\u{1d}UID=\"root\"\n\
         type=USER_LOGIN msg=audit({new}.3:4): pid=9 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct=\"(unknown)\" exe=\"/usr/sbin/sshd\" hostname=? addr=198.51.100.7 terminal=ssh res=failed'\n\
         type=USER_LOGIN msg=audit({new}.4:5): pid=9 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct=\"secret1\" exe=\"/usr/sbin/sshd\" hostname=? addr=100.64.0.2 terminal=ssh res=failed'\n\
         type=USER_LOGIN msg=audit({new}.5:6): pid=9 uid=0 auid=4294967295 ses=4294967295 msg='op=login id=4294967295 exe=\"/usr/sbin/sshd\" hostname=? addr=? terminal=ssh res=failed'\n\
         {}{}",
        exec(6, "/usr/bin/id", 0),
        exec(7, "/usr/bin/ls", 1000),
    );
    let files = |cmdline: &'static str, log: String| {
        move || {
            vec![
                ("/var/log/audit/audit.log".to_owned(), log.clone()),
                ("/proc/cmdline".to_owned(), cmdline.to_owned()),
                ("/proc/uptime".to_owned(), "90000.5 10.0\n".to_owned()),
                ("/etc/passwd".to_owned(), PASSWD.1.to_owned()),
            ]
        }
    };
    let run = |files: &dyn Fn() -> Vec<(String, String)>, policy: &str, past: &[Report]| {
        let owned = files();
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        judge(
            "auditd",
            &borrowed,
            auditctl("-a always,exit -F arch=b64 -S execve -F auid>=1000 -F key=t_exec\n"),
            policy,
            past,
        )
    };
    let plain = files("BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro\n", log.clone());
    let policy = "[modules.auditd]\ntrusted_networks = [\"100.64.0.0/10\"]\n";
    let (first, mut findings) = run(&plain, policy, &[]);
    findings.sort();
    assert_eq!(
        findings,
        [
            found("audit_cmdline", "", Severity::Warning),
            found("audit_config_changed", "", Severity::Warning),
            found(
                "audit_failed_login_outside_trusted",
                "198.51.100.7",
                Severity::Warning
            ),
        ]
    );
    let data: auditd::Data = facts(&first, "auditd");
    assert_eq!(data.boot_param, Some(false));
    assert_eq!(data.uptime_seconds, Some(90_000));
    assert_eq!(data.config_changes, 1);
    assert_eq!(data.logins.len(), 1);
    assert_eq!(data.logins[0].user, "alice");
    assert_eq!(data.failed_logins.len(), 2);
    assert_eq!(
        data.commands
            .iter()
            .map(|c| (c.user.as_str(), c.program.as_str(), c.as_root))
            .collect::<Vec<_>>(),
        [
            ("alice", "/usr/bin/id", true),
            ("alice", "/usr/bin/ls", false)
        ]
    );
    // 失敗したログインの名前は残さない
    assert!(!serde_json::to_string(&first).unwrap().contains("secret1"));

    // audit=1 で起動していれば、または方針で見ないなら、知らせない
    let booted = files("BOOT_IMAGE=/vmlinuz audit=1 ro\n", log.clone());
    let quiet = "[modules.auditd]\nboot_param = false\n";
    for (f, p) in [(&booted, ""), (&plain, quiet)] {
        let findings = run(f, p, &[]).1;
        assert!(!findings.iter().any(|(c, _, _)| c == "audit_cmdline"));
    }
    // 前の報告に無かったコマンドは info で知らせる
    let past = std::slice::from_ref(&first);
    let more = files("audit=1\n", log.clone() + &exec(8, "/usr/bin/nc", 1000));
    let findings = run(&more, "", past).1;
    assert!(findings.contains(&found("new_human_command", "", Severity::Info)));
    let findings = run(&booted, "", past).1;
    assert!(!findings.iter().any(|(c, _, _)| c == "new_human_command"));
    // 前の一覧が上限で切れていれば、見えなかっただけかもしれないので判定しない
    let many: String = (0..1001)
        .map(|n| exec(100 + n, &format!("/opt/p{n}"), 1000))
        .collect();
    let (full, _) = run(&files("audit=1\n", log.clone() + &many), "", &[]);
    assert!(facts::<auditd::Data>(&full, "auditd").commands_truncated);
    let findings = run(&more, "", std::slice::from_ref(&full)).1;
    assert!(!findings.iter().any(|(c, _, _)| c == "new_human_command"));
}

#[test]
fn audit_not_installed() {
    let run = |policy: &str, past: &[Report]| judge("auditd", &[], FakeRunner::new(), policy, past);
    let (report, findings) = run("", &[]);
    assert_eq!(findings, [found("audit_unavailable", "", Severity::Info)]);
    assert!(!facts::<auditd::Data>(&report, "auditd").installed);
    let required = "[modules.auditd]\nrequired = true\n";
    assert_eq!(
        run(required, &[]).1,
        [found("audit_unavailable", "", Severity::Critical)]
    );
    let (installed, _) = judge("auditd", &[], auditctl(""), "", &[]);
    assert_eq!(
        run("", std::slice::from_ref(&installed)).1,
        [found("audit_unavailable", "", Severity::Warning)]
    );
    assert_eq!(
        judge("auditd", &[], auditctl("No rules\n"), required, &[]).1,
        [
            found("audit_no_rules", "", Severity::Critical),
            found("audit_log_short", "", Severity::Info),
        ]
    );
}

/// 何台分かのモジュールを一度に集め、突き合わせの所見だけを見る
fn correlated(
    ids: &[&str],
    files: &[(&str, &str)],
    runner: FakeRunner,
    past: &[Report],
) -> (Report, Vec<(String, String, Severity)>) {
    let mut all = vec![UBUNTU, SYSTEMD];
    all.extend(files);
    let host = FakeHost::new(&all).unwrap();
    let hours = i64::try_from(past.len()).unwrap() * 24;
    let ids: Vec<String> = ids.iter().map(|&i| i.to_owned()).collect();
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(runner),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(&builtin(), &ids, at(hours));
    let findings = audit::evaluate(
        &builtin(),
        "web1",
        &report,
        past,
        &Policy::default(),
        at(hours),
    );
    let own = findings
        .into_iter()
        .filter(|f| f.module == "correlate")
        .map(|f| (f.code, f.subject, f.severity));
    (report, own.collect())
}

#[test]
fn correlations() {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (old, new) = (now - 90_000, now - 100);
    let rules = "-w /etc/ssh -p wa -k sshd\n-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=-1 -F key=t_root\n";
    let log = |extra: &str| {
        format!(
            "type=SYSCALL msg=audit({old}.1:1): arch=c00000b7 syscall=221 auid=0 euid=0 exe=\"/usr/bin/x\" key=\"t_root\"\n\
             type=USER_LOGIN msg=audit({new}.2:2): pid=9 uid=0 auid=1000 ses=3 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.7 terminal=ssh res=success'\n\
             {extra}"
        )
    };
    let runner = || {
        auditctl(rules)
            .on(
                "journalctl --since -24h --no-pager -q -o cat -u ssh -u sshd",
                0,
                "Accepted publickey for alice from 192.0.2.1 port 50000 ssh2: ED25519 SHA256:x\n",
            )
            .on("journalctl --since -24h --no-pager -q -o cat -u tailscaled", 0, "")
            .on(
                "journalctl --since -24h --no-pager -q -o cat _EXE=/usr/bin/sudo _EXE=/usr/lib/cargo/bin/sudo _EXE=/usr/bin/sudo.ws",
                0,
                "   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id\n",
            )
    };
    let ids = ["auditd", "logins", "configs"];
    let run = |sshd: &str, log: &str, past: &[Report]| {
        let files = [
            ("/var/log/audit/audit.log", log),
            ("/etc/passwd", PASSWD.1),
            ("/etc/ssh/sshd_config", sshd),
        ];
        correlated(&ids, &files, runner(), past)
    };
    let (first, mut findings) = run("PasswordAuthentication no\n", &log(""), &[]);
    findings.sort();
    assert_eq!(
        findings,
        [
            found(
                "login_without_ssh_log",
                "alice 192.0.2.7",
                Severity::Warning
            ),
            found("sudo_without_audit", "alice", Severity::Warning),
        ]
    );
    // 監査の記録が揃っていれば、何も出ない
    let sudo = format!(
        "type=SYSCALL msg=audit({new}.3:3): arch=c00000b7 syscall=221 auid=1000 euid=0 exe=\"/usr/bin/id\" key=\"t_root\"\n\
         type=USER_LOGIN msg=audit({new}.4:4): pid=9 uid=0 auid=1000 ses=4 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.1 terminal=ssh res=success'\n"
    );
    let complete = log(&sudo).replace("addr=192.0.2.7", "addr=192.0.2.1");
    let past = std::slice::from_ref(&first);
    let (_, findings) = run("PasswordAuthentication no\n", &complete, past);
    assert_eq!(findings, []);
    // 見張っている設定が変わったのに、その規則に記録が無い
    let (_, findings) = run("PasswordAuthentication yes\n", &complete, past);
    assert_eq!(
        findings,
        [found(
            "config_change_without_audit",
            "/etc/ssh/sshd_config",
            Severity::Warning
        )]
    );
    let watched = complete.clone()
        + &format!(
            "type=SYSCALL msg=audit({new}.5:5): arch=c00000b7 syscall=56 auid=1000 euid=0 exe=\"/usr/bin/vim\" key=\"sshd\"\n"
        );
    assert_eq!(run("PasswordAuthentication yes\n", &watched, past).1, []);
}

#[test]
fn audit_module_events() {
    let now = OffsetDateTime::now_utc().unix_timestamp() - 100;
    let event = |id: u32, arch: &str, syscall: u32, auid: &str, exe: &str, key: &str| {
        format!(
            "type=SYSCALL msg=audit({now}.1:{id}): arch={arch} syscall={syscall} success=yes \
             auid={auid} uid=0 exe=\"{exe}\" key=\"{key}\"\n"
        )
    };
    let (x86, arm, unset, kmod) = ("c000003e", "c00000b7", "4294967295", "/usr/bin/kmod");
    let run = |log: &str, rules: &str, keys: &str| {
        let runner = FakeRunner::new()
            .on("auditctl -s", 0, "enabled 1\nlost 0\n")
            .on("auditctl -l", 0, rules);
        let policy = format!("[modules.auditd]\nalert_keys = {keys}\n");
        let files = [("/var/log/audit/audit.log", log)];
        let (report, findings) = judged("auditd", &files, runner, &policy, &[]);
        let findings: Vec<Finding> = findings
            .into_iter()
            .filter(|f| f.code == "audit_key_event")
            .collect();
        (facts::<auditd::Data>(&report, "auditd"), findings)
    };
    let watch = "-w /usr/bin/kmod -p x -k modules\n";
    let both =
        "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F key=modules\n";
    let rules = format!("{watch}{both}");
    let keys = "[\"modules\"]";

    // lynis が動かした lsmod と modprobe -n だけなら、数えるだけで知らせない
    let lsmod =
        event(1, x86, 59, unset, kmod, "modules") + &event(2, arm, 221, unset, kmod, "modules");
    let (data, findings) = run(&lsmod, &rules, keys);
    let e = &data.keys["modules"];
    assert_eq!((e.count, e.kmod_by_service), (2, 2));
    assert!(e.programs.is_empty() && e.users.is_empty());
    assert_eq!(findings, []);

    // 読み込みを、誰によるものでも記録して知らせる規則が無ければ、除かない
    let limited = both.replace(" -F key", " -F auid>=1000 -F key");
    let half = both.replace("init_module,finit_module", "finit_module");
    let other = both.replace("key=modules", "key=other");
    let never = both.replace("always", "never");
    for load_rule in ["", &limited, &half, &other, &never] {
        let (_, findings) = run(&lsmod, &format!("{watch}{load_rule}"), keys);
        assert_eq!(findings.len(), 1, "{load_rule}");
        assert!(
            findings[0].message.contains("24 時間に 2 回"),
            "{load_rule}"
        );
    }
    // 2 つの規則に分かれていてもよい
    let split = half.clone() + &both.replace("init_module,finit_module", "init_module");
    assert_eq!(run(&lsmod, &split, keys).1, []);

    // 読み込み、取り外し、ログインした人、知らない arch、別のプログラムは除かない
    for (line, loads, unloads) in [
        (event(3, x86, 313, unset, kmod, "modules"), 1, 0),
        (event(3, arm, 105, unset, "/opt/x", "modules"), 1, 0),
        (event(3, arm, 106, unset, kmod, "modules"), 0, 1),
        (event(3, x86, 59, "1000", kmod, "modules"), 0, 0),
        (event(3, x86, 59, "0", kmod, "modules"), 0, 0),
        (event(3, "c0000015", 59, unset, kmod, "modules"), 0, 0),
        (event(3, x86, 59, unset, "/tmp/kmod", "modules"), 0, 0),
    ] {
        let (data, findings) = run(&(lsmod.clone() + &line), &rules, keys);
        let e = &data.keys["modules"];
        assert_eq!(
            (e.count, e.kmod_by_service, e.module_loads, e.module_unloads),
            (3, 2, loads, unloads),
            "{line}"
        );
        assert_eq!(findings.len(), 1, "{line}");
        assert!(findings[0].message.contains("24 時間に 1 回"), "{line}");
    }
}

#[test]
fn modsecurity_log() {
    let format = time::macros::format_description!(
        "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
    );
    // ログはサーバーの時刻帯 (+09:00) で書かれる
    let now = OffsetDateTime::now_utc().to_offset(time::macros::offset!(+9));
    let line = |ago: i64, client: &str, engine: &str, code: u16, messages: serde_json::Value| {
        serde_json::json!({"transaction": {
            "client_ip": client,
            "time_stamp": (now - Duration::hours(ago)).format(format).unwrap(),
            "request": {"method": "GET", "uri": "/?q=SECRET", "headers": {"Cookie": "SECRET"}},
            "response": {"http_code": code},
            "producer": {"modsecurity": "ModSecurity v3.0.14 (Linux)", "connector": "c",
                "secrules_engine": engine, "components": ["OWASP_CRS/4.31.0\""]},
            "messages": messages,
        }})
        .to_string()
            + "\n"
    };
    let hit = |id: &str| {
        serde_json::json!([{"message": "SECRET", "details": {
            "ruleId": id, "data": "SECRET", "tags": ["attack-rce", "attack-<b>", "OWASP_CRS"]}}])
    };
    let none = serde_json::json!([]);
    // 24 時間の境目が、時差の分ずれない
    let old = line(25, "192.0.2.9", "DetectionOnly", 200, hit("932100"));
    let new = line(23, "192.0.2.1", "DetectionOnly", 200, hit("932100"))
        + &line(2, "192.0.2.1", "Enabled", 403, hit("949110"))
        + &line(1, "192.0.2.2", "Enabled", 500, none.clone());
    let files = [
        ("/var/log/modsecurity/audit.json.1", old.as_str()),
        ("/var/log/modsecurity/audit.json", new.as_str()),
    ];
    let runner = |config: &str| {
        FakeRunner::new()
            .on("nginx -T -q", 0, config)
            .on("date +%z", 0, "+0900\n")
    };
    let on = "http { modsecurity on; modsecurity_rules 'SecRuleEngine On;'; }";
    let (first, findings) = judge("modsecurity", &files, runner(on), "", &[]);
    assert_eq!(findings, [found("waf_matches", "", Severity::Info)]);
    let data: modsecurity::Data = facts(&first, "modsecurity");
    let log = data.log.unwrap();
    assert_eq!((log.matched, log.unreadable), (2, 0));
    assert_eq!(log.engine.as_deref(), Some("Enabled"));
    assert_eq!(log.crs.as_deref(), Some("4.31.0"));
    assert_eq!(log.status, [("403".to_owned(), 1)].into());
    assert_eq!(log.attacks, [("rce".to_owned(), 2)].into());
    assert_eq!(log.clients, [("192.0.2.1".to_owned(), 2)].into());
    assert!(!serde_json::to_string(&first).unwrap().contains("SECRET"));

    let watch = line(1, "192.0.2.1", "DetectionOnly", 200, none) + "--a--A--\n";
    let files = [("/var/log/modsec_audit.log", watch.as_str())];
    let (_, findings) = judge("modsecurity", &files, runner(on), "", &[first]);
    assert_eq!(
        findings,
        [
            found("waf_log_unreadable", "", Severity::Warning),
            found("waf_stopped_blocking", "", Severity::Warning),
        ]
    );
    let (_, findings) = judge("modsecurity", &files, runner(on), "", &[]);
    assert!(findings.contains(&found("waf_detection_only", "", Severity::Info)));

    // 読めない記録は、行でなく件数で数え、送信元を残す
    let record = |ago: i64, client: &str, uri: &str| {
        let time = (now - Duration::hours(ago)).format(format).unwrap();
        format!(
            "{{\"transaction\":{{\"client_ip\":\"{client}\",\"time_stamp\":\"{time}\",\
             \"request\":{{\"uri\":\"{uri}\"}},\"response\":{{\"http_code\":444}},\"messages\":\
             [{{\"details\":{{\"ruleId\":\"1\"}}}}]}}}}\n"
        )
    };
    let cut = |ago: i64, client: &str| record(ago, client, "/")[..130].to_owned() + "\n";
    let log = [
        "続きから始まるログ\n2 行目\n".to_owned(),
        // 行の区切りに見える文字と、文字列の中の改行
        record(2, "192.0.2.1", "/\u{2028}a\u{2029}b\u{85}c"),
        record(2, "192.0.2.2", "/a\nb\nc"),
        cut(2, "192.0.2.3") + "余分 1\n余分 2\n",
        cut(30, "192.0.2.4"),
        cut(2, "SECRET"),
        record(2, "192.0.2.5", "/") + "余分 1\n余分 2\n",
        record(30, "192.0.2.6", "/") + "余分 3\n",
    ]
    .concat();
    let files = [("/var/log/modsec_audit.log", log.as_str())];
    let (report, findings) = judged("modsecurity", &files, runner(on), "", &[]);
    let data: modsecurity::Data = facts(&report, "modsecurity");
    let log = data.log.unwrap();
    assert_eq!((log.matched, log.unreadable), (3, 4));
    assert_eq!(log.unreadable_clients, [("192.0.2.3".to_owned(), 1)].into());
    assert!(findings[0].message.contains("4 件ある。送信元は 192.0.2.3"));
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));

    let module = [("/usr/lib/nginx/modules/ngx_http_modsecurity_module.so", "")];
    let off = "http { modsecurity off; # modsecurity on;\n }";
    let (_, findings) = judge("modsecurity", &module, runner(off), "", &[]);
    assert_eq!(findings, [found("waf_disabled", "", Severity::Warning)]);
    let (_, findings) = judge("modsecurity", &module, runner(on), "", &[]);
    assert_eq!(findings, [found("waf_log_missing", "", Severity::Info)]);
}

/// 404 の弱い印だけを、上限を付けて読むコマンド
const NOTFOUND: &str = "journalctl --since -24h --no-pager -q -o cat -p debug..debug -n 20000 _SYSTEMD_UNIT=nginx.service SYSLOG_IDENTIFIER=webscan";

/// 記録だけの規則に届いた送信元と、しきい値に届かないまま続けて来ている送信元
#[test]
fn webscan_watched_and_persistent() {
    const CONFIG: (&str, &str) = ("/etc/nginx/conf.d/hell-defense-webscan.conf", "");
    let run = |nginx: &str, notfound: &str, service: &str, history: &[&Facts]| {
        let runner = FakeRunner::new()
            .on("journalctl --since -24h --no-pager -q -o cat -p info _SYSTEMD_UNIT=nginx.service SYSLOG_IDENTIFIER=webscan", 0, nginx)
            .on(NOTFOUND, 0, notfound)
            .on("journalctl --since -24h --no-pager -q -o cat _SYSTEMD_UNIT=hell-defense-webscan-ban.service", 0, service);
        let (report, _) = judge("webscan", &[SYSTEMD, CONFIG], runner, "", &[]);
        let Outcome::Ok { facts } = &report.modules["webscan"].outcome else {
            panic!("{report:?}")
        };
        let findings = webscan::Webscan
            .evaluate(&EvalInput {
                facts,
                history,
                policy: &serde_json::json!({}),
                now: at(0),
            })
            .unwrap();
        (facts.clone(), findings)
    };
    let message = |findings: &[Finding], code: &str| {
        let found = findings.iter().find(|f| f.code == code);
        found.map(|f| (f.severity, f.message.clone()))
    };
    // 許可した相手、遮断した相手、遮断した /24 の中の相手は、「続けて来ている」に入れない
    let nginx = r#"198.51.100.7 bad 400 443 "SECRET"
198.51.100.7 bad 400 443 "SECRET"
2001:db8:0:1::1 probe 404 443 "GET /.env"
2001:db8:0:1::2 probe 404 443 "GET /.env"
203.0.113.5 trap 404 443 "GET /x"
203.0.113.200 probe 404 443 "GET /x"
192.0.2.2 probe 404 443 "GET /x"
192.0.2.3 probe 404 443 "GET /x"
"#;
    let service = "\
[webscan ban] SRC=203.0.113.5 CLASS=trap HITS=1
[webscan net] SRC=203.0.113.0/24 SOURCES=2
[webscan restore] SRC=192.0.2.3 REMAINING=600
[webscan skip] SRC=192.0.2.2 REASON=allow
[webscan watch] SRC=198.51.100.20 RULE=notfound COUNT=20 WINDOW=600 ALSO=no
[webscan watch] SRC=198.51.100.20 RULE=notfound COUNT=40 WINDOW=600 ALSO=yes
[webscan watch] SRC=198.51.100.21 RULE=notfound COUNT=25 WINDOW=600 ALSO=no
[webscan watch] SRC=198.51.100.0/24 RULE=net_slow COUNT=4 WINDOW=86400
[webscan watch] SRC=198.51.100.22 RULE=<SECRET> COUNT=4 WINDOW=600 ALSO=no
[webscan watch] SRC=SECRET RULE=notfound COUNT=4 WINDOW=600 ALSO=no
[webscan watch] SRC=198.51.100.23 RULE=notfound COUNT=SECRET WINDOW=600 ALSO=no
";
    let notfound = "198.51.100.20 notfound 404 443 \"GET /SECRET\"\n".repeat(3);
    let (first, findings) = run(nginx, &notfound, service, &[]);
    let data: webscan::Data = first.typed().unwrap();
    assert_eq!(data.notfound, 3);
    assert_eq!(data.unknown, 0);
    assert_eq!(data.marks.get("notfound"), None);
    assert_eq!(
        data.unbanned,
        [
            ("198.51.100.7".to_owned(), 2),
            ("2001:db8:0:1::/64".to_owned(), 2)
        ]
        .into()
    );
    assert_eq!(
        message(&findings, "webscan_watched").unwrap(),
        (
            Severity::Info,
            "遮断せずに記録だけにしている規則に、送信元が届いた: \
             (そのほか) 1 件、うちほかの印の無いもの 1 件 (198.51.100.22 が 4)、\
             net_slow 1 件 (198.51.100.0/24 が 4)、\
             notfound 2 件、うちほかの印の無いもの 1 件 (198.51.100.20 が 40、198.51.100.21 が 25)。\
             遮断に使ってよいかは、ほかの印の無い送信元が利用者かどうかで決める"
                .to_owned()
        )
    );
    assert_eq!(message(&findings, "webscan_persistent"), None);
    assert!(!serde_json::to_string(&first).unwrap().contains("SECRET"));

    // 前の報告にも居た送信元だけを、何回続いたかと一緒に出す
    let (second, findings) = run(nginx, "", "", &[&first]);
    let (severity, text) = message(&findings, "webscan_persistent").unwrap();
    assert_eq!(severity, Severity::Info);
    assert_eq!(
        text,
        "遮断のしきい値に届かないまま、続けて来ている送信元が 2 件: \
         198.51.100.7 (続けて 2 回の報告、今回 2 要求)、2001:db8:0:1::/64 (続けて 2 回の報告、今回 2 要求)"
    );
    let (_, findings) = run(
        "198.51.100.7 bad 400 443 \"x\"\n",
        "",
        "",
        &[&second, &first],
    );
    assert!(
        message(&findings, "webscan_persistent")
            .unwrap()
            .1
            .contains("198.51.100.7 (続けて 3 回の報告、今回 1 要求)")
    );

    // 404 だけでは、何も知らせない
    let (_, findings) = run("", &notfound, "", &[&first]);
    assert_eq!(findings, []);

    // 前の版の報告も読める
    let mut old = first.clone();
    for key in ["notfound", "unbanned", "watched"] {
        old.data.as_object_mut().unwrap().remove(key);
    }
    let (_, findings) = run(nginx, "", "", &[&old]);
    assert_eq!(message(&findings, "webscan_persistent"), None);
}

#[test]
fn webscan() {
    const CONFIG: (&str, &str) = ("/etc/nginx/conf.d/hell-defense-webscan.conf", "");
    const NGINX: &str = r#"203.0.113.5 probe 404 443 "GET /.env?SECRET HTTP/1.1"
203.0.113.5 probe 404 443 "GET /wp-login.php HTTP/1.1"
2001:db8::1 trap 404 80 "GET /SECRET HTTP/1.1"
198.51.100.7 bad 400 443 "SECRET"
198.51.100.7 waf 403 443 "POST / HTTP/1.1"
198.51.100.8 attack 403 443 "GET /?x=SECRET HTTP/1.1"
198.51.100.9 scanner 404 443 "GET / HTTP/1.1"
198.51.100.9 scanner 404 443 "GET / HTTP/1.1"
198.51.100.9 <SECRET> 404 443 "GET / HTTP/1.1"
SECRET probe 404 443 "GET / HTTP/1.1"
203.0.113.6 probe SECRET 443 "GET / HTTP/1.1"
203.0.113.6 probe 404

"#;
    const SERVICE: &str = "\
[webscan start] table inet hell_webscan
[webscan ban] SRC=203.0.113.5 CLASS=probe HITS=3
[webscan ban] SRC=2001:db8::/64 CLASS=trap HITS=1
[webscan ban] SRC=2001:db8::1:2:3:4/64 CLASS=trap HITS=1
[webscan ban] SRC=SECRET CLASS=probe HITS=3
[webscan net] SRC=198.51.100.0/24 SOURCES=3
[webscan restore] SRC=192.0.2.1 REMAINING=600
[webscan restore] SRC=SECRET REMAINING=600
[webscan skip] SRC=192.0.2.2 REASON=allow
[webscan error] nft: SECRET
[webscan banana] SRC=192.0.2.3
other line SRC=192.0.2.4
";
    let runner = |nginx: &str, service: &str| {
        FakeRunner::new()
            .on(
                "journalctl --since -24h --no-pager -q -o cat -p info _SYSTEMD_UNIT=nginx.service SYSLOG_IDENTIFIER=webscan",
                0,
                nginx,
            )
            .on(NOTFOUND, 0, "")
            .on(
                "journalctl --since -24h --no-pager -q -o cat _SYSTEMD_UNIT=hell-defense-webscan-ban.service",
                0,
                service,
            )
    };
    let (report, findings) = judged(
        "webscan",
        &[SYSTEMD, CONFIG],
        runner(NGINX, SERVICE),
        "",
        &[],
    );
    let short: Vec<_> = findings
        .iter()
        .map(|f| (f.code.clone(), f.subject.clone(), f.severity))
        .collect();
    assert_eq!(
        short,
        [
            found("webscan_errors", "", Severity::Warning),
            found("webscan_log_unreadable", "", Severity::Warning),
            found("webscan_unknown_marks", "", Severity::Warning),
            found("webscan_bans", "", Severity::Info),
        ]
    );
    let data: webscan::Data = facts(&report, "webscan");
    assert_eq!(
        data.marks,
        [
            ("attack", 1),
            ("bad", 1),
            ("probe", 2),
            ("trap", 1),
            ("waf", 1)
        ]
        .map(|(k, v)| (k.to_owned(), v))
        .into()
    );
    assert_eq!(data.unknown, 3);
    assert_eq!(
        data.unknown_marks,
        [("(読めない印)".to_owned(), 1), ("scanner".to_owned(), 2)].into()
    );
    assert_eq!(data.unreadable, 3);
    assert_eq!(data.sources["198.51.100.9"], 3);
    assert_eq!(data.sources["2001:db8::1"], 1);
    assert_eq!(
        (data.bans, data.net_bans, data.restored, data.skipped),
        (3, 1, 1, 1)
    );
    assert_eq!((data.errors, data.starts), (1, 1));
    // /64 はホストの部分を 0 にして、同じ範囲として数える
    assert_eq!(
        data.banned,
        [
            ("198.51.100.0/24".to_owned(), 1),
            ("2001:db8::/64".to_owned(), 2),
            ("203.0.113.5".to_owned(), 1),
        ]
        .into()
    );
    let metrics = match &report.modules["webscan"].outcome {
        Outcome::Ok { facts } => facts.metrics.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(metrics["probe_requests"], 2.0);
    assert_eq!(metrics["unknown_mark_requests"], 3.0);
    assert_eq!((metrics["bans"], metrics["net_bans"]), (3.0, 1.0));
    let message = |code: &str| {
        let finding = findings.iter().find(|f| f.code == code).unwrap();
        finding.message.clone()
    };
    assert_eq!(
        message("webscan_bans"),
        "Web の探査の印が付いた要求 9 回 (probe 2、trap 1、bad 1、waf 1、attack 1、知らない印 3)。\
         新しい遮断 4 件 (アドレス 3、範囲 1)、許可などで遮断しなかったもの 1 件。\
         遮断した相手は 2001:db8::/64 (2 回)、198.51.100.0/24 (1 回)、203.0.113.5 (1 回)。\
         多い送信元は 198.51.100.9 (3 回)、198.51.100.7 (2 回)、203.0.113.5 (2 回)、198.51.100.8 (1 回)、2001:db8::1 (1 回)"
    );
    assert!(message("webscan_unknown_marks").contains("scanner (2 回)、(読めない印) (1 回)"));
    assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));
    assert!(!findings.iter().any(|f| f.message.contains("SECRET")));

    // 知らない印の種類には上限がある
    let many: String = (0..15)
        .map(|i| format!("192.0.2.1 m{i:02} 404 443 \"GET / HTTP/1.1\"\n"))
        .collect();
    let (report, findings) = judge("webscan", &[SYSTEMD, CONFIG], runner(&many, ""), "", &[]);
    let data: webscan::Data = facts(&report, "webscan");
    assert_eq!(data.unknown, 15);
    assert_eq!(data.unknown_marks.len(), 11);
    assert_eq!(data.unknown_marks["(そのほか)"], 5);
    assert_eq!(
        findings,
        [
            found("webscan_unknown_marks", "", Severity::Warning),
            found("webscan_bans", "", Severity::Info),
        ]
    );

    // 何も無ければ知らせない
    let (_, findings) = judge("webscan", &[SYSTEMD, CONFIG], runner("", ""), "", &[]);
    assert_eq!(findings, []);
    let start = "[webscan start] table inet hell_webscan\n";
    let (_, findings) = judge("webscan", &[SYSTEMD, CONFIG], runner("", start), "", &[]);
    assert_eq!(findings, []);

    // role を入れていないサーバーでは使わない
    let (report, findings) = judge("webscan", &[SYSTEMD], runner(NGINX, SERVICE), "", &[]);
    assert_eq!(findings, []);
    assert!(matches!(
        report.modules["webscan"].outcome,
        Outcome::Skipped { .. }
    ));
}

#[test]
fn cargo_locks() {
    let lock = |source: &str| {
        format!(
            "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zip 6.0.0\"]\n\
             [[package]]\nname = \"zip\"\nversion = \"6.0.0\"\nsource = \"{source}\"\n\
             [[package]]\nname = \"zip\"\nversion = \"9.9.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
    };
    let crates_io = lock("registry+https://github.com/rust-lang/crates.io-index");
    let git = lock("git+https://example.com/zip?rev=1#1");
    // 手元のフォルダから使うものは、照らせないことを知らせる
    let local = "[[package]]\nname = \"app\"\nversion = \"1.0.0\"\ndependencies = [\"zip 6.0.0\"]\n\
                 [[package]]\nname = \"zip\"\nversion = \"6.0.0\"\n";
    // 昔の形。プログラム自身は [root] にある
    let old = local.replacen("[[package]]", "[root]", 1);
    let sign = crates_io.replace("\"6.0.0\"", "\"-6.0.0\"");
    let many: String = (0..5001)
        .map(|n| format!("[[package]]\nname = \"a{n}\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n"))
        .collect();
    let (report, findings) = judge(
        "cargo",
        &[
            ("/etc/hell-audit/cargo/app1.lock", &crates_io),
            ("/etc/hell-audit/cargo/app2.lock", &git),
            ("/etc/hell-audit/cargo/local.lock", local),
            ("/etc/hell-audit/cargo/old.lock", &old),
            ("/etc/hell-audit/cargo/sign.lock", &sign),
            // Cargo.lock でないファイルへのリンクだったとき、中身を報告に出さない
            ("/etc/hell-audit/cargo/shadow.lock", "root:$6$hash:1::::::"),
            ("/etc/hell-audit/cargo/empty.lock", ""),
            (
                "/etc/hell-audit/cargo/odd.lock",
                "[[package]]\nname = \"a b\"\nversion = \"1\"\n",
            ),
            ("/etc/hell-audit/cargo/many.lock", &many),
            ("/etc/hell-audit/cargo/README", "x"),
        ],
        FakeRunner::new(),
        "",
        &[],
    );
    let data: cargo::Data = facts(&report, "cargo");
    let versions = |name: &str| {
        let lock = data.locks[name].as_ref().unwrap();
        let versions: Vec<_> = lock.crates["zip"].iter().map(String::as_str).collect();
        (versions, lock.crates.len(), lock.other.len())
    };
    assert_eq!(versions("app1"), (vec!["6.0.0", "9.9.0"], 1, 0));
    assert_eq!(versions("app2"), (vec!["9.9.0"], 1, 1));
    for name in ["local", "old"] {
        let local = data.locks[name].as_ref().unwrap();
        assert!(local.crates.is_empty() && local.other.iter().eq(["zip"]));
    }
    assert_eq!(
        findings,
        ["empty", "many", "odd", "shadow", "sign"].map(|name| found(
            "cargo_lock_unreadable",
            name,
            Severity::Warning
        ))
    );
    assert!(!serde_json::to_string(&report).unwrap().contains("$6$"));

    let (report, findings) = judge("cargo", &[], FakeRunner::new(), "", &[]);
    assert!(matches!(
        report.modules["cargo"].outcome,
        Outcome::Skipped { .. }
    ));
    assert!(findings.is_empty());
}

#[test]
fn a_broken_cargo_link_is_reported() {
    let host = FakeHost::new(&[UBUNTU, ("/etc/hell-audit/cargo/x", "")]).unwrap();
    let link = host.root().join("etc/hell-audit/cargo/app.lock");
    std::os::unix::fs::symlink("../gone/Cargo.lock", link).unwrap();
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(FakeRunner::new()),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(&builtin(), &["cargo".to_owned()], at(0));
    let data: cargo::Data = facts(&report, "cargo");
    assert_eq!(data.locks["app"], None);
    assert_eq!(report.modules["cargo"].errors.len(), 1);
}

/// 防御の role でない道具が入れた遮断のサービスは、リンクで決めた unit の名前で読む
#[test]
fn webscan_of_another_tool() {
    let run = |target: Option<&str>, files: &[(&str, &str)], runner: FakeRunner| {
        let mut all = vec![UBUNTU, SYSTEMD];
        all.extend(files);
        let host = FakeHost::new(&all).unwrap();
        if let Some(target) = target {
            let dir = host.root().join("etc/hell-audit/webscan");
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(target, dir.join("ban.service")).unwrap();
        }
        Collector {
            os: host.os(),
            hostname: "x".into(),
            agent_version: "0".into(),
            root: host.root(),
            runner: Arc::new(runner),
            is_root: true,
            disabled: Default::default(),
        }
        .collect(&builtin(), &["webscan".to_owned()], at(0))
    };
    let runner = |unit: &str| {
        FakeRunner::new()
            .on(
                "journalctl --since -24h --no-pager -q -o cat -p info _SYSTEMD_UNIT=nginx.service SYSLOG_IDENTIFIER=webscan",
                0,
                "203.0.113.5 trap 404 443 \"GET /x\"\n",
            )
            .on(NOTFOUND, 0, "")
            .on(
                &format!("journalctl --since -24h --no-pager -q -o cat _SYSTEMD_UNIT={unit}"),
                0,
                "[webscan ban] SRC=203.0.113.5 CLASS=trap HITS=1\n",
            )
    };
    // リンクの先は、本当にある unit のファイル (相対のリンクは、偽の / の中を指すため)
    let unit = ("/etc/systemd/system/web-ban.service", "");
    let target = "../../systemd/system/web-ban.service";
    let report = run(Some(target), &[unit], runner("web-ban.service"));
    let data: webscan::Data = facts(&report, "webscan");
    assert_eq!((data.marks["trap"], data.bans), (1, 1));

    // role の webscan があっても、決めたほうを読む
    let own = ("/etc/nginx/conf.d/hell-defense-webscan.conf", "");
    let report = run(Some(target), &[unit, own], runner("web-ban.service"));
    assert_eq!(facts::<webscan::Data>(&report, "webscan").bans, 1);

    // unit が無くなったこと、unit でないものを指したことを、「使っていない」にも「遮断 0 件」にもしない
    let report = run(Some(target), &[], runner("web-ban.service"));
    assert!(failed(&report, "webscan"));
    for name in ["web ban.service", "web-ban.timer", "-x.service"] {
        let path = format!("/etc/systemd/system/{name}");
        let target = format!("../../systemd/system/{name}");
        let report = run(Some(&target), &[(&path, "")], runner(name));
        assert!(failed(&report, "webscan"), "{name}");
    }

    let report = run(None, &[], FakeRunner::new());
    assert!(matches!(
        report.modules["webscan"].outcome,
        Outcome::Skipped { .. }
    ));
}

#[test]
fn aide() {
    let (one, two) = ("a".repeat(64), "b".repeat(64));
    let run = |code: i32, entries: &str, hash: &str, past: &[Report]| {
        let log = format!("2026-12-01T00:00:00+00:00\talice\t{one}\tSECRET を\t含む理由\n");
        let runner = FakeRunner::new()
            .on(
                "sha256sum /var/lib/hell-audit/aide/aide.db.gz",
                0,
                &format!("{hash}  /var/lib/hell-audit/aide/aide.db.gz\n"),
            )
            .on(
                "aide --config /etc/hell-audit/aide-json.conf --check",
                code,
                &format!("{{\"outline\": \"x\", {entries}, \"run_time_seconds\": 1}}"),
            );
        let files = [
            ("/etc/hell-audit/aide-json.conf", ""),
            ("/var/lib/hell-audit/aide/accepted.log", log.as_str()),
        ];
        judge("aide", &files, runner, "", past)
    };
    let same = r#""number_of_entries": {"total": 9}"#;
    let (clean, findings) = run(0, same, &one, &[]);
    assert_eq!(findings, []);
    let data: aide::Data = facts(&clean, "aide");
    assert_eq!(data.accepted.unwrap().user, "alice");

    let changed = r#""number_of_entries": {"total": 9, "added": 1, "removed": 0, "changed": 1},
        "added": {"/etc/cron.d/x": "f+++"}, "changed": {"/etc/passwd": "f>.."},
        "details": {"/etc/cron.d/x": {"sha256": {"new": "AAA="}},
            "/etc/passwd": {"size": {"old": 1, "new": 2}, "acl": {"old": ["a", "b"]}}},
        "databases": {"/var/lib/hell-audit/aide/aide.db.gz": {"sha256": "BBB="}}"#;
    let (before, findings) = run(5, changed, &one, std::slice::from_ref(&clean));
    assert_eq!(
        findings,
        [
            found("aide_changed", "added", Severity::Warning),
            found("aide_changed", "changed", Severity::Warning),
        ]
    );
    let past = [clean, before];
    let (_, findings) = run(5, changed, &one, &past);
    assert_eq!(
        findings,
        [
            found("aide_unaccepted", "added", Severity::Info),
            found("aide_unaccepted", "changed", Severity::Info),
        ]
    );
    // 同じファイルが、もう 1 度変わった
    let (_, findings) = run(5, &changed.replace("AAA=", "CCC="), &one, &past);
    assert_eq!(
        findings,
        [
            found("aide_changed", "added", Severity::Warning),
            found("aide_unaccepted", "changed", Severity::Info),
        ]
    );
    // 件数にも終了コードにも出ない、比べられなかったもの
    let unread = format!(r#""different_attributes": {{"/opt/run": "-acl-sha256"}}, {same}"#);
    let (_, findings) = run(0, &unread, &one, &past);
    assert_eq!(
        findings,
        [found("aide_not_compared", "attributes", Severity::Warning)]
    );
    // ケーパビリティは、拡張属性の違いとしても出る。2 度知らせない
    let caps = r#""different_attributes": {"/opt/run": "+caps"}, "number_of_entries": {"total": 9, "added": 0, "removed": 0, "changed": 1}, "changed": {"/opt/run": "f = ...    ...X .+ "}"#;
    let (_, findings) = run(4, caps, &one, &past);
    assert_eq!(
        findings,
        [found("aide_changed", "changed", Severity::Warning)]
    );
    // 記録の無い基準に変わった
    let (_, findings) = run(0, same, &two, &past);
    assert_eq!(
        findings,
        [found("aide_baseline_unexplained", "", Severity::Warning)]
    );

    for (code, entries) in [
        // 終了コードは差分ありなのに、報告には無い
        (4, same),
        // ファイル名で JSON の続きを書いて、変わったものを隠す
        (
            5,
            r#""number_of_entries": {"total": 9, "added": 1, "changed": 1}, "added": {"/srv/x": "f", "y": ""}, "changed": {"/etc/passwd": "f"}"#,
        ),
        (
            5,
            r#""number_of_entries": {"total": 9, "added": 1, "changed": 1}, "added": {"/srv/x": "f"}, "changed": {}, "changed": {"/etc/passwd": "f"}"#,
        ),
        // 変わったものを、ほかの項目の中に逃がす
        (
            5,
            r#""number_of_entries": {"total": 9, "added": 1, "changed": 1}, "added": {"/srv/x": "f"}, "changed": {"/srv/y": "f"}, "other": {"q": {"changed": {"/etc/passwd": "f"}}}"#,
        ),
        (
            5,
            r#""number_of_entries": {"total": 9, "added": 1, "changed": 1}, "added": {"/srv/x": "f"}, "changed": {"/srv/y": "f"}, "details": {"/srv/x": {"q": {"changed": {"/etc/passwd": "f"}}}}"#,
        ),
        (
            5,
            r#""number_of_entries": {"total": 9, "added": 1, "changed": 1}, "added": {"/srv/x": "f"}, "changed": {"/srv/y": "f"}, "databases": {"changed": {"/etc/passwd": "f"}, "details": {"/etc/passwd": {"size": {"new": 1}}}}"#,
        ),
        (0, r#""number_of_entries": {"total": 0}"#),
    ] {
        assert!(
            failed(&run(code, entries, &one, &[]).0, "aide"),
            "{entries}"
        );
    }
}

/// 載せきれない数の差分でも、入れ替わりに気付く。読めない文字のある名前で失敗にさせない
#[test]
fn many_aide_differences() {
    let hash = "a".repeat(64);
    let run = |names: &[String], past: &[Report]| {
        let added: Vec<String> = names.iter().map(|n| format!("\"{n}\": \"f\"")).collect();
        let runner = FakeRunner::new()
            .on(
                "sha256sum /var/lib/hell-audit/aide/aide.db.gz",
                0,
                &format!("{hash}  x\n"),
            )
            .on(
                "aide --config /etc/hell-audit/aide-json.conf --check",
                1,
                &format!(
                    "{{\"number_of_entries\": {{\"total\": 9, \"added\": {}}},\n\"added\": {{{}}}}}",
                    names.len(),
                    added.join(",\n")
                ),
            );
        let log = format!("t\tu\t{hash}\tr\n");
        let files = [
            ("/etc/hell-audit/aide-json.conf", ""),
            ("/var/lib/hell-audit/aide/accepted.log", log.as_str()),
        ];
        judge("aide", &files, runner, "", past)
    };
    let mut names: Vec<String> = (0..600).map(|n| format!("/srv/{n:03}")).collect();
    let (before, _) = run(&names, &[]);
    let data: aide::Data = facts(&before, "aide");
    assert_eq!((data.added.count, data.added.paths.len()), (600, 500));
    let (same, findings) = run(&names, std::slice::from_ref(&before));
    assert_eq!(
        findings,
        [found("aide_unaccepted", "added", Severity::Info)]
    );
    names[599] = "/srv/zzz".into();
    let (_, findings) = run(&names, &[before, same]);
    assert_eq!(
        findings,
        [found("aide_changed", "added", Severity::Warning)]
    );

    // 読めない文字のある名前は、同じものかどうかを言えない
    let odd = ["/srv/\u{fffd}", "/srv/\u{fffd}", "/srv/\u{1b}[2J\t"].map(str::to_owned);
    let (report, _) = run(&odd, &[]);
    let data: aide::Data = facts(&report, "aide");
    assert_eq!(data.added.count, 3);
    let (_, findings) = run(&odd, &[report]);
    assert_eq!(
        findings,
        [found("aide_changed", "added", Severity::Warning)]
    );
    // 制御文字は区別する
    let link = |c: char| {
        let (report, _) = run(&[format!("/srv/{c}")], &[]);
        facts::<aide::Data>(&report, "aide").added.digest
    };
    assert_ne!(link('\u{1}'), link('\u{2}'));

    let long: Vec<String> = (0..500)
        .map(|n| format!("/srv/{n:03}{}", ",".repeat(290)))
        .collect();
    let (report, _) = run(&long, &[]);
    let data: aide::Data = facts(&report, "aide");
    assert!(data.added.paths.len() < 250);
}

/// AIDE は、読めなかったファイルを標準エラー出力にだけ書く
#[test]
fn files_aide_could_not_read() {
    let hash = "a".repeat(64);
    let stderr = "WARNING: hash calculation: '/opt/run' has been changed\n\
                  WARNING: Dead symlink detected at /etc/x\n  NOTICE: x\n";
    let output = CommandOutput {
        code: 0,
        stdout: r#"{"number_of_entries": {"total": 9}}"#.into(),
        stderr: stderr.into(),
    };
    let runner = FakeRunner::new()
        .on(
            "sha256sum /var/lib/hell-audit/aide/aide.db.gz",
            0,
            &format!("{hash}  x\n"),
        )
        .on_result(
            "aide --config /etc/hell-audit/aide-json.conf --check",
            Ok(output),
        );
    let log = format!("t\tu\t{hash}\tr\n");
    let files = [
        ("/etc/hell-audit/aide-json.conf", ""),
        ("/var/lib/hell-audit/aide/accepted.log", log.as_str()),
    ];
    let (report, findings) = judge("aide", &files, runner, "", &[]);
    assert_eq!(facts::<aide::Data>(&report, "aide").warnings.count, 1);
    assert_eq!(
        findings,
        [found("aide_not_compared", "files", Severity::Warning)]
    );
}

/// 使う設定なのに動かないことを、「使っていない」にしない
#[test]
fn a_broken_aide_is_reported() {
    let files = [("/etc/hell-audit/aide-json.conf", "")];
    let (report, _) = judge("aide", &files, FakeRunner::new(), "", &[]);
    assert!(failed(&report, "aide"));
}

/// 見られなかったものを「無い」にしない。輪になったリンクは、root でも見られない
#[test]
fn unseen_is_not_absent() {
    let host = FakeHost::new(&[UBUNTU, PASSWD, GROUP, ("/home/alice/.ssh/x", "")]).unwrap();
    for (dir, name) in [
        ("home/alice/.ssh", "authorized_keys"),
        ("etc/letsencrypt", "live"),
    ] {
        let dir = host.root().join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(name, dir.join(name)).unwrap();
    }
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(FakeRunner::new()),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(
        &builtin(),
        &["access".to_owned(), "certs".to_owned()],
        at(0),
    );
    let errors = &report.modules["access"].errors;
    assert_eq!(errors.len(), 1);
    assert!(errors[0].what.contains("authorized_keys"), "{errors:?}");
    assert!(failed(&report, "certs"));
}

#[test]
fn rebooted_in_the_window() {
    let mut files: Vec<(&str, &str)> = PROC.to_vec();
    files[1] = ("/proc/uptime", "5400.5 10.0\n");
    let (_, findings) = judge("host", &files, base(), "", &[]);
    assert!(findings.contains(&found("rebooted_in_window", "", Severity::Info)));
    let (_, findings) = judge("host", &PROC, base(), "", &[]);
    assert!(!findings.iter().any(|f| f.0 == "rebooted_in_window"));
}

#[test]
fn kernel_log() {
    const KERNEL: &str = "\
Out of memory: Killed process 1234 (java) total-vm:100kB, anon-rss:10kB
Memory cgroup out of memory: Killed process 99 (node) total-vm:1kB
oom_reaper: reaped process 1234 (java)
blk_update_request: I/O error, dev sda, sector 2048 op 0x0:(READ)
I/O error, dev nvme0n1, sector 8 op 0x1:(WRITE) flags 0x0
Buffer I/O error on dev sda1, logical block 0, async page read
EXT4-fs warning: I/O error \u{1b}[31m
";
    let runner = FakeRunner::new().on(
        "journalctl --since -24h --no-pager -q -o cat _TRANSPORT=kernel",
        0,
        KERNEL,
    );
    let (report, findings) = judge("kernel", &[SYSTEMD], runner, "", &[]);
    assert_eq!(
        findings,
        [
            found("io_error", "", Severity::Warning),
            found("oom_kill", "", Severity::Warning),
        ]
    );
    let data: kernel::Data = facts(&report, "kernel");
    assert_eq!((data.oom_kills, data.io_errors), (2, 4));
    assert_eq!(
        data.io_devices.into_iter().collect::<Vec<_>>(),
        [
            ("nvme0n1".to_owned(), 1),
            ("sda".to_owned(), 1),
            ("sda1".to_owned(), 1)
        ]
    );
    let quiet = FakeRunner::new().on("journalctl", 0, "usb 1-1: new device\n");
    assert_eq!(judge("kernel", &[SYSTEMD], quiet, "", &[]).1, []);
}

#[test]
fn apparmor_denials() {
    const ON: (&str, &str) = ("/sys/module/apparmor/parameters/enabled", "Y\n");
    const PROFILES: (&str, &str) = (
        "/sys/kernel/security/apparmor/profiles",
        "nginx (complain)\nwho (enforce)\n/usr/bin/man (enforce)\nsnap (x) y (unconfined)\n",
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let avc = |at: i64, serial: u32, rest: &str| {
        format!("type=AVC msg=audit({at}.123:{serial}): apparmor={rest}\u{1d}FSUID=\"root\"\n")
    };
    let who = r#""DENIED" operation="open" class="file" profile="who" name="/etc/passwd" pid=9 comm="who" requested_mask="r" denied_mask="r" fsuid=0 ouid=0"#;
    let nginx = r#""ALLOWED" operation="open" profile="nginx" name="/srv/a" pid=9 comm="nginx" requested_mask="r""#;
    let mut log = avc(now - 90_000, 1, who); // 24 時間より前
    log += &avc(now - 60, 2, who);
    log += &avc(now - 50, 3, who);
    log += &avc(now - 40, 4, nginx);
    // 1 つのシステムコールで 2 つ止められた。番号は同じ
    for cap in ["dac_read_search", "dac_override"] {
        let rest = format!(
            r#""DENIED" operation="capable" class="cap" profile="/usr/bin/man" pid=9 comm="man" capability=1 capname="{cap}""#
        );
        log += &avc(now - 30, 5, &rest);
    }
    // 名前は止められたプロセスが決められる。16 進は戻してから、ふつうの字だけの値を残す
    log += &avc(
        now - 20,
        6,
        r#""DENIED" operation="open" profile="who" name=2F746D702F61 pid=9 comm=69676E6F726520616C6C requested_mask="r""#,
    );
    // 数えないもの: プロファイルの読み込み、AppArmor でない AVC
    log += &avc(
        now - 10,
        7,
        r#""STATUS" operation="profile_load" profile="unconfined" name="who" pid=9 comm="apparmor_parser""#,
    );
    log += &format!("type=AVC msg=audit({now}.1:8): avc:  denied  {{ read }} for pid=9\n");
    // カーネルのログ: 監査のログにあるものは数えず、無いもの (auditd が止まっていた間) は数える
    let kernel = format!(
        "audit: type=1400 audit({}.123:2): apparmor={who}\naudit: type=1400 audit({}.123:99): apparmor={who}\nfoo: audit: type=1400 audit({now}.1:100): apparmor={who}\n",
        now - 60,
        now - 5
    );
    let journal = |text: &str| {
        FakeRunner::new().on(
            "journalctl --since -24h --no-pager -q -o cat _TRANSPORT=kernel",
            0,
            text,
        )
    };
    let files = [
        ON,
        PROFILES,
        SYSTEMD,
        ("/var/log/audit/audit.log", log.as_str()),
    ];
    let (report, findings) = judge("apparmor", &files, journal(&kernel), "", &[]);
    assert_eq!(
        findings,
        [
            found("apparmor_denied", "/usr/bin/man", Severity::Warning),
            found("apparmor_denied", "who", Severity::Warning),
            found("apparmor_complain", "nginx", Severity::Info),
        ]
    );
    let data: apparmor::Data = facts(&report, "apparmor");
    assert_eq!((data.denied["who"], data.denied["/usr/bin/man"]), (4, 2));
    assert_eq!(data.allowed["nginx"], 1);
    let modes = data.modes.unwrap();
    assert_eq!(
        (modes["enforce"], modes["complain"], modes["unconfined"]),
        (2, 1, 1)
    );
    assert_eq!(data.complain.into_iter().collect::<Vec<_>>(), ["nginx"]);
    assert_eq!(
        (data.kinds[0].name.as_str(), data.kinds[0].count),
        ("/etc/passwd", 3)
    );
    assert!(data.kinds.iter().any(|k| k.name == "dac_override"));
    let hex = data.kinds.iter().find(|k| k.name == "/tmp/a").unwrap();
    assert_eq!(hex.program, "(other)");

    // 記録が無ければ、所見も無い。プロファイルの一覧が読めなくても、0 とは書かない
    let (report, findings) = judge("apparmor", &[ON, SYSTEMD], journal(""), "", &[]);
    assert_eq!(findings, []);
    assert_eq!(facts::<apparmor::Data>(&report, "apparmor").modes, None);
    // 止まっている
    let off = [(ON.0, "N\n"), SYSTEMD];
    assert_eq!(
        judge("apparmor", &off, journal(""), "", &[]).1,
        [found("apparmor_disabled", "", Severity::Warning)]
    );
    // カーネルに無ければ動かない
    let (report, _) = judge("apparmor", &[SYSTEMD], journal(""), "", &[]);
    assert!(matches!(
        report.modules["apparmor"].outcome,
        Outcome::Skipped { .. }
    ));
}

#[test]
fn tailscale_state() {
    let run = |code: i32, out: &str| {
        let runner = FakeRunner::new().on("tailscale status --json", code, out);
        judge("tailscale", &[], runner, "", &[])
    };
    let status = |state: &str, online: bool| {
        format!(
            r#"{{"Version":"1.90.1-t1","BackendState":"{state}","Self":{{"HostName":"web1","Online":{online}}},"Peer":{{"x":{{"HostName":"secret-peer"}}}}}}"#
        )
    };
    let (report, findings) = run(0, &status("Running", true));
    assert_eq!(findings, []);
    let data: tailscale::Data = facts(&report, "tailscale");
    assert_eq!(data.version, "1.90.1-t1");
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("secret-peer")
    );
    let down = [found("tailscale_down", "", Severity::Warning)];
    assert_eq!(run(0, &status("Running", false)).1, down);
    assert_eq!(run(0, &status("NeedsLogin", false)).1, down);
    let (report, findings) = run(1, "failed to connect to local tailscaled\n");
    assert_eq!(findings, down);
    let data: tailscale::Data = facts(&report, "tailscale");
    assert_eq!(data.backend_state, tailscale::NO_DAEMON);
    assert!(failed(&run(0, "?").0, "tailscale"));
    // 入っていなければ動かない
    let (report, _) = judge("tailscale", &[], FakeRunner::new(), "", &[]);
    assert!(matches!(
        report.modules["tailscale"].outcome,
        Outcome::Skipped { .. }
    ));
}

#[test]
fn ubuntu_pro_esm() {
    let updates = |apps: u32| {
        format!(
            r#"{{"_schema_version": "v1", "data": {{"attributes": {{"summary": {{"num_esm_apps_updates": {apps}, "num_esm_infra_updates": 0, "num_standard_security_updates": 0, "num_standard_updates": 18, "num_updates": 25}}, "updates": [{{"download_size": 177606, "origin": "esm.ubuntu.com", "package": "node-postcss", "provided_by": "esm-apps", "status": "pending_attach", "version": "8.5.8~esm1"}}, {{"origin": "archive.ubuntu.com", "package": "vim", "provided_by": "standard-updates", "status": "upgrade_available", "version": "2"}}]}}, "meta": {{"environment_vars": []}}, "type": "PackageUpdates"}}, "errors": [], "result": "success", "version": "38ubuntu0~26.04", "warnings": []}}"#
        )
    };
    let attached = |yes: bool| {
        format!(
            r#"{{"_schema_version": "v1", "data": {{"attributes": {{"contract_remaining_days": 0, "contract_status": null, "is_attached": {yes}, "is_attached_and_contract_valid": {yes}}}, "meta": {{"environment_vars": []}}, "type": "IsAttached"}}, "errors": [], "result": "success", "version": "38ubuntu0~26.04", "warnings": []}}"#
        )
    };
    let run = |apps: u32, yes: Option<bool>, past: &[Report]| {
        let mut runner =
            FakeRunner::new().on("pro api u.pro.packages.updates.v1", 0, &updates(apps));
        if let Some(yes) = yes {
            runner = runner.on("pro api u.pro.status.is_attached.v1", 0, &attached(yes));
        }
        judged("pro", &[], runner, "", past)
    };
    let (report, findings) = run(7, Some(false), &[]);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        (findings[0].code.as_str(), findings[0].severity),
        ("esm_updates", Severity::Info)
    );
    assert!(
        findings[0].message.contains("登録すれば"),
        "{}",
        findings[0].message
    );
    let data: pro::Data = facts(&report, "pro");
    assert_eq!(
        data.packages.into_iter().collect::<Vec<_>>(),
        ["node-postcss"]
    );
    assert_eq!(run(0, Some(true), &[]).1, []);
    // 登録しているのに続けて残っていれば warning
    let first = run(7, Some(true), &[]);
    assert_eq!(first.1[0].severity, Severity::Info);
    let second = run(7, Some(true), std::slice::from_ref(&first.0));
    assert_eq!(second.1[0].severity, Severity::Info);
    let past = [second.0.clone(), first.0.clone()];
    let third = run(7, Some(true), &past);
    assert_eq!(third.1[0].severity, Severity::Warning);
    // 登録しているかが分からなくても、更新があることは知らせる
    let unknown = run(7, None, &[]).1;
    assert!(
        unknown[0].message.contains("分からない"),
        "{}",
        unknown[0].message
    );
    let broken = FakeRunner::new().on(
        "pro api u.pro.packages.updates.v1",
        0,
        r#"{"result": "failure", "errors": [{"title": "x"}]}"#,
    );
    assert!(failed(&judged("pro", &[], broken, "", &[]).0, "pro"));
}

/// サーバーの時間帯 (+09:00) で、今から `hours` 時間前の時刻
fn local_time(hours: i64, iso: bool) -> String {
    let t = (OffsetDateTime::now_utc() - Duration::hours(hours))
        .to_offset(time::UtcOffset::from_hms(9, 0, 0).unwrap());
    let (day, clock) = (
        format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()),
        format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second()),
    );
    if iso {
        format!("{day}T{clock}+0900")
    } else {
        format!("{day} {clock}")
    }
}

#[test]
fn restarts_sources_and_package_activity_on_ubuntu() {
    const NEEDRESTART: &str = "\
NEEDRESTART-VER: 3.11
NEEDRESTART-KCUR: 7.0.0-44-generic
NEEDRESTART-KEXP: 7.0.0-48-generic
NEEDRESTART-KSTA: 3
NEEDRESTART-SVC: dbus.service
NEEDRESTART-SVC: nginx.service
NEEDRESTART-SVC: bad name;rm
NEEDRESTART-CONT: web (docker)
NEEDRESTART-SESS: alice @ session #3
";
    const INSTALLED: &str = "Listing...\n\
        jq/resolute,now 1.8.1-3 amd64 [installed]\n\
        krb5-locales/resolute-updates,now 1.22.1-2 all [installed,automatic]\n\
        mytool/now 0.1 amd64 [installed,local]\n";
    let log = format!(
        "{old} upgrade libc6:amd64 2.42-1 2.43-1\n\
         {new} install jq:amd64 <none> 1.8.1-3\n\
         {new} status installed jq:amd64 1.8.1-3\n\
         {new} upgrade openssl:amd64 3.5.5-1 3.5.5-2\n\
         {new} remove Bad;Name:amd64 1 <none>\n\
         {new} purge oldpkg:amd64 1 <none>\n",
        old = local_time(30, false),
        new = local_time(2, false)
    );
    let stamp = ("/var/lib/apt/periodic/update-success-stamp", "");
    let run = |needrestart: &str, past: &[Report]| {
        let runner = ubuntu("Listing...\n")
            .on("apt list --installed", 0, INSTALLED)
            .on("needrestart -b -r l", 0, needrestart);
        let files = [stamp, ("/var/log/dpkg.log", log.as_str())];
        judged("updates", &files, runner, "", past)
    };
    let (first, findings) = run(NEEDRESTART, &[]);
    let data: updates::Data = facts(&first, "updates");
    let restart = data.restart.unwrap();
    assert_eq!(
        restart.services.into_iter().collect::<Vec<_>>(),
        ["dbus.service", "nginx.service"]
    );
    assert_eq!(
        (restart.kernel.as_deref(), restart.containers),
        (Some("7.0.0-44-generic -> 7.0.0-48-generic"), 1)
    );
    assert_eq!(
        data.without_source.unwrap().into_iter().collect::<Vec<_>>(),
        ["mytool"]
    );
    let activity = data.activity.unwrap();
    let names = |action: &str| activity[action].iter().cloned().collect::<Vec<_>>();
    assert_eq!(names("install"), ["jq"]);
    assert_eq!(names("upgrade"), ["openssl"]);
    assert_eq!(names("purge"), ["oldpkg"]);
    assert!(!activity.contains_key("remove"));
    let codes: Vec<(&str, Severity)> = findings
        .iter()
        .map(|f| (f.code.as_str(), f.severity))
        .collect();
    for expected in [
        ("restart_needed", Severity::Info),
        ("package_without_source", Severity::Info),
        ("package_activity", Severity::Info),
    ] {
        assert!(codes.contains(&expected), "{expected:?}: {codes:?}");
    }
    let text = serde_json::to_string(&first).unwrap();
    assert!(!text.contains("alice") && !text.contains("rm"));

    // 3 回続けて待っているものだけを warning にする
    let second = run(NEEDRESTART, std::slice::from_ref(&first)).0;
    let fewer = NEEDRESTART.replace("NEEDRESTART-SVC: dbus.service\n", "");
    let (_, findings) = run(&fewer, &[second, first.clone()]);
    let pending: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.code == "restart_pending")
        .collect();
    assert_eq!(pending.len(), 1);
    assert!(
        pending[0].message.contains("nginx.service") && pending[0].message.contains("7.0.0-48")
    );
    assert!(!pending[0].message.contains("dbus"));

    // needrestart が無ければ、分からないと言う
    let runner = ubuntu("Listing...\n");
    let (report, findings) = judged("updates", &[], runner, "", &[]);
    assert!(findings.iter().any(|f| f.code == "restart_unknown"));
    let data: updates::Data = facts(&report, "updates");
    // 一覧をいつ新しくしたか分からなければ、リポジトリに無いとは言わない
    assert_eq!((data.without_source, data.activity), (None, None));
}

#[test]
fn restarts_sources_and_package_activity_on_rhel() {
    let log = format!(
        "{old} SUBDEBUG Installed: lynis-3.1.7-1.el9.noarch\n\
         {new} INFO --- logging initialized ---\n\
         {new} SUBDEBUG Upgrade: openssl-libs-1:3.5.1-7.el9.x86_64\n\
         {new} SUBDEBUG Upgraded: openssl-libs-1:3.5.1-4.el9.x86_64\n\
         {new} SUBDEBUG Installed: aide-0.19.2-7.el9.aarch64\n\
         {new} SUBDEBUG Erase: telnet-0.17-85.el9.x86_64\n",
        old = local_time(30, true),
        new = local_time(1, true)
    );
    let runner = base()
        .on("dnf -q -C repoquery --upgrades --qf", 0, "")
        .on("dnf -q -C repoquery --upgrades --security", 0, "")
        .on("rpm -qa", 0, "")
        .on(
            "dnf -q -C list --extras",
            0,
            "Extra Packages\nmytool.x86_64   0.1-1.el9   @commandline\n",
        )
        .on(
            "needs-restarting -r",
            0,
            "Reboot should not be necessary.\n",
        )
        .on(
            "needs-restarting -s",
            0,
            "sshd.service\nfirewalld.service\n",
        );
    let files = [
        ROCKY,
        ("/var/cache/dnf/baseos/repodata/repomd.xml", ""),
        ("/var/log/dnf.rpm.log", log.as_str()),
    ];
    let host = FakeHost::new(&files).unwrap();
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(runner),
        is_root: true,
        disabled: Default::default(),
    }
    .collect(&builtin(), &["updates".to_owned()], at(0));
    let data: updates::Data = facts(&report, "updates");
    assert_eq!(
        data.restart
            .unwrap()
            .services
            .into_iter()
            .collect::<Vec<_>>(),
        ["firewalld.service", "sshd.service"]
    );
    assert_eq!(
        data.without_source.unwrap().into_iter().collect::<Vec<_>>(),
        ["mytool.x86_64"]
    );
    let activity = data.activity.unwrap();
    let names = |action: &str| activity[action].iter().cloned().collect::<Vec<_>>();
    assert_eq!(names("install"), ["aide"]);
    assert_eq!(names("upgrade"), ["openssl-libs"]);
    assert_eq!(names("remove"), ["telnet"]);
}
