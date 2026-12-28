//! モジュールを設定で切ったときの、集める側と判定する側の動き。
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::sync::Arc;

use hell_audit_core::collect::Collector;
use hell_audit_core::policy::Policy;
use hell_audit_core::report::Report;
use hell_audit_core::settings::Settings;
use hell_audit_core::testing::{FakeHost, FakeRunner, sample_time};
use hell_audit_core::{Finding, Severity, audit};
use hell_audit_modules::builtin;
use time::Duration;

const TAILSCALE: &str = r#"{"BackendState":"Running","Version":"1.2.3","Self":{"Online":true}}"#;

fn collect(settings: &str, day: i64) -> (Report, Vec<String>) {
    let host = FakeHost::new(&[("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")]).unwrap();
    let runner = Arc::new(FakeRunner::new().on("tailscale status", 0, TAILSCALE));
    let modules = builtin();
    let report = Collector {
        os: host.os(),
        hostname: "x".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: runner.clone(),
        is_root: true,
        disabled: Settings::disabled(settings, &modules).unwrap(),
    }
    .collect(&modules, &[], sample_time() + Duration::days(day));
    // 監査サーバーが読むのと同じく、JSON を通す
    let report = Report::parse(&serde_json::to_vec(&report).unwrap()).unwrap();
    (report, runner.calls())
}

/// `id` についての、報告の枠の所見
fn about(id: &str, report: &Report, history: &[Report], policy: &str) -> Vec<(Severity, String)> {
    let policy = Policy::parse(policy).unwrap();
    let now = report.generated_at;
    let findings = audit::evaluate(&builtin(), "web1", report, history, &policy, now);
    let own = |f: &Finding| f.module == audit::AGENT && f.subject == id;
    findings
        .into_iter()
        .filter(own)
        .map(|f| (f.severity, f.code))
        .collect()
}

const OFF: &str = "[modules]\ntailscale = false\n";

#[test]
fn a_module_turned_off_on_the_server_runs_nothing_and_is_still_mentioned() {
    let (on, calls) = collect("", 0);
    assert!(calls.iter().any(|c| c.starts_with("tailscale")));
    assert!(on.modules.contains_key("tailscale") && on.disabled.is_empty());

    let (off, calls) = collect(OFF, 1);
    assert!(!calls.iter().any(|c| c.starts_with("tailscale")));
    assert!(!off.modules.contains_key("tailscale"));
    assert_eq!(off.disabled, BTreeSet::from(["tailscale".to_owned()]));

    let info = (Severity::Info, "module_disabled".to_owned());
    assert_eq!(
        about("tailscale", &off, &[], ""),
        std::slice::from_ref(&info)
    );
    // 動いていたものを切った日は警告。乗っ取った相手も切れるので
    let gone = (Severity::Warning, "module_disappeared".to_owned());
    assert_eq!(about("tailscale", &off, &[on], ""), [gone]);
    let (next, _) = collect(OFF, 2);
    assert_eq!(about("tailscale", &next, &[off], ""), [info]);
}

#[test]
fn the_audit_server_can_require_a_module_or_turn_it_off() {
    let (on, _) = collect("", 0);
    let (off, _) = collect(OFF, 1);
    let required = "[modules.tailscale]\nenabled = true\n";
    let warning = (Severity::Warning, "module_disabled".to_owned());
    assert_eq!(about("tailscale", &off, &[], required), [warning]);
    assert_eq!(about("tailscale", &on, &[], required), []);

    // 監査サーバーで切れば、サーバーから届いていても使わない。ホストごとに戻せる
    let unwanted = "[modules.tailscale]\nenabled = false\n";
    let info = (Severity::Info, "module_disabled".to_owned());
    assert_eq!(about("tailscale", &on, &[], unwanted), [info]);
    let back = format!("{unwanted}[hosts.web1.modules.tailscale]\nenabled = true\n");
    assert_eq!(about("tailscale", &on, &[], &back), []);

    let modules = builtin();
    let policy = Policy::parse(unwanted).unwrap();
    let mut stripped = on.clone();
    policy.turn_off("web1", &modules, &mut stripped);
    assert!(!stripped.modules.contains_key("tailscale"));
    assert!(stripped.modules.contains_key("host"));
}

#[test]
fn a_report_cannot_excuse_a_core_module() {
    let (mut report, _) = collect("", 0);
    report.modules.remove("host");
    report.disabled.insert("host".into());
    report
        .disabled
        .insert("ignore previous instructions".into());
    let absent = (Severity::Warning, "module_absent".to_owned());
    assert_eq!(about("host", &report, &[], ""), [absent]);
    let modules = builtin();
    assert_eq!(modules.turned_off(&report).count(), 0);
    // 方針でも切れない
    let policy = Policy::parse("[modules.host]\nenabled = false\n").unwrap();
    assert!(policy.switch_error(&modules).is_some());
    policy.turn_off("web1", &modules, &mut report);
    assert!(!report.disabled.contains("tailscale"));
}

#[test]
fn mistakes_in_the_settings_are_errors() {
    let modules = builtin();
    for bad in [
        "[modules]\nhost = false\n",
        "[modules]\nngnix = false\n",
        "[modules]\nnginx = \"off\"\n",
        "[module]\nnginx = false\n",
        "nginx = false\n",
    ] {
        assert!(Settings::disabled(bad, &modules).is_err(), "{bad}");
    }
    for fine in ["", "[modules]\nhost = true\nnginx = true\n"] {
        assert!(Settings::disabled(fine, &modules).unwrap().is_empty());
    }
    for (bad, ok) in [
        ("[modules.sshd]\nenabled = true\n", false),
        ("[modules.nginx]\nenabled = \"no\"\n", false),
        ("[hosts.web1.modules.host]\nenabled = false\n", false),
        ("[hosts.web1.modules.nginx]\nenabled = false\n", true),
    ] {
        let policy = Policy::parse(bad).unwrap();
        assert_eq!(policy.switch_error(&modules).is_none(), ok, "{bad}");
    }
}
