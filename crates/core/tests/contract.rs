//! 決まりの確かめ (`testing::contract`) が、守っていないモジュールを見つけるか。
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;

use hell_audit_core::collect::Collector;
use hell_audit_core::policy::Policy;
use hell_audit_core::report::{ModuleReport, Outcome};
use hell_audit_core::runner::CommandSpec;
use hell_audit_core::testing::contract::{Sample, check};
use hell_audit_core::testing::{FakeHost, FakeRunner, sample_time};
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Layer, Manifest, Module,
    ModuleError, ModuleSet, OsFamily, Privilege, RawOutput, Severity, audit,
};
use serde_json::json;

/// 決まりを破り続けるモジュール
struct Careless;

static MANIFEST: Manifest = Manifest {
    id: "Careless",
    version: 0,
    title: "",
    commands: &["/usr/bin/tool", "ctl", "ctl"],
    families: &[OsFamily::Debian],
    privilege: Privilege::User,
    interval: Interval::Daily,
};

impl Module for Careless {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }
    fn detect(&self, _: &HostCtx) -> Availability {
        Availability::Ready
    }
    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // 宣言していないコマンドの失敗を握りつぶす
        let _ = host.run(CommandSpec::new("id"));
        Ok(RawOutput::new().with_ok("out", host.run(CommandSpec::new("ctl")).map(|o| o.stdout)))
    }
    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        Facts::new(&json!({"all": raw.get("out").unwrap()}))
    }
    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let text = input.facts.data["all"].as_str().unwrap();
        let f = Finding::new(Severity::Warning, "Bad Code", "", "");
        Ok(vec![
            f.clone(),
            Finding {
                message: text.into(),
                ..f
            },
        ])
    }
}

fn broken(list: &[String], wanted: &[&str]) {
    for w in wanted {
        assert!(list.iter().any(|l| l.contains(w)), "{w}: {list:#?}");
    }
}

#[test]
fn careless_module_is_caught_without_samples() {
    broken(
        &check(&Careless, Layer::External),
        &[
            "id は英小文字",
            "外部モジュールの id",
            "version は 1 から",
            "title が空",
            "コマンドの名前だけ",
            "commands が重なっている",
            "detect が Missing",
            "parse が panic",
            "evaluate が panic",
        ],
    );
}

#[test]
fn careless_module_is_caught_with_a_sample() {
    let host = FakeHost::new(&[("/etc/os-release", "ID=ubuntu\n")]).unwrap();
    let sample = Sample {
        host: &host,
        runner: FakeRunner::new().on("ctl", 0, "token=\"abc\""),
        secrets: &["token=\"abc\""],
        policy: json!({}),
    };
    broken(
        &sample.check(&Careless).unwrap_err(),
        &[
            "集めるときの失敗: id",
            "知らない方針の項目",
            "所見が 2 つある",
            "code は英小文字",
            "message が空",
            "出てはいけない文",
        ],
    );
}

/// 判定の中の不具合を突く報告が 1 台から来ても、ほかの結果まで失わない
#[test]
fn a_panic_while_judging_is_a_finding() {
    let modules = ModuleSet::new().with(Careless);
    let host = FakeHost::new(&[("/etc/os-release", "ID=ubuntu\n")]).unwrap();
    let mut report = Collector {
        os: host.os(),
        hostname: "sample".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: Arc::new(FakeRunner::new()),
        is_root: true,
        disabled: BTreeSet::new(),
    }
    .collect(&modules, &[], sample_time());
    let facts = Facts::new(&json!({"all": 1})).unwrap();
    report.modules.insert(
        MANIFEST.id.into(),
        ModuleReport {
            version: MANIFEST.version,
            duration_ms: 0,
            outcome: Outcome::Ok { facts },
            errors: Vec::new(),
        },
    );
    let policy = Policy::parse("").unwrap();
    let findings = audit::evaluate(&modules, "web1", &report, &[], &policy, sample_time());
    assert!(
        findings
            .iter()
            .any(|f| f.code == "evaluation_failed" && f.subject == MANIFEST.id),
        "{findings:#?}"
    );
}
