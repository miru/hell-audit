//! 決まりの確かめ (`testing::contract`) が、守っていないモジュールを見つけるか。
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use hell_audit_core::runner::CommandSpec;
use hell_audit_core::testing::contract::{Sample, check};
use hell_audit_core::testing::{FakeHost, FakeRunner};
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Layer, Manifest, Module,
    ModuleError, OsFamily, Privilege, RawOutput, Severity,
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
