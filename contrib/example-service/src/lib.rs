//! 外部モジュールの見本。**架空の**サービス `exampled` の状態、失敗の数、版を見る。
//!
//! 作り方は `docs/module-dev_ja.md`。このフォルダを写し、名前と中身を置き換えて使う。
//! 見本なので、実行ファイルには組み込んでいない。

use std::collections::BTreeSet;

use hell_audit_core::runner::CommandSpec;
use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};

pub struct ExampleService;

/// 宣言。`commands` に無いコマンドは動かせない
static MANIFEST: Manifest = Manifest {
    id: "example-service",
    version: 1,
    title: "架空のサービス exampled の状態",
    commands: &["examplectl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

/// 設定のファイル。読むパスは、コードに書いた定数だけ
const CONFIG: &str = "/etc/exampled.conf";
const MAX_CONFIG: u64 = 64 * 1024;

/// 報告に入れる事実。監査サーバーに届くのはこれだけ。
/// トークン、ユーザー名、URL、ログの本文は入れない
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub running: bool,
    pub version: String,
    pub failed_jobs: u32,
    /// 認証なしで受け付ける設定か。設定のファイルを読めなければ `None`
    pub open_access: Option<bool>,
}

/// 判定の方針 (`policy.toml` の `[modules.example-service]`)。
/// `enabled` は本体が使うので、ここには書かない
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    failed_jobs_warning: u32,
    /// 出さない所見の code
    skip: BTreeSet<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            failed_jobs_warning: 5,
            skip: BTreeSet::new(),
        }
    }
}

impl Module for ExampleService {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    /// サーバーで動く。入っていなければ、理由を返して終わる
    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("examplectl") {
            Availability::Ready
        } else {
            Availability::Missing("exampled が入っていない".into())
        }
    }

    /// サーバーで動く。集めるだけで、解釈しない
    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // 止まっていると 3 で終わる。それも「止まっている」という事実
        let status = CommandSpec::new("examplectl")
            .arg("status")
            .ok_codes(&[0, 3]);
        Ok(RawOutput::new()
            .with("status", host.run(status)?.stdout)
            // 読めなくても続ける。読めなかったことは HostCtx が報告に残す
            .with_ok("config", host.read(CONFIG, MAX_CONFIG)))
    }

    /// 純粋な変換。形が違えば、推測せずに失敗にする
    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let status = raw.require("status")?;
        let value = |name: &str| {
            status
                .lines()
                .filter_map(|line| line.split_once('='))
                .find_map(|(k, v)| (k == name).then_some(v.trim()))
                .ok_or_else(|| ModuleError::Parse(format!("status に {name} が無い")))
        };
        let data = Data {
            running: match value("state")? {
                "running" => true,
                "stopped" => false,
                _ => return Err(ModuleError::Parse("知らない state".into())),
            },
            // サーバーから来た文は clean を通し、長さを切る
            version: clean(value("version")?, 40),
            failed_jobs: value("failed_jobs")?
                .parse()
                .map_err(|_| ModuleError::Parse("failed_jobs が数でない".into()))?,
            open_access: raw
                .get("config")
                .map(|text| text.lines().any(|line| line.trim() == "auth = none")),
        };
        let failed = data.failed_jobs;
        Ok(Facts::new(&data)?.metric("failed_jobs", Some(failed)))
    }

    /// 監査サーバーで動く純粋な変換。サーバーには触れない
    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let policy: Policy = input.policy()?;
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        if !data.running {
            let message = "exampled が止まっている";
            out.push(Finding::new(Severity::Warning, "example_down", "", message));
        }
        if data.failed_jobs >= policy.failed_jobs_warning {
            let message = format!("exampled の処理が {} 件失敗している", data.failed_jobs);
            out.push(Finding::new(
                Severity::Warning,
                "example_jobs_failed",
                "",
                message,
            ));
        }
        if data.open_access == Some(true) {
            let message = format!("exampled が認証なしで受け付ける設定になっている ({CONFIG})");
            out.push(Finding::new(
                Severity::Critical,
                "example_open_access",
                "",
                message,
            ));
        }
        // 前の報告と比べる。前の報告が無ければ何も言わない
        if let Some(before) = input.previous::<Data>()
            && before.version != data.version
        {
            let message = format!(
                "exampled の版が {} から {} になった",
                before.version, data.version
            );
            out.push(Finding::new(
                Severity::Info,
                "example_version_changed",
                "",
                message,
            ));
        }
        out.retain(|f| !policy.skip.contains(&f.code));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hell_audit_core::Layer;
    use hell_audit_core::testing::contract::{Checked, Sample, check};
    use hell_audit_core::testing::{FakeHost, FakeRunner};
    use serde_json::{Value, json};

    // 期待する結果は、exampled の仕様 (ここでは架空) から決める。動かした結果を写さない
    const RUNNING: &str = "state=running\nversion=1.2.3\nfailed_jobs=0\ntoken=s3cr3t-token\n";
    const STOPPED: &str = "state=stopped\nversion=1.2.3\nfailed_jobs=7\ntoken=s3cr3t-token\n";

    fn sample(code: i32, status: &str, config: &str, policy: Value) -> Checked {
        let files = [
            ("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n"),
            (CONFIG, config),
        ];
        let host = FakeHost::new(&files).unwrap();
        let sample = Sample {
            host: &host,
            runner: FakeRunner::new().on("examplectl status", code, status),
            secrets: &["s3cr3t-token", "p4ssw0rd"],
            policy,
        };
        sample.check(&ExampleService).unwrap()
    }

    fn codes(checked: &Checked) -> Vec<&str> {
        checked.findings.iter().map(|f| f.code.as_str()).collect()
    }

    #[test]
    fn keeps_the_contract() {
        assert_eq!(check(&ExampleService, Layer::External), [""; 0]);
    }

    #[test]
    fn healthy_service_has_no_findings() {
        let checked = sample(
            0,
            RUNNING,
            "auth = password\npassword = p4ssw0rd\n",
            json!({}),
        );
        assert_eq!(codes(&checked), [""; 0]);
        assert_eq!(checked.facts.metrics["failed_jobs"], 0.0);
    }

    #[test]
    fn problems_are_reported_and_policy_changes_the_threshold() {
        let checked = sample(3, STOPPED, "auth = none\n", json!({}));
        assert_eq!(
            codes(&checked),
            ["example_down", "example_jobs_failed", "example_open_access"]
        );
        let policy = json!({"failed_jobs_warning": 8, "skip": ["example_down"]});
        let checked = sample(3, STOPPED, "auth = none\n", policy);
        assert_eq!(codes(&checked), ["example_open_access"]);
    }

    #[test]
    fn unknown_output_is_a_failure_and_not_a_clean_bill() {
        for status in [
            "",
            "state=exploded\nversion=1\nfailed_jobs=0\n",
            "state=running\n",
        ] {
            let raw = RawOutput::new().with("status", status);
            assert!(ExampleService.parse(&raw).is_err(), "{status}");
        }
    }

    #[test]
    fn a_new_version_is_mentioned_once_there_is_something_to_compare() {
        let before = sample(0, RUNNING, "", json!({})).facts;
        let now = sample(0, &RUNNING.replace("1.2.3", "1.3.0"), "", json!({})).facts;
        let findings = ExampleService
            .evaluate(&EvalInput {
                facts: &now,
                history: &[&before],
                policy: &json!({}),
                now: hell_audit_core::testing::sample_time(),
            })
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "example_version_changed");
    }
}
