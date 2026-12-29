//! Ubuntu Pro の ESM (esm-infra、esm-apps) でだけ届く更新。
//!
//! `pro api` は apt の一覧と Pro のクライアントのファイルを読むだけで、外へは問い合わせない。
//! `pro security-status` は Livepatch を動かすので使わない。

use std::collections::BTreeSet;
use std::time::Duration;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub struct Pro;

static MANIFEST: Manifest = Manifest {
    id: "pro",
    version: 1,
    title: "Ubuntu Pro の ESM でだけ届く更新",
    commands: &["pro"],
    families: &[OsFamily::Debian],
    privilege: Privilege::User,
    interval: Interval::Daily,
};

/// 名前を残すパッケージの上限
const MAX_NAMES: usize = 100;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// Ubuntu Pro に登録しているか。分からなければ無し
    pub attached: Option<bool>,
    pub esm_infra_updates: u32,
    pub esm_apps_updates: u32,
    /// ESM で届く更新のパッケージの名前
    pub packages: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 登録しているのに同じ更新がこの回数だけ続けて残っていたら warning にする (updates と同じ)
    pending_reports: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { pending_reports: 3 }
    }
}

impl Data {
    /// 数は、乗っ取られたサーバーが好きに書ける。あふれても止まらないようにする
    fn total(&self) -> u32 {
        self.esm_infra_updates.saturating_add(self.esm_apps_updates)
    }
}

impl Module for Pro {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.os().id != "ubuntu" {
            Availability::Missing("Ubuntu でない".into())
        } else if host.has_command("pro") {
            Availability::Ready
        } else {
            Availability::Missing("Ubuntu Pro のクライアント (pro) が無い".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let api = |endpoint: &str| {
            CommandSpec::new("pro")
                .args(["api", endpoint])
                .timeout(Duration::from_secs(300))
        };
        let updates = host.run(api("u.pro.packages.updates.v1"))?;
        let attached = host.run(api("u.pro.status.is_attached.v1"));
        Ok(RawOutput::new()
            .with("updates", updates.stdout)
            .with_ok("attached", attached.map(|o| o.stdout)))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let updates = attributes(raw.require("updates")?)
            .ok_or_else(|| ModuleError::Parse("pro api u.pro.packages.updates.v1".into()))?;
        let number = |key: &str| {
            updates
                .pointer(&format!("/summary/{key}"))
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| ModuleError::Parse(format!("pro api の {key}")))
        };
        let mut packages = BTreeSet::new();
        for update in updates
            .get("updates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let text = |key: &str| update.get(key).and_then(Value::as_str).unwrap_or("");
            if text("provided_by").starts_with("esm") && packages.len() < MAX_NAMES {
                packages.insert(clean(text("package"), 100));
            }
        }
        let data = Data {
            attached: raw
                .get("attached")
                .and_then(attributes)
                .and_then(|a| a.get("is_attached")?.as_bool()),
            esm_infra_updates: number("num_esm_infra_updates")?,
            esm_apps_updates: number("num_esm_apps_updates")?,
            packages,
        };
        let total = data.total();
        Ok(Facts::new(&data)?.metric("esm_updates", Some(total)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let total = data.total();
        if total == 0 {
            return Ok(Vec::new());
        }
        let counts = format!(
            "esm-infra {}、esm-apps {}",
            data.esm_infra_updates, data.esm_apps_updates
        );
        let names = list(&data.packages);
        let finding = match data.attached {
            Some(true) => {
                // updates の security_updates_pending と同じく、続けて残っているものだけを問題にする
                let before = policy.pending_reports.saturating_sub(1);
                let past: Vec<Data> = input
                    .history
                    .iter()
                    .take(before)
                    .filter_map(|f| f.typed().ok())
                    .collect();
                let lasting = past.len() == before
                    && past.iter().all(|p| {
                        p.attached == Some(true)
                            && p.total() > 0
                            && !p.packages.is_disjoint(&data.packages)
                    });
                if lasting {
                    let message = format!(
                        "ESM の更新が {} 回続けて残っている ({total} 件、{counts}): {names}",
                        policy.pending_reports
                    );
                    Finding::new(Severity::Warning, "esm_updates", "", message)
                } else {
                    let message = format!("ESM の更新がある ({total} 件、{counts}): {names}");
                    Finding::new(Severity::Info, "esm_updates", "", message)
                }
            }
            Some(false) => {
                let message = format!(
                    "Ubuntu Pro に登録すれば届く ESM の更新がある ({total} 件、{counts}): {names}"
                );
                Finding::new(Severity::Info, "esm_updates", "", message)
            }
            None => {
                let message = format!(
                    "ESM の更新がある (Ubuntu Pro に登録しているかは分からない。{total} 件、{counts}): {names}"
                );
                Finding::new(Severity::Info, "esm_updates", "", message)
            }
        };
        Ok(vec![finding])
    }
}

/// `pro api` の答えは `{"result": "success", "data": {"attributes": …}}` に包まれている
fn attributes(text: &str) -> Option<Value> {
    let doc: Value = serde_json::from_str(text).ok()?;
    if doc.get("result")?.as_str()? != "success" {
        return None;
    }
    doc.pointer("/data/attributes").cloned()
}

fn list(names: &BTreeSet<String>) -> String {
    let shown: Vec<&str> = names.iter().take(20).map(String::as_str).collect();
    match names.len().saturating_sub(20) {
        0 => shown.join("、"),
        more => format!("{} ほか {more} 件", shown.join("、")),
    }
}
