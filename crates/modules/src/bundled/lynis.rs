//! lynis: 設定の強化の点検。入っているサーバーでだけ動く。

use std::collections::BTreeSet;
use std::time::Duration;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Lynis;

static MANIFEST: Manifest = Manifest {
    id: "lynis",
    version: 1,
    title: "設定の強化の点検 (lynis)",
    commands: &["lynis"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

const REPORT: &str = "report.dat";
const MAX_ITEMS: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub version: Option<String>,
    pub hardening_index: Option<u8>,
    pub tests_performed: Option<u32>,
    pub warnings: Vec<Item>,
    pub suggestions: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// lynis の試験の ID (`SSH-7408` など)
    pub id: String,
    pub text: String,
    /// 同じ試験が出す別々の指摘を見分ける値。無ければ空
    pub details: String,
    pub solution: String,
}

impl Item {
    /// 指摘を見比べるときの名前。`ID` か `ID|details`
    pub fn key(&self) -> String {
        if self.details.is_empty() {
            self.id.clone()
        } else {
            format!("{}|{}", self.id, self.details)
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 前の報告から強化指数がこれだけ下がったら warning にする
    index_drop: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { index_drop: 3 }
    }
}

impl Module for Lynis {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("lynis") {
            Availability::Ready
        } else {
            Availability::Missing("lynis が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let dir = host.temp_dir()?;
        host.run(
            CommandSpec::new("lynis")
                .args(["audit", "system", "--cronjob", "--no-log", "--report-file"])
                .arg(dir.path().join(REPORT))
                // 78 は「警告があった」(error-on-warnings=yes にしているとき)
                .ok_codes(&[0, 78])
                .timeout(Duration::from_secs(20 * 60)),
        )?;
        Ok(RawOutput::new().with("report", host.read_temp(&dir, REPORT, 8 * 1024 * 1024)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let mut data = Data::default();
        for line in raw.require("report")?.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "lynis_version" => data.version = Some(clean(value, 20)),
                "hardening_index" => data.hardening_index = value.trim().parse().ok(),
                "lynis_tests_done" => data.tests_performed = value.trim().parse().ok(),
                "warning[]" => push(&mut data.warnings, value),
                "suggestion[]" => push(&mut data.suggestions, value),
                _ => {}
            }
        }
        // 途中で終わった報告を「指摘なし」と取り違えない
        if data.hardening_index.is_none() {
            return Err(ModuleError::Parse("lynis の強化指数が無い".into()));
        }
        Ok(Facts::new(&data)?
            .metric("hardening_index", data.hardening_index)
            .metric("warnings", u32::try_from(data.warnings.len()).ok())
            .metric("suggestions", u32::try_from(data.suggestions.len()).ok()))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let previous: Option<Data> = input.previous();
        let keys = |items: &[Item]| items.iter().map(Item::key).collect::<BTreeSet<_>>();
        let known_warnings = previous.as_ref().map(|p| keys(&p.warnings));
        let known_suggestions = previous.as_ref().map(|p| keys(&p.suggestions));

        let mut out = Vec::new();
        for item in &data.warnings {
            let key = item.key();
            // 最初の報告は基準にするだけで、「新しい」とは言わない
            let new = known_warnings.as_ref().is_some_and(|k| !k.contains(&key));
            let (severity, code) = if new {
                (Severity::Warning, "lynis_new_warning")
            } else {
                (Severity::Info, "lynis_warning")
            };
            out.push(Finding::new(
                severity,
                code,
                &key,
                format!("{}: {}", item.id, item.text),
            ));
        }
        for item in &data.suggestions {
            let key = item.key();
            if known_suggestions
                .as_ref()
                .is_some_and(|k| !k.contains(&key))
            {
                let message = format!("{}: {}", item.id, item.text);
                out.push(Finding::new(
                    Severity::Info,
                    "lynis_new_suggestion",
                    &key,
                    message,
                ));
            }
        }
        let before = previous.as_ref().and_then(|p| p.hardening_index);
        if let (Some(before), Some(now)) = (before, data.hardening_index)
            && before.saturating_sub(now) >= policy.index_drop.max(1)
        {
            let message = format!("lynis の強化指数が {before} から {now} に下がった");
            out.push(Finding::new(
                Severity::Warning,
                "lynis_index_dropped",
                "",
                message,
            ));
        }
        Ok(out)
    }
}

/// `試験の ID|文|詳細|対処|`
fn push(items: &mut Vec<Item>, value: &str) {
    let mut parts = value.split('|').map(|p| if p == "-" { "" } else { p });
    let mut next = |max| clean(parts.next().unwrap_or_default(), max);
    let item = Item {
        id: next(40),
        text: next(200),
        details: next(200),
        solution: next(200),
    };
    if items.len() < MAX_ITEMS && !items.iter().any(|i| i.key() == item.key()) {
        items.push(item);
    }
}
