//! systemd のサービスの隔離の度合い (`systemd-analyze security`)。前の報告より弱くなったものを知らせる。
//!
//! 値は 0 (よく閉じ込めている) から 10 (何もしていない) まで。ユニットの名前と値だけを残す。

use std::collections::BTreeMap;

use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Exposure;

static MANIFEST: Manifest = Manifest {
    id: "exposure",
    version: 1,
    title: "systemd のサービスの隔離の度合いと、その悪化",
    commands: &["systemd-analyze"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Daily,
};

/// これ以上は、systemd が `UNSAFE` と呼ぶ (10 倍した値)
const UNSAFE: u16 = 90;
/// 残すユニットの数の上限
const MAX_UNITS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// ユニットの名前と、隔離の度合いを 10 倍した値 (`9.4` は 94)
    pub units: BTreeMap<String, u16>,
    /// 上限を超えて残さなかったユニットの数
    pub omitted: usize,
}

impl Module for Exposure {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("systemd-analyze") && host.exists("/run/systemd/system") {
            Availability::Ready
        } else {
            Availability::Missing("systemd で動いていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let spec = CommandSpec::new("systemd-analyze")
            .args(["security", "--no-pager"])
            .timeout(std::time::Duration::from_secs(300));
        Ok(RawOutput::new().with("security", host.run(spec)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let text = raw.require("security")?;
        let mut lines = text.lines();
        // 見出しが違えば、列の意味も違うかもしれない
        if !lines
            .next()
            .is_some_and(|l| l.split_whitespace().take(2).eq(["UNIT", "EXPOSURE"]))
        {
            return Err(ModuleError::Parse(
                "systemd-analyze security の見出し".into(),
            ));
        }
        let mut units = BTreeMap::new();
        for line in lines {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [name, value, ..] = words.as_slice() else {
                continue;
            };
            if let (true, Some(value)) = (is_unit(name), tenths(value)) {
                units.insert((*name).to_owned(), value);
            }
        }
        let omitted = units.len().saturating_sub(MAX_UNITS);
        let units: BTreeMap<String, u16> = units.into_iter().take(MAX_UNITS).collect();
        let unsafe_units = units.values().filter(|v| **v >= UNSAFE).count();
        let data = Data { units, omitted };
        Ok(Facts::new(&data)?.metric("unsafe_units", u32::try_from(unsafe_units).ok()))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let Some(before) = input.previous::<Data>() else {
            return Ok(Vec::new());
        };
        let worse: Vec<String> = data
            .units
            .iter()
            .filter_map(|(name, now)| {
                let old = *before.units.get(name)?;
                (*now > old).then(|| format!("{name} {} → {}", shown(old), shown(*now)))
            })
            .collect();
        if worse.is_empty() {
            return Ok(Vec::new());
        }
        let message = format!(
            "サービスの隔離が前の報告より弱くなった ({} 件): {}",
            worse.len(),
            worse
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("、")
        );
        Ok(vec![Finding::new(
            Severity::Warning,
            "systemd_exposure_increased",
            "",
            message,
        )])
    }
}

/// `9.4` を 94 にする。0 から 10 の小数 1 桁だけを受ける
fn tenths(text: &str) -> Option<u16> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
    if fraction.len() != 1 {
        return None;
    }
    let value = whole.parse::<u16>().ok()? * 10 + fraction.parse::<u16>().ok()?;
    (value <= 100).then_some(value)
}

fn shown(tenths: u16) -> String {
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// `nginx.service`、`user@1000.service` など。ほかの形の行は読み飛ばす
fn is_unit(name: &str) -> bool {
    let kinds = [".service", ".socket", ".timer", ".scope", ".mount", ".path"];
    (1..=120).contains(&name.len())
        && kinds.iter().any(|k| name.ends_with(k))
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '-' | '\\'))
}
