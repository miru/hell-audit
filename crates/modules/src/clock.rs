//! 時刻の同期。chrony があれば chrony に、無ければ systemd に聞く。
//!
//! 時刻がずれると、ログの突き合わせと証明書の検証が信用できなくなる。

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Clock;

static MANIFEST: Manifest = Manifest {
    id: "time",
    version: 1,
    title: "時刻の同期 (chrony、systemd)",
    commands: &["chronyc", "timedatectl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// どれに聞いたか (`chrony` か `systemd`)
    pub source: String,
    pub synchronized: bool,
    /// 正しい時刻との差。systemd に聞いたときは分からない
    pub offset_seconds: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    max_offset_seconds: f64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_offset_seconds: 1.0,
        }
    }
}

impl Module for Clock {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.exists("/run/systemd/system")
            && (host.has_command("chronyc") || host.has_command("timedatectl"))
        {
            Availability::Ready
        } else {
            Availability::Missing("chrony も systemd も動いていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        if host.has_command("chronyc") {
            let tracking = CommandSpec::new("chronyc").args(["-c", "tracking"]);
            return Ok(RawOutput::new().with("chrony", host.run(tracking)?.stdout));
        }
        let show = CommandSpec::new("timedatectl").args(["show", "--property=NTPSynchronized"]);
        Ok(RawOutput::new().with("systemd", host.run(show)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let bad = |text: &str| ModuleError::Parse(format!("時刻の同期: {}", clean(text, 100)));
        let data = if let Some(text) = raw.get("chrony") {
            let fields: Vec<&str> = text.trim().split(',').collect();
            let (Some(offset), Some(leap)) = (fields.get(4), fields.get(13)) else {
                return Err(bad(text));
            };
            Data {
                source: "chrony".into(),
                synchronized: *leap != "Not synchronised",
                offset_seconds: Some(offset.parse().map_err(|_| bad(text))?),
            }
        } else {
            let text = raw.require("systemd")?;
            Data {
                source: "systemd".into(),
                synchronized: match text.trim() {
                    "NTPSynchronized=yes" => true,
                    "NTPSynchronized=no" => false,
                    _ => return Err(bad(text)),
                },
                offset_seconds: None,
            }
        };
        Ok(Facts::new(&data)?.metric("offset_seconds", data.offset_seconds))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = Vec::new();
        if !data.synchronized {
            let message = format!("時刻が同期していない ({})", data.source);
            out.push(Finding::new(
                Severity::Warning,
                "time_not_synchronized",
                "",
                message,
            ));
        }
        if let Some(offset) = data.offset_seconds
            && offset.abs() > policy.max_offset_seconds
        {
            let message = format!("時刻が {offset} 秒ずれている");
            out.push(Finding::new(Severity::Warning, "time_offset", "", message));
        }
        Ok(out)
    }
}
