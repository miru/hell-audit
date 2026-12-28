//! systemd のユニット。失敗しているものと、動いていてほしいのに動いていないもの。

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Services;

static MANIFEST: Manifest = Manifest {
    id: "services",
    version: 1,
    title: "失敗したサービスと、動いていてほしいサービス (systemd)",
    commands: &["systemctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 読み込まれている service、socket、timer
    pub units: Vec<Unit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unit {
    pub name: String,
    /// `active`、`inactive`、`failed` など
    pub active: String,
    /// `running`、`exited`、`waiting` など
    pub sub: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 動いていなければ critical にするユニット (`nginx.service` など)
    required: Vec<String>,
}

impl Module for Services {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.exists("/run/systemd/system") && host.has_command("systemctl") {
            Availability::Ready
        } else {
            Availability::Missing("systemd で動いていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let list = CommandSpec::new("systemctl").args([
            "list-units",
            "--all",
            "--type=service,socket,timer",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--full",
        ]);
        Ok(RawOutput::new().with("units", host.run(list)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let units = raw
            .require("units")?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                // 古い systemd は、失敗したユニットの前に印を付ける
                let line = line.trim_start().trim_start_matches(['●', '*', ' ']);
                let mut words = line.split_whitespace();
                let (Some(name), Some(_load), Some(active), Some(sub)) =
                    (words.next(), words.next(), words.next(), words.next())
                else {
                    let shown = clean(line, 100);
                    return Err(ModuleError::Parse(format!("ユニットの行: {shown}")));
                };
                Ok(Unit {
                    name: clean(name, 200),
                    active: clean(active, 30),
                    sub: clean(sub, 30),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if units.is_empty() {
            return Err(ModuleError::Parse("ユニットが 1 つも無い".into()));
        }
        let failed = units.iter().filter(|u| u.active == "failed").count();
        Ok(Facts::new(&Data { units })?.metric("failed_units", u32::try_from(failed).ok()))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let failed = data.units.iter().filter(|u| u.active == "failed").map(|u| {
            let message = format!("{} が失敗している", u.name);
            Finding::new(Severity::Critical, "unit_failed", &u.name, message)
        });
        let missing = policy.required.iter().filter_map(|name| {
            let state = data.units.iter().find(|u| u.name == *name);
            let state = state.map_or("読み込まれていない", |u| u.active.as_str());
            // failed は上で出している
            (!matches!(state, "active" | "reloading" | "failed")).then(|| {
                let message = format!("{name} が動いていない ({state})");
                Finding::new(Severity::Critical, "required_unit_inactive", name, message)
            })
        });
        Ok(failed.chain(missing).collect())
    }
}
