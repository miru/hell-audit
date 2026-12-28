//! Docker のコンテナの状態。
//!
//! コマンド、環境変数、ラベルには秘密が入ることがあるので、集めるのは名前、イメージ、状態だけにする。

use std::collections::BTreeMap;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Docker;

static MANIFEST: Manifest = Manifest {
    id: "docker",
    version: 1,
    title: "Docker のコンテナの状態",
    commands: &["docker"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

const FORMAT: &str = r#"{"name":{{json .Names}},"image":{{json .Image}},"state":{{json .State}},"status":{{json .Status}}}"#;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub name: String,
    pub image: String,
    /// `running`、`exited`、`restarting` など
    pub state: String,
    /// `Up 3 days (healthy)` など
    pub status: String,
}

impl Module for Docker {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if !host.has_command("docker") {
            Availability::Missing("docker が入っていない".into())
        } else if !host.exists("/run/docker.sock") {
            Availability::Missing("docker が動いていない".into())
        } else {
            Availability::Ready
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let ps = CommandSpec::new("docker").args(["ps", "-a", "--no-trunc", "--format", FORMAT]);
        Ok(RawOutput::new().with("ps", host.run(ps)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let containers = raw
            .require("ps")?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let c: Container = serde_json::from_str(line)?;
                Ok(Container {
                    name: clean(&c.name, 200),
                    image: clean(&c.image, 300),
                    state: clean(&c.state, 30),
                    status: clean(&c.status, 100),
                })
            })
            .collect::<Result<Vec<_>, ModuleError>>()?;
        let running = containers.iter().filter(|c| c.state == "running").count();
        Ok(Facts::new(&Data { containers })?
            .metric("running_containers", u32::try_from(running).ok()))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let previous: Option<Data> = input.previous();
        let known: Option<BTreeMap<&str, &Container>> = previous
            .as_ref()
            .map(|p| p.containers.iter().map(|c| (c.name.as_str(), c)).collect());
        let mut out = Vec::new();
        for c in &data.containers {
            let before = known.as_ref().and_then(|k| k.get(c.name.as_str()));
            let mut add = |severity, code, message: String| {
                out.push(Finding::new(severity, code, &c.name, message));
            };
            if c.state != "running" {
                // 前から止まっているもの (終わった仕事など) は、知らせるだけにする
                let severity = if before.is_some_and(|b| b.state == "running") {
                    Severity::Warning
                } else {
                    Severity::Info
                };
                let message = format!("コンテナ {} が {}: {}", c.name, c.state, c.status);
                add(severity, "container_not_running", message);
            } else if c.status.contains("(unhealthy)") {
                let message = format!("コンテナ {} の調子が悪い: {}", c.name, c.status);
                add(Severity::Warning, "container_unhealthy", message);
            }
            match before {
                None if known.is_some() => {
                    let message = format!("コンテナ {} が増えた ({})", c.name, c.image);
                    add(Severity::Warning, "container_added", message);
                }
                Some(b) if b.image != c.image => {
                    let message = format!(
                        "コンテナ {} のイメージが変わった: {} → {}",
                        c.name, b.image, c.image
                    );
                    add(Severity::Warning, "container_image_changed", message);
                }
                _ => {}
            }
        }
        for name in known.iter().flat_map(BTreeMap::keys) {
            if !data.containers.iter().any(|c| c.name == *name) {
                let message = format!("コンテナ {name} が無くなった");
                out.push(Finding::new(
                    Severity::Warning,
                    "container_removed",
                    name,
                    message,
                ));
            }
        }
        Ok(out)
    }
}
