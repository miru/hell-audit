//! Tailscale がつながっているか。tailscaled が入っているサーバーだけで動く。
//!
//! `tailscale status --json` には、ほかの機器の名前やアドレスも入っている。残すのは
//! このサーバー自身の状態と版だけ。

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub struct Tailscale;

static MANIFEST: Manifest = Manifest {
    id: "tailscale",
    version: 1,
    title: "Tailscale の接続の状態",
    commands: &["tailscale"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Hourly,
};

/// tailscaled に繋がらなかったときの `backend_state`
pub const NO_DAEMON: &str = "(tailscaled に繋がらない)";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// `Running`、`Stopped`、`NeedsLogin` など
    pub backend_state: String,
    /// 調整役のサーバーから見て、このサーバーがつながっているか
    pub online: bool,
    pub version: String,
}

impl Module for Tailscale {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("tailscale") {
            Availability::Ready
        } else {
            Availability::Missing("tailscale が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // tailscaled が止まっていると 1 で終わる。それも「つながっていない」という事実
        let status = CommandSpec::new("tailscale")
            .args(["status", "--json"])
            .ok_codes(&[0, 1])
            .max_output(32 * 1024 * 1024);
        let out = host.run(status)?;
        Ok(RawOutput::new()
            .with("code", out.code.to_string())
            .with("status", out.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let doc: Option<Value> = serde_json::from_str(raw.require("status")?).ok();
        let data = match doc {
            Some(doc) => {
                let state = doc
                    .get("BackendState")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ModuleError::Parse("BackendState が無い".into()))?;
                Data {
                    backend_state: clean(state, 40),
                    online: doc
                        .pointer("/Self/Online")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    version: clean(doc.get("Version").and_then(Value::as_str).unwrap_or(""), 60),
                }
            }
            // 動いているのに読めない出力は、形が変わったということ
            None if raw.get("code") == Some("0") => {
                return Err(ModuleError::Parse("tailscale status --json".into()));
            }
            None => Data {
                backend_state: NO_DAEMON.into(),
                online: false,
                version: String::new(),
            },
        };
        Facts::new(&data)
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        if data.backend_state != "Running" || !data.online {
            let online = if data.online {
                "つながっている"
            } else {
                "つながっていない"
            };
            let message = format!(
                "Tailscale が使えない状態: {}、調整役のサーバーから見て{online}",
                data.backend_state
            );
            out.push(Finding::new(
                Severity::Warning,
                "tailscale_down",
                "",
                message,
            ));
        }
        Ok(out)
    }
}
