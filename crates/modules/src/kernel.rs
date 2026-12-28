//! カーネルのログの、この 24 時間の異常: メモリ不足で止めたプロセスと、ディスクの I/O エラー。
//!
//! 数と装置の名前だけを残し、ログの行そのものは送らない。

use std::collections::{BTreeMap, HashMap};

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};

use hell_audit_core::tools::{journal, list, top};

pub struct Kernel;

static MANIFEST: Manifest = Manifest {
    id: "kernel",
    version: 1,
    title: "カーネルのログの異常: メモリ不足で止めたプロセス、I/O エラー (24 時間)",
    commands: &["journalctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// メモリが足りずにカーネルが止めたプロセスの数。cgroup の上限によるものも含む
    pub oom_kills: u32,
    /// `I/O error` を含む行の数
    pub io_errors: u32,
    /// I/O エラーの多い装置 (`sda` など)。名前の読めない行は数にだけ入る
    pub io_devices: BTreeMap<String, u32>,
}

impl Module for Kernel {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("journalctl") && host.exists("/run/systemd/system") {
            Availability::Ready
        } else {
            Availability::Missing("systemd で動いていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // `-k` は今の起動の分だけになるので使わない
        // blocks も同じものを読む
        let kernel = host.run(journal().arg("_TRANSPORT=kernel").shared())?;
        Ok(RawOutput::new().with("kernel", kernel.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let (mut oom_kills, mut io_errors) = (0u32, 0u32);
        let mut devices: HashMap<String, u32> = HashMap::new();
        for line in raw.require("kernel")?.lines() {
            if is_oom_kill(line) {
                oom_kills += 1;
            } else if let Some(at) = line.find("I/O error") {
                io_errors += 1;
                if let Some(device) = device(&line[at..]) {
                    *devices.entry(device).or_default() += 1;
                }
            }
        }
        let data = Data {
            oom_kills,
            io_errors,
            io_devices: top(devices, 10),
        };
        Ok(Facts::new(&data)?
            .metric("oom_kills", Some(oom_kills))
            .metric("io_errors", Some(io_errors)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        if data.oom_kills > 0 {
            let message = format!(
                "メモリが足りず、カーネルがプロセスを止めた: 24 時間に {} 回",
                data.oom_kills
            );
            out.push(Finding::new(Severity::Warning, "oom_kill", "", message));
        }
        if data.io_errors > 0 {
            let mut message = format!("カーネルの I/O エラー: 24 時間に {} 回", data.io_errors);
            if !data.io_devices.is_empty() {
                message += &format!("。装置は {}", list(&data.io_devices, 5));
            }
            out.push(Finding::new(Severity::Warning, "io_error", "", message));
        }
        Ok(out)
    }
}

/// `Out of memory: Killed process 123 (x) …` と、cgroup の上限による
/// `Memory cgroup out of memory: Killed process 123 (x) …`
fn is_oom_kill(line: &str) -> bool {
    line.contains("ut of memory: Killed process")
}

/// `I/O error, dev sda, sector 0 …` や `I/O error on dev sda1, logical block 0` の装置の名前
fn device(text: &str) -> Option<String> {
    let (_, rest) = text.split_once("dev ")?;
    let name = rest.split([',', ' ']).next()?;
    let valid = (1..=32).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'));
    valid.then(|| clean(name, 32))
}
