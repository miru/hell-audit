//! カーネル、稼働時間、メモリ、ディスク。

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Host;

static MANIFEST: Manifest = Manifest {
    id: "host",
    version: 1,
    title: "カーネル、稼働時間、メモリ、ディスク",
    commands: &["df"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub kernel: String,
    pub uptime_seconds: u64,
    pub load: Vec<f64>,
    pub memory: Memory,
    pub filesystems: Vec<Filesystem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub total_mb: u64,
    pub available_mb: u64,
    pub available_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Filesystem {
    pub mount: String,
    pub fs_type: String,
    pub size_mb: u64,
    pub used_pct: u8,
    /// inode を数えないファイルシステムでは無し
    pub inode_used_pct: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    disk_warning_pct: u8,
    disk_critical_pct: u8,
    memory_available_warning_pct: f64,
    swap_warning_pct: f64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            disk_warning_pct: 80,
            disk_critical_pct: 90,
            memory_available_warning_pct: 10.0,
            swap_warning_pct: 50.0,
        }
    }
}

const EXCLUDED: [&str; 6] = [
    "tmpfs", "devtmpfs", "squashfs", "overlay", "efivarfs", "iso9660",
];

impl Module for Host {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, _: &HostCtx) -> Availability {
        Availability::Ready
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let df = |flags: &str| {
            let spec = CommandSpec::new("df")
                .arg(flags)
                .args(EXCLUDED.iter().flat_map(|t| ["-x", t]));
            host.run(spec).map(|o| o.stdout)
        };
        Ok(RawOutput::new()
            .with("kernel", host.read("/proc/sys/kernel/osrelease", 1024)?)
            .with("uptime", host.read("/proc/uptime", 1024)?)
            .with("loadavg", host.read("/proc/loadavg", 1024)?)
            .with("meminfo", host.read("/proc/meminfo", 64 * 1024)?)
            .with("df", df("-PTk")?)
            .with_ok("df_inodes", df("-Pi")))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let data = Data {
            kernel: clean(raw.require("kernel")?, 100),
            uptime_seconds: first(raw.require("uptime")?)
                .and_then(|t| t.split('.').next()?.parse().ok())
                .ok_or_else(|| bad("uptime"))?,
            load: raw
                .require("loadavg")?
                .split_whitespace()
                .take(3)
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| bad("loadavg"))?,
            memory: parse_memory(raw.require("meminfo")?).ok_or_else(|| bad("meminfo"))?,
            filesystems: parse_df(raw.require("df")?, raw.get("df_inodes").unwrap_or_default())
                .ok_or_else(|| bad("df"))?,
        };
        let root = data.filesystems.iter().find(|f| f.mount == "/");
        Ok(Facts::new(&data)?
            .metric("root_disk_pct", root.map(|f| f.used_pct))
            .metric("memory_available_pct", Some(data.memory.available_pct))
            .metric("swap_used_pct", Some(data.memory.swap_used_pct)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let mut out = Vec::new();
        for fs in &data.filesystems {
            for (label, code, pct) in [
                ("容量", "disk", Some(fs.used_pct)),
                ("inode", "inode", fs.inode_used_pct),
            ] {
                let Some(pct) = pct else { continue };
                let (severity, code) = if pct >= policy.disk_critical_pct {
                    (Severity::Critical, format!("{code}_full"))
                } else if pct >= policy.disk_warning_pct {
                    (Severity::Warning, format!("{code}_high"))
                } else {
                    continue;
                };
                let message = format!("{} の{label}の使用率が {pct}%", fs.mount);
                out.push(Finding::new(severity, &code, &fs.mount, message));
            }
        }
        let memory = &data.memory;
        if memory.available_pct < policy.memory_available_warning_pct {
            let message = format!("空きメモリが {}%", memory.available_pct);
            out.push(Finding::new(Severity::Warning, "memory_low", "", message));
        }
        if memory.swap_used_pct >= policy.swap_warning_pct {
            let message = format!("swap の使用率が {}%", memory.swap_used_pct);
            out.push(Finding::new(Severity::Warning, "swap_high", "", message));
        }
        // 24 時間の窓の中に起動し直しがあると、ログの件数や「前の報告との違い」の読み方が変わる
        if data.uptime_seconds < 24 * 60 * 60 {
            let hours = (data.uptime_seconds as f64 / 360.0).round() / 10.0;
            let message = format!("{hours} 時間前に起動し直した");
            out.push(Finding::new(
                Severity::Info,
                "rebooted_in_window",
                "",
                message,
            ));
        }
        Ok(out)
    }
}

fn bad(what: &str) -> ModuleError {
    ModuleError::Parse(what.to_owned())
}

fn first(text: &str) -> Option<&str> {
    text.split_whitespace().next()
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    (part as f64 * 1000.0 / total as f64).round() / 10.0
}

fn parse_memory(text: &str) -> Option<Memory> {
    let kb = |key: &str| -> Option<u64> {
        let (_, rest) = text
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| *k == key)?;
        first(rest)?.parse().ok()
    };
    let (total, available) = (kb("MemTotal")?, kb("MemAvailable")?);
    let swap_total = kb("SwapTotal").unwrap_or(0);
    let swap_used = swap_total.saturating_sub(kb("SwapFree").unwrap_or(0));
    Some(Memory {
        total_mb: total / 1024,
        available_mb: available / 1024,
        available_pct: percent(available, total),
        swap_total_mb: swap_total / 1024,
        swap_used_pct: percent(swap_used, swap_total),
    })
}

/// 先頭から `n` 個の項目と、残り全部 (空白を含むことがあるマウント先) に分ける
fn split_fields(line: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut rest = line;
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let (field, tail) = rest.trim_start().split_once(char::is_whitespace)?;
        fields.push(field);
        rest = tail;
    }
    Some((fields, rest.trim()))
}

fn parse_pct(text: &str) -> Option<u8> {
    text.strip_suffix('%')?.parse().ok()
}

fn parse_df(space: &str, inodes: &str) -> Option<Vec<Filesystem>> {
    let inode_pct = |mount: &str| {
        inodes.lines().skip(1).find_map(|line| {
            let (fields, m) = split_fields(line, 5)?;
            (m == mount).then(|| parse_pct(fields.last()?)).flatten()
        })
    };
    let list: Vec<_> = space
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (fields, mount) = split_fields(line, 6)?;
            let [_, fs_type, size, _, _, used] = fields.as_slice() else {
                return None;
            };
            Some(Filesystem {
                mount: clean(mount, 200),
                fs_type: clean(fs_type, 40),
                size_mb: size.parse::<u64>().ok()? / 1024,
                used_pct: parse_pct(used)?,
                inode_used_pct: inode_pct(mount),
            })
        })
        .collect();
    // 1 つも読めないのは、ディスクが無いのではなく形が変わったということ
    (!list.is_empty()).then_some(list)
}
