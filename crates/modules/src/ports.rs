//! 待ち受けている TCP と UDP のポート。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Ports;

static MANIFEST: Manifest = Manifest {
    id: "ports",
    version: 1,
    title: "待ち受けているポート (ss)",
    commands: &["ss"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    // root でないと、どのプロセスが待ち受けているか分からない
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub listeners: Vec<Listener>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listener {
    /// `tcp` か `udp`
    pub proto: String,
    pub port: u16,
    /// `0.0.0.0`、`[::]`、`127.0.0.53%lo` など、ss が出したまま
    pub address: String,
    pub process: Option<String>,
    /// プロセスの実行ファイルの場所。名前と違い、偽れない。前の版の報告には無い
    #[serde(default)]
    pub exe: Option<String>,
}

impl Listener {
    fn is_loopback(&self) -> bool {
        let host = self.address.split('%').next().unwrap_or_default();
        host.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
    }

    fn name(&self) -> String {
        format!("{}/{}", self.proto, self.port)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 外から届いてよいポート (`tcp/443` など)。書いてあれば、ほかのものを全部知らせる
    allowed: Option<BTreeSet<String>>,
    /// 起動のたびにポートが変わるので見ないプロセス。名前 (`tailscaled`) なら、実行ファイルが
    /// root の持ち物の場所 ([`SYSTEM_DIRS`]) にあり、ファイルの名前も同じときだけ見ない。
    /// `/` で始めれば、実行ファイルの場所と比べる
    ignore_processes: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            allowed: None,
            ignore_processes: vec!["tailscaled".into()],
        }
    }
}

/// パッケージが入れる実行ファイルの場所。ふつうのユーザーは書けない
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/"];

impl Policy {
    /// プロセスの名前は誰でも変えられるので、`/tmp/tailscaled` で裏口を開いても見逃さないよう、
    /// 実行ファイルの場所で確かめる
    fn ignores(&self, l: &Listener) -> bool {
        let Some(exe) = &l.exe else {
            return false;
        };
        self.ignore_processes.iter().any(|entry| {
            if entry.starts_with('/') {
                return exe == entry;
            }
            l.process.as_ref() == Some(entry)
                && SYSTEM_DIRS.iter().any(|dir| exe.starts_with(dir))
                && exe.rsplit('/').next() == Some(entry.as_str())
        })
    }
}

impl Module for Ports {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("ss") {
            Availability::Ready
        } else {
            Availability::Missing("ss が無い".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let ss = CommandSpec::new("ss").args(["-H", "-t", "-u", "-l", "-p", "-n"]);
        let ss = host.run(ss)?.stdout;
        // 待ち受けているプロセスの実行ファイル。`<pid> <場所>` の行
        let pids: BTreeSet<u32> = ss.lines().filter_map(pid).collect();
        let exes: String = pids
            .into_iter()
            .filter_map(|p| Some(format!("{p} {}\n", host.process_exe(p)?)))
            .collect();
        Ok(RawOutput::new().with("ss", ss).with("exe", exes))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let exes: BTreeMap<u32, &str> = raw
            .get("exe")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (pid, exe) = l.split_once(' ')?;
                Some((pid.parse().ok()?, exe))
            })
            .collect();
        let mut listeners = raw
            .require("ss")?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let mut l = parse_line(line)
                    .ok_or_else(|| ModuleError::Parse(format!("ss の行: {}", clean(line, 100))))?;
                l.exe = pid(line).and_then(|p| exes.get(&p)).map(|e| clean(e, 200));
                Ok(l)
            })
            .collect::<Result<Vec<_>, ModuleError>>()?;
        listeners.sort();
        listeners.dedup();
        let exposed = listeners.iter().filter(|l| !l.is_loopback()).count();
        Ok(Facts::new(&Data { listeners })?.metric("exposed_ports", u32::try_from(exposed).ok()))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let previous: Option<Data> = input.previous();
        let ignored = |l: &Listener| policy.ignores(l);
        let known: Option<BTreeSet<(String, &str)>> = previous.as_ref().map(|p| {
            let exposed = p.listeners.iter().filter(|l| !l.is_loopback());
            exposed.map(|l| (l.name(), l.address.as_str())).collect()
        });

        let mut found: BTreeMap<String, Vec<&Listener>> = BTreeMap::new();
        for l in data.listeners.iter().filter(|l| !l.is_loopback()) {
            let report = match (&policy.allowed, &known) {
                (Some(allowed), _) => !allowed.contains(&l.name()),
                // 許可の一覧が無ければ、前の報告から増えたものだけを知らせる
                (None, Some(known)) => !known.contains(&(l.name(), l.address.as_str())),
                (None, None) => false,
            };
            if report && !ignored(l) {
                found.entry(l.name()).or_default().push(l);
            }
        }
        let (code, what) = if policy.allowed.is_some() {
            ("port_not_allowed", "許可の一覧に無いポートが外から届く")
        } else {
            ("new_listening_port", "外から届くポートが増えた")
        };
        Ok(found
            .into_iter()
            .map(|(name, list)| {
                let places: Vec<String> = list
                    .iter()
                    .map(|l| {
                        let process = l.process.as_deref().unwrap_or("プロセス不明");
                        format!("{} ({process})", l.address)
                    })
                    .collect();
                let message = format!("{what}: {name} {}", places.join("、"));
                Finding::new(Severity::Warning, code, &name, message)
            })
            .collect())
    }
}

/// `users:(("名前",pid=123,fd=4))` の最初の pid
fn pid(line: &str) -> Option<u32> {
    let (_, rest) = line.split_once("users:((")?;
    // 名前の中の `,pid=` に惑わされないよう、名前の `"` の後ろから探す
    let (_, rest) = rest.strip_prefix('"')?.split_once("\",pid=")?;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest.get(..end)?.parse().ok()
}

/// `tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=2))`
fn parse_line(line: &str) -> Option<Listener> {
    let mut words = line.split_whitespace();
    let proto = words.next()?;
    let (address, port) = words.nth(3)?.rsplit_once(':')?;
    let process = line
        .split_once("users:((\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(name, _)| clean(name, 40));
    Some(Listener {
        proto: clean(proto, 10),
        port: port.parse().ok()?,
        address: clean(address, 80),
        process,
        exe: None,
    })
}
