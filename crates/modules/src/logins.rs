//! この 24 時間のログイン、ログインの失敗、sudo。
//!
//! ログの中のユーザー名は攻撃者が決められる。失敗したログインの名前は残さず、数と送信元だけを残す。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};

use hell_audit_core::tools::{contains, journal, list, parse_network, top};

pub struct Logins;

static MANIFEST: Manifest = Manifest {
    id: "logins",
    version: 1,
    title: "ログイン、ログインの失敗、sudo (24 時間)",
    commands: &["journalctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// sudo の実行ファイル。RHEL 系と Ubuntu 25.04 までは `/usr/bin/sudo`。Ubuntu 25.10 からの
/// sudo-rs は、`/usr/bin/sudo` から代わりの仕組み (alternatives) のリンクで指す先。
/// `sudo.ws` はそこで選べるもとの sudo
const SUDO_EXES: [&str; 3] = [
    "/usr/bin/sudo",
    "/usr/lib/cargo/bin/sudo",
    "/usr/bin/sudo.ws",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub accepted: Vec<Login>,
    /// sshd が断った認証の数
    pub failed: u32,
    /// 居ないユーザーでのログインの数
    pub invalid_users: u32,
    /// 失敗の多い送信元
    pub failed_sources: BTreeMap<String, u32>,
    /// ユーザーごとの sudo の数
    pub sudo: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Login {
    pub user: String,
    pub source: IpAddr,
    /// `publickey` など。Tailscale SSH は `tailscale`
    pub method: String,
    pub count: u32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// ログインしてよい送信元 (`100.64.0.0/10` など)。書かなければ見ない
    trusted_networks: Option<Vec<String>>,
}

impl Module for Logins {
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
        // Ubuntu は ssh、RHEL 系は sshd。ほかのプロセスが名乗れないように、ユニットで選ぶ
        let ssh = host.run(journal().args(["-u", "ssh", "-u", "sshd"]))?;
        // Tailscale SSH は tailscaled が受けるので、sshd のログには出ない
        let tailscale = host.run(journal().args(["-u", "tailscaled"]))?;
        // プロセスの名前 (`_COMM`) は誰でも sudo にでき、`logger` で偽の行を書ける。実行ファイル
        // (`_EXE`) は journald が `/proc` から取るので偽れない。同じ項目を並べると、どれかに当たるもの
        let sudo = host.run(journal().args(SUDO_EXES.map(|exe| format!("_EXE={exe}"))))?;
        Ok(RawOutput::new()
            .with("ssh", ssh.stdout)
            .with("tailscale", tailscale.stdout)
            .with("sudo", sudo.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let mut accepted: BTreeMap<(String, IpAddr, String), u32> = BTreeMap::new();
        let mut sources: HashMap<String, u32> = HashMap::new();
        let (mut failed, mut invalid_users) = (0, 0);
        for line in raw.require("ssh")?.lines() {
            if let Some(login) = parse_accepted(line) {
                *accepted.entry(login).or_default() += 1;
                continue;
            }
            if line.starts_with("Failed ") {
                failed += 1;
            } else if line.starts_with("Invalid user ") {
                invalid_users += 1;
            } else {
                continue;
            }
            // ユーザー名に ` from ` を入れてごまかせないように、後ろから探す
            let source = line
                .rsplit_once(" from ")
                .and_then(|(_, rest)| rest.split(' ').next()?.parse::<IpAddr>().ok());
            if let Some(source) = source {
                *sources.entry(source.to_string()).or_default() += 1;
            }
        }
        for line in raw.require("tailscale")?.lines() {
            if let Some((source, user)) = parse_tailscale(line) {
                let login = (user, source, "tailscale".to_owned());
                *accepted.entry(login).or_default() += 1;
            }
        }
        let mut sudo: BTreeMap<String, u32> = BTreeMap::new();
        for line in raw.require("sudo")?.lines() {
            if let Some((user, rest)) = line.trim_start().split_once(" : ")
                && rest.contains("COMMAND=")
                && is_user(user)
            {
                *sudo.entry(user.to_owned()).or_default() += 1;
            }
        }
        let data = Data {
            accepted: accepted
                .into_iter()
                .map(|((user, source, method), count)| Login {
                    user,
                    source,
                    method,
                    count,
                })
                .collect(),
            failed,
            invalid_users,
            failed_sources: top(sources, 10),
            sudo,
        };
        Ok(Facts::new(&data)?
            .metric("ssh_failed", Some(failed))
            .metric("ssh_invalid_users", Some(invalid_users)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let trusted = policy
            .trusted_networks
            .map(|all| {
                all.iter()
                    .map(|n| {
                        parse_network(n).ok_or_else(|| {
                            ModuleError::Parse(format!("trusted_networks の {}", clean(n, 60)))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let past: Vec<Data> = input
            .history
            .iter()
            .filter_map(|f| f.typed().ok())
            .collect();
        let known: BTreeSet<IpAddr> = past
            .iter()
            .flat_map(|d| d.accepted.iter().map(|l| l.source))
            .collect();

        let mut out = Vec::new();
        for l in &data.accepted {
            let who = format!(
                "{} が {} から {} で {} 回",
                l.user, l.source, l.method, l.count
            );
            let subject = format!("{} {}", l.user, l.source);
            if let Some(trusted) = &trusted
                && !trusted.iter().any(|n| contains(*n, l.source))
            {
                let message = format!("決めた範囲の外からのログイン: {who}");
                out.push(Finding::new(
                    Severity::Warning,
                    "login_outside_trusted",
                    &subject,
                    message,
                ));
            } else if !past.is_empty() && !known.contains(&l.source) {
                let message = format!("前の報告に無い送信元からのログイン: {who}");
                out.push(Finding::new(
                    Severity::Warning,
                    "new_login_source",
                    &subject,
                    message,
                ));
            }
            // Tailscale SSH は sshd の鍵や設定を通らないので、問題が無くても毎回知らせる
            if l.method == "tailscale" {
                let message = format!("Tailscale SSH でのログイン: {who}");
                out.push(Finding::new(
                    Severity::Info,
                    "tailscale_ssh_login",
                    &subject,
                    message,
                ));
            }
        }
        if data.failed > 0 || data.invalid_users > 0 {
            let message = format!(
                "SSH のログインの失敗: 認証の失敗 {} 回、居ないユーザー {} 回。多い送信元は {}",
                data.failed,
                data.invalid_users,
                list(&data.failed_sources, 5)
            );
            out.push(Finding::new(
                Severity::Info,
                "ssh_login_failures",
                "",
                message,
            ));
        }
        Ok(out)
    }
}

/// `Accepted publickey for alice from 192.0.2.1 port 50000 ssh2: …`
fn parse_accepted(line: &str) -> Option<(String, IpAddr, String)> {
    let mut words = line.strip_prefix("Accepted ")?.split(' ');
    let method = words.next()?;
    let (Some("for"), user, Some("from")) = (words.next(), words.next()?, words.next()) else {
        return None;
    };
    let source = words.next()?.parse().ok()?;
    is_user(user).then(|| (user.to_owned(), source, clean(method, 40)))
}

/// `… handling new SSH connection from 名前 (100.64.0.1) to ssh-user "alice"`
fn parse_tailscale(line: &str) -> Option<(IpAddr, String)> {
    let (_, rest) = line.split_once("handling new SSH connection from ")?;
    let (from, user) = rest.rsplit_once(") to ssh-user \"")?;
    let source = from.rsplit_once('(')?.1.parse().ok()?;
    let user = user.split('"').next()?;
    is_user(user).then(|| (source, user.to_owned()))
}

pub(crate) fn is_user(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '$'))
}
