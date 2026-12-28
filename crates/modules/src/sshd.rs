//! sshd の、実際に効いている設定。

use std::collections::BTreeMap;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Sshd;

static MANIFEST: Manifest = Manifest {
    id: "sshd",
    version: 1,
    title: "sshd の設定",
    commands: &["sshd"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// 残す設定。ここに無いものは送らない
const KEYS: [&str; 27] = [
    "allowagentforwarding",
    "allowgroups",
    "allowtcpforwarding",
    "allowusers",
    "authenticationmethods",
    "authorizedkeyscommand",
    "authorizedkeysfile",
    "ciphers",
    "denygroups",
    "denyusers",
    "gatewayports",
    "hostkeyalgorithms",
    "kbdinteractiveauthentication",
    "kexalgorithms",
    "listenaddress",
    "logingracetime",
    "macs",
    "maxauthtries",
    "maxsessions",
    "passwordauthentication",
    "permitemptypasswords",
    "permitrootlogin",
    "permittunnel",
    "permituserenvironment",
    "pubkeyacceptedalgorithms",
    "pubkeyauthentication",
    "x11forwarding",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 同じ名前が何度も出るものは、空白でつなぐ
    pub settings: BTreeMap<String, String>,
}

impl Module for Sshd {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("sshd") {
            Availability::Ready
        } else {
            Availability::Missing("sshd が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let sshd = CommandSpec::new("sshd").arg("-T");
        Ok(RawOutput::new().with("sshd", host.run(sshd)?.stdout))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let mut settings: BTreeMap<String, String> = BTreeMap::new();
        for line in raw.require("sshd")?.lines() {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            let key = key.to_ascii_lowercase();
            if !KEYS.contains(&key.as_str()) {
                continue;
            }
            let value = clean(value, 2000);
            settings
                .entry(key)
                .and_modify(|v| {
                    v.push(' ');
                    v.push_str(&value);
                })
                .or_insert(value);
        }
        // 必ず出る設定が無ければ、出力の形が変わっている
        for key in ["passwordauthentication", "permitrootlogin"] {
            if !settings.contains_key(key) {
                return Err(ModuleError::Parse(format!("sshd -T に {key} が無い")));
            }
        }
        Facts::new(&Data { settings })
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        for (key, good, what) in [
            ("passwordauthentication", &["no"][..], "パスワードで入れる"),
            (
                "kbdinteractiveauthentication",
                &["no"],
                "キーボード対話の認証 (パスワードを含む) で入れる",
            ),
            (
                "permitrootlogin",
                &[
                    "no",
                    "prohibit-password",
                    "without-password",
                    "forced-commands-only",
                ],
                "root がパスワードで入れる",
            ),
            (
                "permitemptypasswords",
                &["no"],
                "空のパスワードを許している",
            ),
            (
                "permituserenvironment",
                &["no"],
                "ユーザーが環境変数を変えられる",
            ),
            ("gatewayports", &["no"], "転送したポートを外から使える"),
        ] {
            if let Some(value) = data.settings.get(key)
                && !good.contains(&value.as_str())
            {
                let message = format!("sshd は{what} ({key} {value})");
                out.push(Finding::new(
                    Severity::Warning,
                    "ssh_weak_setting",
                    key,
                    message,
                ));
            }
        }
        for (key, weak) in weak_algorithms(&data.settings) {
            let message = format!(
                "sshd が弱いアルゴリズムを許している: {key} {}",
                weak.join("、")
            );
            out.push(Finding::new(
                Severity::Warning,
                "ssh_weak_algorithms",
                key,
                message,
            ));
        }
        let elsewhere = data
            .settings
            .iter()
            .filter(|(key, value)| match key.as_str() {
                "authorizedkeysfile" => {
                    value.as_str() != ".ssh/authorized_keys .ssh/authorized_keys2"
                        && value.as_str() != ".ssh/authorized_keys"
                }
                "authorizedkeyscommand" => value.as_str() != "none",
                _ => false,
            });
        for (key, value) in elsewhere {
            let message = format!("access モジュールが見ない所の公開鍵も使われる ({key} {value})");
            out.push(Finding::new(
                Severity::Info,
                "ssh_keys_elsewhere",
                key,
                message,
            ));
        }
        if let Some(before) = input.previous::<Data>() {
            for key in KEYS {
                let (old, new) = (before.settings.get(key), data.settings.get(key));
                if old != new {
                    let show = |v: Option<&String>| v.map_or("(無し)", String::as_str).to_owned();
                    let message =
                        format!("sshd の {key} が変わった: {} → {}", show(old), show(new));
                    out.push(Finding::new(
                        Severity::Warning,
                        "sshd_changed",
                        key,
                        message,
                    ));
                }
            }
        }
        Ok(out)
    }
}

type Test<'a> = &'a dyn Fn(&str) -> bool;

fn weak_algorithms(settings: &BTreeMap<String, String>) -> Vec<(&'static str, Vec<&str>)> {
    let cipher = |a: &str| {
        a.ends_with("-cbc")
            || a == "rijndael-cbc@lysator.liu.se"
            || ["arcfour", "3des", "blowfish", "cast128"]
                .iter()
                .any(|p| a.starts_with(p))
    };
    let mac = |a: &str| a.contains("md5") || a.contains("-96");
    let kex = |a: &str| a.ends_with("-sha1") || a.contains("group1-");
    let key =
        |a: &str| a == "ssh-rsa" || a.starts_with("ssh-dss") || a.starts_with("ssh-rsa-cert-v01");
    let tests: [(&'static str, Test); 5] = [
        ("ciphers", &cipher),
        ("macs", &mac),
        ("kexalgorithms", &kex),
        ("hostkeyalgorithms", &key),
        ("pubkeyacceptedalgorithms", &key),
    ];
    tests
        .into_iter()
        .filter_map(|(name, is_weak)| {
            let found: Vec<&str> = settings
                .get(name)?
                .split(',')
                .filter(|a| is_weak(a))
                .collect();
            (!found.is_empty()).then_some((name, found))
        })
        .collect()
}
