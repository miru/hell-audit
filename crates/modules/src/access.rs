//! サーバーに入れる人。ログインできるユーザー、特権のグループ、SSH の公開鍵。
//!
//! 見るのは `/etc/passwd` と `/etc/group` のユーザーだけ (LDAP などは見ない)。公開鍵は指紋だけを残し、
//! コメントと、オプションの中身 (コマンドなど) は送らない。

use std::collections::BTreeSet;

use base64ct::{Base64, Base64Unpadded, Encoding};
use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub struct Access;

static MANIFEST: Manifest = Manifest {
    id: "access",
    version: 1,
    title: "ログインできるユーザー、特権のグループ、SSH の公開鍵",
    commands: &[],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

/// 入っていると root と同じことができるか、広くログを読めるグループ
const PRIVILEGED: [&str; 7] = ["root", "sudo", "wheel", "adm", "docker", "lxd", "libvirt"];
/// sshd の `AuthorizedKeysFile` の既定
const KEY_FILES: [&str; 2] = [".ssh/authorized_keys", ".ssh/authorized_keys2"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub login_users: BTreeSet<String>,
    /// uid が 0 のユーザー。ログインできないものも含む
    pub uid0_users: BTreeSet<String>,
    /// `グループ:ユーザー`
    pub privileged_members: BTreeSet<String>,
    pub keys: BTreeSet<Key>,
    /// 鍵として読めなかった行がある `ユーザー`
    pub unreadable_key_users: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    pub user: String,
    /// `ssh-keygen -l` と同じ形 (`SHA256:…`)
    pub fingerprint: String,
    pub kind: String,
    /// 付いているオプションの名前だけ (`restrict`、`command` など)
    pub options: BTreeSet<String>,
}

impl Module for Access {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, _: &HostCtx) -> Availability {
        Availability::Ready
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let passwd = host.read("/etc/passwd", 4 * 1024 * 1024)?;
        let group = host.read("/etc/group", 4 * 1024 * 1024)?;
        let mut keys: Vec<(String, String)> = Vec::new();
        for user in parse_passwd(&passwd)? {
            for file in KEY_FILES {
                if let Some(text) = host.read_home(&user.home, file, 1024 * 1024) {
                    keys.push((user.name.clone(), text));
                }
            }
        }
        Ok(RawOutput::new()
            .with("passwd", passwd)
            .with("group", group)
            .with("keys", serde_json::to_string(&keys)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let users = parse_passwd(raw.require("passwd")?)?;
        let files: Vec<(String, String)> = serde_json::from_str(raw.require("keys")?)?;
        let mut data = Data {
            login_users: BTreeSet::new(),
            uid0_users: BTreeSet::new(),
            privileged_members: BTreeSet::new(),
            keys: BTreeSet::new(),
            unreadable_key_users: BTreeSet::new(),
        };
        for user in &users {
            if user.can_login {
                data.login_users.insert(user.name.clone());
            }
            if user.uid == 0 {
                data.uid0_users.insert(user.name.clone());
            }
        }
        for line in raw.require("group")?.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            let [name, _, gid, members] = fields.as_slice() else {
                continue;
            };
            if !PRIVILEGED.contains(name) {
                continue;
            }
            let primary = users
                .iter()
                .filter(|u| u.gid == *gid && u.name != *name)
                .map(|u| u.name.clone());
            let listed = members
                .split(',')
                .map(|m| clean(m, 100))
                .filter(|m| !m.is_empty());
            let all = primary.chain(listed).map(|user| format!("{name}:{user}"));
            data.privileged_members.extend(all);
        }
        for (user, text) in &files {
            let lines = text.lines().map(str::trim);
            for line in lines.filter(|l| !l.is_empty() && !l.starts_with('#')) {
                match parse_key(user, line) {
                    Some(key) => data.keys.insert(key),
                    None => data.unreadable_key_users.insert(user.clone()),
                };
            }
        }
        let count = |n: usize| u32::try_from(n).ok();
        Ok(Facts::new(&data)?
            .metric("login_users", count(data.login_users.len()))
            .metric("authorized_keys", count(data.keys.len())))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out: Vec<Finding> = data
            .uid0_users
            .iter()
            .filter(|u| *u != "root")
            .map(|user| {
                let message = format!("{user} の uid が 0 (root と同じ権限)");
                Finding::new(Severity::Critical, "extra_root_user", user, message)
            })
            .collect();
        out.extend(data.unreadable_key_users.iter().map(|user| {
            let message = format!("{user} の authorized_keys に、鍵として読めない行がある");
            Finding::new(Severity::Info, "authorized_keys_unreadable", user, message)
        }));
        let Some(before) = input.previous::<Data>() else {
            return Ok(out);
        };
        let keys = |d: &Data| -> BTreeSet<String> {
            d.keys
                .iter()
                .map(|k| {
                    let options: Vec<&str> = k.options.iter().map(String::as_str).collect();
                    format!("{} {} [{}]", k.user, k.fingerprint, options.join(","))
                })
                .collect()
        };
        for (what, code, old, new) in [
            (
                "ログインできるユーザー",
                "login_user",
                before.login_users.clone(),
                data.login_users.clone(),
            ),
            (
                "特権のグループのメンバー",
                "privileged_member",
                before.privileged_members.clone(),
                data.privileged_members.clone(),
            ),
            ("SSH の公開鍵", "authorized_key", keys(&before), keys(&data)),
        ] {
            for item in new.difference(&old) {
                let message = format!("{what}が増えた: {item}");
                out.push(Finding::new(
                    Severity::Warning,
                    &format!("{code}_added"),
                    item,
                    message,
                ));
            }
            for item in old.difference(&new) {
                let message = format!("{what}が減った: {item}");
                out.push(Finding::new(
                    Severity::Info,
                    &format!("{code}_removed"),
                    item,
                    message,
                ));
            }
        }
        Ok(out)
    }
}

struct User {
    name: String,
    uid: u32,
    gid: String,
    home: String,
    can_login: bool,
}

fn parse_passwd(text: &str) -> Result<Vec<User>, ModuleError> {
    text.lines()
        // `+` や `-` で始まる行は、NIS の古い書き方
        .filter(|l| !l.trim().is_empty() && !l.starts_with(['#', '+', '-']))
        .map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let bad = || ModuleError::Parse("/etc/passwd の行".into());
            let [name, _, uid, gid, _, home, shell] = fields.as_slice() else {
                return Err(bad());
            };
            let program = shell.rsplit('/').next().unwrap_or_default();
            Ok(User {
                name: clean(name, 100),
                uid: uid.parse().map_err(|_| bad())?,
                gid: (*gid).to_owned(),
                home: (*home).to_owned(),
                // 空のシェルは /bin/sh になる
                can_login: !matches!(program, "nologin" | "false" | "sync" | "shutdown" | "halt"),
            })
        })
        .collect()
}

/// `[オプション] 種類 base64 [コメント]`。オプションの引用符の中には空白が入ることがある
fn parse_key(user: &str, line: &str) -> Option<Key> {
    let is_kind =
        |w: &str| w.starts_with("ssh-") || w.starts_with("ecdsa-") || w.starts_with("sk-");
    let (first, rest) = split_unquoted(line, char::is_whitespace);
    let (options, kind, rest) = if is_kind(first) {
        ("", first, rest)
    } else {
        let (kind, rest) = split_unquoted(rest.trim_start(), char::is_whitespace);
        (first, kind, rest)
    };
    if !is_kind(kind) {
        return None;
    }
    let blob = Base64::decode_vec(rest.split_whitespace().next()?).ok()?;
    let hash = Base64Unpadded::encode_string(&Sha256::digest(&blob));
    let mut names = BTreeSet::new();
    let mut rest = options;
    while !rest.is_empty() {
        let (option, tail) = split_unquoted(rest, |c| c == ',');
        let name = option.split('=').next().unwrap_or_default();
        names.insert(clean(&name.to_ascii_lowercase(), 40));
        rest = tail;
    }
    Some(Key {
        user: user.to_owned(),
        fingerprint: format!("SHA256:{hash}"),
        kind: clean(kind, 60),
        options: names,
    })
}

/// 引用符の外で最初に `at` に当たる文字で 2 つに分ける。その文字は捨てる
fn split_unquoted(text: &str, at: impl Fn(char) -> bool) -> (&str, &str) {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if !quoted && at(c) => {
                let (head, tail) = text.split_at(i);
                return (head, tail.get(c.len_utf8()..).unwrap_or_default());
            }
            _ => {}
        }
    }
    (text, "")
}
