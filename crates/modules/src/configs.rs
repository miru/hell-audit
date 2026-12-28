//! 決まった設定のファイル (sudoers、sshd、cron、systemd のユニット、ファイアウォール、パッケージの取得元など) の
//! SHA-256 を残し、前の報告から変わったものを知らせる。AIDE を使っていないサーバーでも、大事な設定の書き換えに気付くため。
//!
//! 中身は送らない。見る場所は決まっていて、方針では変えられない (エージェントは方針を読まない)。
//! 見る場所を変えたら版を上げる (前の報告と比べない。新しく見たファイルを「変わった」と言わないため)。

use std::collections::{BTreeMap, BTreeSet};

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub struct Configs;

static MANIFEST: Manifest = Manifest {
    id: "configs",
    version: 2,
    title: "大事な設定のファイルの変化 (SHA-256)",
    commands: &[],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

/// 見る場所。`Dir` はその直下のファイルのうち、名前が 2 つ目で終わるもの (空なら全部)
enum Watch {
    File(&'static str),
    Dir(&'static str, &'static str),
}

use Watch::{Dir, File};

/// どの系統でも見る場所。前身の一覧から、そのサーバーだけの名前を除いたもの
const COMMON: &[Watch] = &[
    File("/etc/sudoers"),
    Dir("/etc/sudoers.d", ""),
    File("/etc/ssh/sshd_config"),
    Dir("/etc/ssh/sshd_config.d", ""),
    File("/etc/crontab"),
    Dir("/etc/cron.d", ""),
    Dir("/etc/systemd/system", ".service"),
    Dir("/etc/systemd/system", ".socket"),
    Dir("/etc/systemd/system", ".timer"),
    Dir("/etc/systemd/network", ""),
    File("/etc/docker/daemon.json"),
    File("/etc/nginx/nginx.conf"),
    Dir("/etc/nginx/conf.d", ""),
    Dir("/etc/nginx/sites-available", ""),
    Dir("/usr/local/sbin", ""),
    File("/etc/audit/auditd.conf"),
    Dir("/etc/audit/rules.d", ""),
    Dir("/etc/default/grub.d", ""),
    // 防御の role が置くもの。`Dir` は直下だけなので、backup/ (保管先のパスワード) と CRS の本体は見ない
    Dir("/etc/hell-defense", ""),
    Dir("/etc/hell-defense/modsecurity", ""),
    // 手動の遮断の鍵。access はオプションの名前しか見ないので、`from=` や `command=` の中身の変化はここで気付く
    File("/home/hell-block/.ssh/authorized_keys"),
];

const DEBIAN: &[Watch] = &[
    Dir("/var/spool/cron/crontabs", ""),
    File("/etc/ufw/user.rules"),
    File("/etc/ufw/user6.rules"),
    File("/etc/nftables.conf"),
    Dir("/etc/netplan", ".yaml"),
    Dir("/etc/apt/apt.conf.d", ""),
    File("/etc/apt/sources.list"),
    Dir("/etc/apt/sources.list.d", ""),
];

const RHEL: &[Watch] = &[
    Dir("/var/spool/cron", ""),
    File("/etc/sysconfig/nftables.conf"),
    File("/etc/firewalld/firewalld.conf"),
    Dir("/etc/firewalld/zones", ".xml"),
    Dir("/etc/yum.repos.d", ".repo"),
    File("/etc/dnf/dnf.conf"),
    File("/etc/dnf/automatic.conf"),
];

/// certbot の更新の設定。certbot が自分で 1 日 2 回書き換える `ari_retry_after` の行を除いて比べる
const CERTBOT: &str = "/etc/letsencrypt/renewal";
/// 1 つのファイルの大きさの上限
const LIMIT: u64 = 16 * 1024 * 1024;
/// 残すファイルの数の上限
const MAX_FILES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// パスと SHA-256。読めなかったものは無し (報告の errors に残る)
    pub files: BTreeMap<String, Option<String>>,
    /// 上限を超えて残さなかったファイルの数
    pub omitted: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 変わっても知らせないパス。`/` で終われば、その下の全部
    ignore: BTreeSet<String>,
}

impl Module for Configs {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, _host: &HostCtx) -> Availability {
        Availability::Ready
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let own = match host.os().family {
            OsFamily::Debian => DEBIAN,
            OsFamily::Rhel => RHEL,
            OsFamily::Other => &[],
        };
        let mut files: BTreeMap<String, Option<String>> = BTreeMap::new();
        for watch in COMMON.iter().chain(own) {
            match watch {
                File(path) => {
                    if host.exists(path) {
                        files.insert((*path).to_owned(), host.sha256(path, LIMIT).ok());
                    }
                }
                Dir(dir, suffix) => {
                    // 読めないフォルダは記録して、ほかを続ける
                    if let Ok(found) = host.sha256_dir(dir, suffix, LIMIT) {
                        files.extend(found);
                    }
                }
            }
        }
        if let Ok(renewal) = host.read_named(CERTBOT, ".conf", LIMIT) {
            for (name, text) in renewal {
                let hash = text.map(|t| sha256(&strip_certbot_volatile(&t)));
                files.insert(format!("{CERTBOT}/{name}.conf"), hash);
            }
        }
        Ok(RawOutput::new().with("files", serde_json::to_string(&files)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let found: BTreeMap<String, Option<String>> = serde_json::from_str(raw.require("files")?)?;
        let omitted = found.len().saturating_sub(MAX_FILES);
        let files: BTreeMap<String, Option<String>> = found
            .into_iter()
            .take(MAX_FILES)
            .map(|(path, hash)| {
                let hash =
                    hash.filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                (clean(&path, 300), hash)
            })
            .collect();
        let count = u32::try_from(files.len()).ok();
        Ok(Facts::new(&Data { files, omitted })?.metric("config_files", count))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        let Some(before) = input.previous::<Data>() else {
            return Ok(Vec::new());
        };
        let ignored = |path: &str| {
            policy
                .ignore
                .iter()
                .any(|i| path == i || (i.ends_with('/') && path.starts_with(i.as_str())))
        };
        let out = changes(&before, &data)
            .into_iter()
            .filter(|(path, _)| !ignored(path))
            .map(|(path, what)| {
                let message = format!("設定のファイルが{what}: {path}");
                Finding::new(Severity::Warning, "config_file_changed", &path, message)
            })
            .collect();
        Ok(out)
    }
}

/// 前の報告から変わったファイルと、その変わり方。どちらかで読めなかったものは比べない
pub fn changes(before: &Data, now: &Data) -> Vec<(String, &'static str)> {
    let paths: BTreeSet<&String> = before.files.keys().chain(now.files.keys()).collect();
    paths
        .into_iter()
        .filter_map(|path| {
            let what = match (before.files.get(path), now.files.get(path)) {
                (Some(Some(a)), Some(Some(b))) if a != b => "変わった",
                (None, Some(_)) => "増えた",
                (Some(_), None) => "無くなった",
                _ => return None,
            };
            Some((path.clone(), what))
        })
        .collect()
}

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn strip_certbot_volatile(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("ari_retry_after"))
        .map(|l| format!("{l}\n"))
        .collect()
}
