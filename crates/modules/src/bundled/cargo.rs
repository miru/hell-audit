//! 自分でビルドしたプログラムが使う crates.io のクレート。`Cargo.lock` を読むだけで、ビルドはしない。
//!
//! 読むファイルは、`/etc/hell-audit/cargo/<名前>.lock` のリンクで決める。

use std::collections::{BTreeMap, BTreeSet};

use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};

pub struct Cargo;

static MANIFEST: Manifest = Manifest {
    id: "cargo",
    version: 1,
    title: "自分でビルドしたプログラムのクレート (Cargo.lock)",
    commands: &[],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

const DIR: &str = "/etc/hell-audit/cargo";
const SUFFIX: &str = ".lock";
const MAX_FILE: u64 = 2 * 1024 * 1024;
pub const MAX_LOCKS: usize = 20;
/// 全部のファイルを合わせた数。ファイルの持ち主が、報告を大きくして送れなくできないようにする
pub const MAX_CRATES: usize = 5000;
const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 名前 → 中身。読めなければ `None`
    pub locks: BTreeMap<String, Option<Lock>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Lock {
    /// crates.io のクレート → 版
    pub crates: BTreeMap<String, BTreeSet<String>>,
    /// git やほかの置き場所、手元のフォルダから取ったもの。脆弱性の一覧と照らせない
    pub other: BTreeSet<String>,
}

impl Lock {
    pub fn count(&self) -> usize {
        self.crates.values().map(BTreeSet::len).sum::<usize>() + self.other.len()
    }
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    package: Vec<RawPackage>,
    /// 昔の cargo は、プログラム自身をここに書いた
    root: Option<RawPackage>,
}

#[derive(Deserialize)]
struct RawPackage {
    name: String,
    version: String,
    source: Option<String>,
    /// `名前` か `名前 版` か `名前 版 (置き場所)`
    #[serde(default)]
    dependencies: Vec<String>,
}

/// 中身はプログラムの持ち主が書けるので、形の違う名前や版が 1 つでもあれば読めないことにする
fn parse(text: &str) -> Option<Lock> {
    let valid = |text: &str, marks: &str| {
        (1..=64).contains(&text.len())
            // 監査サーバーの照合と同じ決まり
            && text.starts_with(|c: char| c.is_ascii_alphanumeric())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || marks.as_bytes().contains(&b))
    };
    let raw: Raw = toml::from_str(text).ok()?;
    // 空のファイルを「クレートは無い」と読まない
    if raw.package.is_empty() {
        return None;
    }
    let used: BTreeSet<String> = raw
        .package
        .iter()
        .chain(&raw.root)
        .flat_map(|p| &p.dependencies)
        .filter_map(|d| d.split(' ').next())
        .map(str::to_owned)
        .collect();
    let mut lock = Lock::default();
    for package in raw.package {
        if !valid(&package.name, "-_") || !valid(&package.version, ".+-") {
            return None;
        }
        match package.source.as_deref() {
            // 手元のもの。どこからも使われていなければ、そのプログラム自身
            None if !used.contains(&package.name) => {}
            Some(source) if CRATES_IO.contains(&source) => {
                let versions = lock.crates.entry(package.name).or_default();
                versions.insert(package.version);
            }
            _ => {
                lock.other.insert(package.name);
            }
        }
    }
    Some(lock)
}

impl Module for Cargo {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        // 見られなかったことは「無い」にせず、collect で失敗にする
        match host.list_files(DIR) {
            Ok(files) if files.is_empty() => {
                Availability::Missing("読む Cargo.lock を決めていない".into())
            }
            _ => Availability::Ready,
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let files = host.read_named(DIR, SUFFIX, MAX_FILE)?;
        Ok(RawOutput::new().with("locks", serde_json::to_string(&files)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let files: Vec<(String, Option<String>)> = serde_json::from_str(raw.require("locks")?)?;
        if files.len() > MAX_LOCKS {
            return Err(ModuleError::Parse(format!(
                "Cargo.lock が {MAX_LOCKS} 個を超えた"
            )));
        }
        let mut locks: Vec<(String, Option<Lock>)> = files
            .into_iter()
            .map(|(name, text)| (name, text.as_deref().and_then(parse)))
            .collect();
        // 小さいものから入れる。大きくして、ほかのプログラムの分を追い出せないようにする
        locks.sort_by_key(|(_, lock)| lock.as_ref().map(Lock::count));
        let mut data = Data::default();
        let mut left = MAX_CRATES;
        for (name, lock) in locks {
            let lock = lock.filter(|lock| lock.count() <= left);
            left -= lock.as_ref().map_or(0, Lock::count);
            data.locks.insert(name, lock);
        }
        Facts::new(&data)
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        Ok(data
            .locks
            .iter()
            .filter(|(_, lock)| lock.is_none())
            .map(|(name, _)| {
                let message = format!(
                    "{name} の Cargo.lock を読めないか、大きすぎる。クレートの CVE を照らせない"
                );
                Finding::new(Severity::Warning, "cargo_lock_unreadable", name, message)
            })
            .collect())
    }
}
