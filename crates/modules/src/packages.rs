//! 入っているパッケージと snap の版の一覧。CVE の照合 (監査サーバーの仕事) の材料。
//!
//! サーバーは版を書き出すだけで、外へは問い合わせない。

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Packages;

static MANIFEST: Manifest = Manifest {
    id: "packages",
    version: 2,
    title: "入っているパッケージの版 (dpkg、rpm、snap)",
    commands: &["dpkg-query", "apt", "rpm", "snap"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::User,
    interval: Interval::Hourly,
};

const DPKG_FORMAT: &str =
    "${db:Status-Status}\\t${Package}\\t${source:Package}\\t${source:Version}\\t${Maintainer}\\n";
/// 入っている版が、Ubuntu の配布元にあるもの
const FROM_UBUNTU: &str = "?narrow(?installed,?origin(^Ubuntu))";
const RPM_FORMAT: &str =
    "%{NAME}\\t%{EVR}\\t%{ARCH}\\t%{SOURCERPM}\\t%{VENDOR}\\t%{MODULARITYLABEL}\\n";
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// snap の名前の長さの上限 (前身の `PKG_NAME_RE`)
const MAX_SNAP_NAME: usize = 100;
/// snap の版の長さの上限 (前身の `PKG_VERSION_RE`)
const MAX_SNAP_VERSION: usize = 100;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 動いているカーネル (`uname -r`)
    pub kernel_release: String,
    pub packages: Vec<Package>,
    /// snap が入っていなければ無し
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snaps: Option<Snaps>,
}

/// `snap list` の結果。OSV.dev に snap の一覧は無いので、照らせないものとして知らせる材料
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snaps {
    /// 名前 → 版。`snap list` が失敗したら無し
    pub installed: Option<BTreeMap<String, String>>,
    /// 名前か版の形が違って読めなかった行の数
    #[serde(default)]
    pub unreadable: u32,
}

/// ソースパッケージごとにまとめたもの
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub source: String,
    /// ソースの版。バイナリの版としか分からない RPM では無し
    pub version: Option<String>,
    /// 作ったのがディストリビューションか。違うものは、その脆弱性の一覧では調べられない
    pub official: bool,
    /// 動いているカーネル。動いていないカーネルは一覧に入れない
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kernel: bool,
    /// RHEL 系のモジュール (`nodejs:22` など)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// RPM だけ。バイナリの名前と版
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub binaries: BTreeMap<String, String>,
}

impl Module for Packages {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        let tool = match host.os().family {
            OsFamily::Rhel => "rpm",
            _ => "dpkg-query",
        };
        if host.has_command(tool) {
            Availability::Ready
        } else {
            Availability::Missing(format!("{tool} が入っていない"))
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let raw = RawOutput::new().with("kernel", host.read(OSRELEASE, 4096)?);
        let raw = if host.os().family == OsFamily::Rhel {
            let query = CommandSpec::new("rpm").args(["-qa", "--qf", RPM_FORMAT]);
            raw.with("rpm", host.run(query)?.stdout)
        } else {
            let query = CommandSpec::new("dpkg-query").args(["-W", "-f", DPKG_FORMAT]);
            let ubuntu = CommandSpec::new("apt")
                .args(["list", FROM_UBUNTU])
                .timeout(Duration::from_secs(180));
            // 分からなくても続ける。見分けられなかったものは「照らせない」と知らせる
            raw.with("dpkg", host.run(query)?.stdout)
                .with_ok("ubuntu", host.run(ubuntu).map(|o| o.stdout))
        };
        if !host.has_command("snap") {
            return Ok(raw);
        }
        let list = CommandSpec::new("snap")
            .arg("list")
            .timeout(Duration::from_secs(60));
        Ok(match host.run(list) {
            Ok(out) => raw.with("snap", out.stdout),
            // 失敗は HostCtx が記録している。snap が入っていないのと区別する
            Err(_) => raw.with("snap_failed", ""),
        })
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let kernel_release = clean(raw.require("kernel")?, 100);
        let packages = match raw.get("rpm") {
            Some(text) => parse_rpm(text, &kernel_release)?,
            None => {
                // `jq/resolute,now 1.8.1-3 amd64 [installed]`
                let ubuntu = raw.get("ubuntu").unwrap_or_default().lines();
                let ubuntu = ubuntu.filter_map(|l| Some(l.split_once('/')?.0)).collect();
                parse_dpkg(raw.require("dpkg")?, &ubuntu, &kernel_release)?
            }
        };
        if packages.is_empty() {
            return Err(ModuleError::Parse("パッケージが 1 つも無い".into()));
        }
        let snaps = match (raw.get("snap"), raw.get("snap_failed")) {
            (Some(text), _) => Some(parse_snap(text)),
            (None, Some(_)) => Some(Snaps {
                installed: None,
                unreadable: 0,
            }),
            (None, None) => None,
        };
        let count = u32::try_from(packages.len()).ok();
        Ok(Facts::new(&Data {
            kernel_release,
            packages,
            snaps,
        })?
        .metric("source_packages", count))
    }

    /// 照合は `hell-audit cve` がする。ここでは形だけを確かめる
    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        input.facts.typed::<Data>()?;
        Ok(Vec::new())
    }
}

fn unreadable(line: &str) -> ModuleError {
    ModuleError::Parse(format!("パッケージの行: {}", clean(line, 100)))
}

// --- Ubuntu ---

/// `ubuntu` は、Ubuntu の配布元にあると分かっているバイナリの名前
fn parse_dpkg(
    text: &str,
    ubuntu: &BTreeSet<&str>,
    release: &str,
) -> Result<Vec<Package>, ModuleError> {
    let mut found: BTreeMap<(String, String), Package> = BTreeMap::new();
    let mut kernel: Option<Package> = None;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split('\t').collect();
        let &[status, name, source, version, maintainer] = parts.as_slice() else {
            return Err(unreadable(line));
        };
        if status != "installed" {
            continue;
        }
        let (source, version) = (clean(source, 120), clean(version, 100));
        // Debian からそのまま取り込まれたものには、個人の連絡先が残っている
        let official = ubuntu_maintainer(maintainer) || ubuntu.contains(name);
        let package = |source: String, kernel: bool| Package {
            source,
            version: Some(version.clone()),
            official,
            kernel,
            stream: None,
            binaries: BTreeMap::new(),
        };
        if is_kernel(name, &source) {
            // linux-image は署名だけをする linux-signed から作られるので、元の名前に戻す
            if name.strip_prefix("linux-modules-") == Some(release)
                || (name.strip_prefix("linux-image-") == Some(release) && kernel.is_none())
            {
                kernel = Some(package(source.replacen("linux-signed", "linux", 1), true));
            }
            continue;
        }
        found
            .entry((source.clone(), version.clone()))
            .and_modify(|p| p.official |= official)
            .or_insert_with(|| package(source, false));
    }
    Ok(found.into_values().chain(kernel).collect())
}

fn is_kernel(name: &str, source: &str) -> bool {
    source == "linux"
        || ["linux-signed", "linux-meta", "linux-restricted-modules"]
            .iter()
            .any(|s| source.starts_with(s))
        || ["linux-image-", "linux-modules-", "linux-headers-"]
            .iter()
            .any(|p| name.starts_with(p))
}

/// Ubuntu のパッケージの連絡先は、Ubuntu か Debian の開発者のもの
fn ubuntu_maintainer(text: &str) -> bool {
    let domain = text
        .rsplit_once('@')
        .map_or("", |(_, d)| d.trim_end_matches(['>', ' ']));
    ["ubuntu.com", "canonical.com", "debian.org"]
        .iter()
        .any(|d| domain == *d || domain.strip_suffix(d).is_some_and(|s| s.ends_with('.')))
}

// --- RHEL 系 ---

fn parse_rpm(text: &str, release: &str) -> Result<Vec<Package>, ModuleError> {
    let mut found: BTreeMap<(String, String), Package> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split('\t').collect();
        let &[name, evr, arch, source_rpm, vendor, stream] = parts.as_slice() else {
            return Err(unreadable(line));
        };
        // 署名の鍵も 1 つのパッケージとして出てくる
        if name == "gpg-pubkey" {
            continue;
        }
        let (name, evr) = (clean(name, 120), clean(evr, 100));
        // `openssl-3.5.5-1.el10.src.rpm`。名前にも - が入るので、後ろから 2 つを版とみなす
        let source_rpm = clean(source_rpm.trim_end_matches(".src.rpm"), 200);
        let mut tail = source_rpm.rsplitn(3, '-');
        let (source, source_vr) = match (tail.next(), tail.next(), tail.next()) {
            (Some(r), Some(v), Some(n)) => (n.to_owned(), format!("{v}-{r}")),
            _ => (name.clone(), String::new()),
        };
        let running = format!("{evr}.{arch}") == release;
        let kernel = source == "kernel" || source.starts_with("kernel-rt");
        if kernel && !running {
            continue;
        }
        let package = found
            .entry((source.clone(), source_rpm.clone()))
            .or_insert_with(|| Package {
                source,
                version: None,
                official: false,
                kernel,
                stream: None,
                binaries: BTreeMap::new(),
            });
        package.official |= ["Red Hat", "Rocky", "AlmaLinux", "CentOS"]
            .iter()
            .any(|v| vendor.starts_with(v));
        if evr.rsplit(':').next() == Some(source_vr.as_str()) {
            package.version = Some(evr.clone());
        }
        if !matches!(stream, "" | "(none)") {
            // `nodejs:22:9060020250101:abcd` の先の 2 つだけが要る
            let short: Vec<&str> = stream.splitn(3, ':').take(2).collect();
            package.stream = Some(clean(&short.join(":"), 100));
        }
        package.binaries.insert(name, evr);
    }
    Ok(found.into_values().collect())
}

// --- snap ---

/// `snap list` の 1 行目は見出し。`core24  20250526  1006  latest/stable  canonical✓  base`
fn parse_snap(text: &str) -> Snaps {
    let mut installed = BTreeMap::new();
    let mut unreadable = 0u32;
    let lines = text.lines().filter(|l| !l.trim().is_empty());
    for (i, line) in lines.enumerate() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // snap が 1 つも無いときの知らせ (ふつうは標準エラー出力に出る)
        if i == 0 && (parts.first() == Some(&"Name") || line.starts_with("No snaps are installed"))
        {
            continue;
        }
        // 名前、版、リビジョン。形の違うものは捨てずに数え、照らせないものとして知らせる
        match parts.as_slice() {
            [name, version, _, ..] if snap_name(name) && snap_version(version) => {
                installed.insert((*name).to_owned(), (*version).to_owned());
            }
            _ => unreadable = unreadable.saturating_add(1),
        }
    }
    Snaps {
        installed: Some(installed),
        unreadable,
    }
}

/// 前身の `PKG_NAME_RE` (`^[a-z0-9][a-z0-9+.-]{0,99}$`)
fn snap_name(text: &str) -> bool {
    text.len() <= MAX_SNAP_NAME
        && text.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c))
}

/// 前身の `PKG_VERSION_RE` (`^[A-Za-z0-9.+~:-]{1,100}$`)
fn snap_version(text: &str) -> bool {
    (1..=MAX_SNAP_VERSION).contains(&text.len())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+~:-".contains(c))
}
