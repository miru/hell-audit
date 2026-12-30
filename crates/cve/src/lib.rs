//! 入っているパッケージの版を、公開されている脆弱性の一覧と照らす。監査サーバーで動く。
//!
//! - [OSV.dev](https://osv.dev/): その版に当たる脆弱性と、直った版
//! - [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): 実際に攻撃に使われたか
//! - [FIRST EPSS](https://www.first.org/epss/): 30 日以内に攻撃に使われる見込み
//! - [GitHub のリポジトリの勧告](https://docs.github.com/en/rest/security-advisories/repository-advisories): 方針の `ghsa` に書いた部品の、作者の勧告
//! - [OWASP CRS のリリース](https://github.com/coreruleset/coreruleset/releases): ModSecurity の規則の新しい版
//!
//! 照らせなかったものは「問題なし」にせず、必ず所見に出す。

mod crs;
mod feeds;
mod ghsa;
mod judge;
mod kev_names;
mod osv;
mod version;
pub mod web;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirEntry, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use hell_audit_core::report::{Outcome, Report};
use hell_audit_core::{Finding, Module, Severity, lock};
use hell_audit_modules::bundled::cargo::{self, Cargo, Lock};
use hell_audit_modules::packages::{Data, Package, Packages};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

pub use judge::{Ages, Policy};
use osv::{Ecosystem, Target};
use version::Scheme;
use web::Web;

/// 所見と方針に書く名前 (`[modules.cve]`)
pub const ID: &str = "cve";

#[derive(Debug, Error)]
pub enum Error {
    #[error("報告に packages の結果が無いか、版が違う")]
    NoPackages,
    #[error("{0} から取れない: {1}")]
    Web(&'static str, String),
    #[error("{0}")]
    Answer(String),
    #[error("方針の [modules.cve]: {0}")]
    Policy(String),
    #[error("別の照合が動いていて、{0} 秒待っても終わらない")]
    Busy(u64),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("控えのフォルダ: {0}")]
    Io(#[from] std::io::Error),
}

/// 当たっている脆弱性 1 つ。部品と CVE の組ごと
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub component: String,
    pub cve: String,
    /// 記録の id と別名。CVE の番号が後から付いても、同じ問題だと分かるように残す
    #[serde(default)]
    names: BTreeSet<String>,
    pub kernel: bool,
    /// 版の比べ方。`None` は、ディストリビューションのパッケージだけを照らしていたころの結果
    #[serde(default)]
    scheme: Option<Scheme>,
    pub installed: String,
    /// 直った版。まだ無ければ `None`
    pub fixed: Option<String>,
    pub high: bool,
    pub vector: Option<char>,
    pub subsystem: Option<String>,
    /// KEV に載っている
    pub exploited: bool,
    /// ディストリビューションが作っていないパッケージを、上流の Go のモジュールとして照らした (`go_modules`)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    go: bool,
    /// 一覧ではなく、作者が GitHub で出した勧告 (`ghsa`) から見つけた
    #[serde(default, skip_serializing_if = "Option::is_none")]
    author: Option<Author>,
    pub epss: Option<f64>,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    /// 直った版があると分かった時刻
    #[serde(with = "time::serde::rfc3339::option")]
    pub fixable_since: Option<OffsetDateTime>,
}

/// 作者の勧告の版を、入れている版とそのまま比べられるか
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Author {
    /// 作者かその配布元のパッケージと、snap
    Same,
    /// ディストリビューションのパッケージ。版を上げずに修正だけを取り込むことがある
    Repackaged,
}

impl Item {
    /// クレートなら、それを使うプログラムの名前。ほかはパッケージの名前
    fn program(&self) -> &str {
        match (self.scheme, self.component.split_once(':')) {
            (Some(Scheme::SemVer), Some((program, _))) => program,
            _ => &self.component,
        }
    }

    fn key(&self) -> (String, String) {
        (self.component.clone(), self.cve.clone())
    }

    /// 番号が変わっただけの、同じ問題か。CVE の番号は変わらない
    fn renamed_from(&self, old: &Item) -> bool {
        self.component == old.component
            && !osv::is_cve(&old.cve)
            && (self.names.contains(&old.cve) || !self.names.is_disjoint(&old.names))
    }
}

/// ホストごとに残す、前の照合の結果
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// 最初に全部を照らせた時刻。そのときにあったものは「新しく出た」と数えない
    #[serde(with = "time::serde::rfc3339::option")]
    baseline: Option<OffsetDateTime>,
    items: Vec<Item>,
    last: Option<Checked>,
    /// 短い間隔の流れ ([`Options::watch`]) が最後に照らした時刻。毎日の照合では変えない
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    watched: Option<OffsetDateTime>,
}

/// 最後の照合の所見。レポートに入れる
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checked {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub findings: Vec<Finding>,
}

/// 控えに残っている、照合の様子
#[derive(Debug, Default)]
pub struct Last {
    /// 最後の照合の結果。まだ照らしていなければ `None`
    pub checked: Option<Checked>,
    /// 短い間隔の流れが最後に照らした時刻
    pub watched: Option<OffsetDateTime>,
}

pub fn last(cache: &Path, host: &str) -> Result<Last, Error> {
    let state = read_state(&state_file(cache, host))?;
    Ok(Last {
        checked: state.last,
        watched: state.watched,
    })
}

/// 照合のしかた
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub now: OffsetDateTime,
    /// 同じ控えを使う照合が動いているとき、終わるのを待つ時間
    pub wait: Duration,
    /// 短い間隔の流れの照合として、時刻を控えに残す
    pub watch: bool,
}

/// 全体の報告に、パッケージだけの報告 (`collect --packages-only`) のほうが新しければ、その packages と
/// cargo を重ねる。CRS の版など、ほかの事実は全体の報告のものを使う
pub fn with_packages(mut full: Report, packages: Option<Report>) -> Report {
    let Some(mut newer) = packages.filter(|p| p.generated_at > full.generated_at) else {
        return full;
    };
    for id in [Packages.manifest().id, Cargo.manifest().id] {
        if let Some(module) = newer.modules.remove(id) {
            full.modules.insert(id.to_owned(), module);
            full.disabled.remove(id);
        } else if newer.disabled.contains(id) {
            full.modules.remove(id);
            full.disabled.insert(id.to_owned());
        } else if id == Packages.manifest().id {
            // 新しい一覧が無いのに、前の一覧で照らして済ませない (NoPackages になる)
            full.modules.remove(id);
        }
    }
    full.os = newer.os;
    full.generated_at = newer.generated_at;
    full
}

fn state_file(cache: &Path, host: &str) -> PathBuf {
    cache.join("hosts").join(format!("{host}.json"))
}

fn read_state(file: &Path) -> Result<State, Error> {
    if !file.try_exists()? {
        return Ok(State::default());
    }
    // 壊れた記録を無かったことにすると、残っている日数が黙って 0 に戻る
    read_json(file).ok_or_else(|| Error::Answer(format!("{} を読めない", file.display())))
}

/// 報告の中のパッケージとクレートを照らして、所見を出す。`cache` は取った一覧と前の結果を置くフォルダ
pub fn check(
    web: &dyn Web,
    cache: &Path,
    host: &str,
    report: &Report,
    policy: &Value,
    options: &Options,
) -> Result<Vec<Finding>, Error> {
    let policy = Policy::read(policy)?;
    let data = packages(report)?;
    std::fs::create_dir_all(cache)?;
    let started = Instant::now();
    let _lock = exclusive(cache, options.wait)?;
    // 待った分を足す。足さないと、待っている間に取られた一覧が「先の時刻のもの」になり、取り直してしまう
    let now = options.now + Duration::from_secs(started.elapsed().as_secs());
    let file = state_file(cache, host);
    let mut before = read_state(&file)?;
    let mut findings = Vec::new();
    let age = now - report.generated_at;
    if policy.packages_max_age_hours.is_some_and(|h| age > h) {
        let message = format!(
            "照らしたパッケージの一覧が {} 時間前のもの。この後の更新は、結果に入っていない",
            age.whole_hours()
        );
        findings.push(Finding::new(
            Severity::Warning,
            "cve_packages_stale",
            "",
            message,
        ));
    }
    let mut lists = Vec::new();
    let mut unchecked = BTreeSet::new();
    let go = go_targets(&data, &policy);
    match Ecosystem::from_os(&report.os) {
        Some(ecosystem) => {
            for item in &mut before.items {
                item.scheme = item.scheme.or(Some(ecosystem.scheme));
            }
            let targets;
            (targets, unchecked) = self::targets(&data, &go);
            lists.push((ecosystem, targets));
        }
        None => {
            let message = format!(
                "{} の脆弱性の一覧が OSV.dev に無いので、CVE を照らせない",
                report.os.pretty_name
            );
            findings.push(Finding::new(
                Severity::Warning,
                "cve_unsupported_os",
                "",
                message,
            ));
        }
    }
    if !go.is_empty() {
        lists.push((Ecosystem::go(), go));
    }
    let crates = Crates::read(report);
    if !crates.targets.is_empty() {
        lists.push((Ecosystem::crates_io(), crates.targets));
    }
    unchecked.extend(crates.unchecked);
    unchecked.extend(snaps(&data));

    let mut items = Items::new();
    let mut missing = 0;
    for (ecosystem, targets) in &lists {
        let (hits, ids) = osv::query(web, ecosystem, targets)?;
        let (records, unread) = osv::records(web, ecosystem, &ids, cache)?;
        collect(&mut items, ecosystem, targets, &hits, &records, now);
        missing += unread;
    }
    merge_aliases(&mut items);
    let listed = Ecosystem::from_os(&report.os).is_some();
    findings.extend(authors(
        web, cache, &data, &policy, listed, &mut items, now,
    )?);
    // 作者の勧告は毎回全部を比べるので、見つからなければ直っている
    carry_over(&mut items, &before, |old| {
        old.author.is_none() && (missing > 0 || crates.unread.covers(old))
    });
    let present = present(&data);
    let named = policy
        .kev_names
        .keys()
        .any(|c| present.contains(c.as_str()));
    let mut kev = feeds::Kev::new();
    let checked = !lists.is_empty() || !items.is_empty();
    if checked || named {
        let failed;
        (kev, failed) = feeds::kev(web, cache, now)?;
        findings.extend(failed);
    }
    if checked {
        findings.extend(feeds::apply(web, cache, &mut items, &kev, now)?);
    }
    if missing > 0 {
        let message = format!("脆弱性の記録を {missing} 件読めていない。次の照合で続きを読む");
        findings.push(Finding::new(
            Severity::Warning,
            "cve_incomplete",
            "",
            message,
        ));
    }
    let complete = missing == 0 && !lists.is_empty();
    let mut state = State {
        baseline: before.baseline.or(complete.then_some(now)),
        items: items.into_values().collect(),
        last: None,
        watched: if options.watch {
            Some(now)
        } else {
            before.watched
        },
    };
    findings.extend(judge::judge(&state, &policy, now));
    findings.extend(kev_names::judge(&kev, &policy, &present, &state.items, now));
    findings.extend(crs::check(web, cache, report, now, &mut unchecked)?);
    if !unchecked.is_empty() {
        let message = format!(
            "照らせないパッケージ (配布元が違うもの、モジュール、snap など): {}",
            judge::list(unchecked.iter().map(String::as_str))
        );
        findings.push(Finding::new(Severity::Info, "cve_not_checked", "", message));
    }
    let mut findings: Vec<Finding> = findings.into_iter().map(|f| f.assigned(host, ID)).collect();
    findings
        .sort_by(|a, b| (b.severity, &a.code, &a.subject).cmp(&(a.severity, &b.code, &b.subject)));
    state.last = Some(Checked {
        at: now,
        findings: findings.clone(),
    });
    write_json(&file, &state)?;
    Ok(findings)
}

/// 報告の中のクレート。見せるときの名前は `<プログラム>:<クレート>`
#[derive(Default)]
struct Crates {
    targets: Vec<Target>,
    unchecked: BTreeSet<String>,
    unread: Unread,
}

/// 今回の報告からは分からなかったプログラム。前に見つけたものを、直ったことにしない
#[derive(Default)]
enum Unread {
    #[default]
    None,
    Programs(BTreeSet<String>),
    All,
}

impl Unread {
    fn covers(&self, item: &Item) -> bool {
        item.scheme == Some(Scheme::SemVer)
            && !item.go
            && match self {
                Unread::None => false,
                Unread::Programs(names) => names.contains(item.program()),
                Unread::All => true,
            }
    }
}

impl Crates {
    fn read(report: &Report) -> Self {
        let data: cargo::Data = match report.modules.get(Cargo.manifest().id) {
            Some(module) => match &module.outcome {
                Outcome::Skipped { .. } => return Self::default(),
                Outcome::Ok { facts } if module.version == Cargo.manifest().version => {
                    match facts.typed() {
                        Ok(data) => data,
                        Err(_) => return Self::unknown(),
                    }
                }
                _ => return Self::unknown(),
            },
            // 設定で切ったのは、使っていないのと同じ
            None if report.disabled.contains(Cargo.manifest().id) => return Self::default(),
            None => return Self::unknown(),
        };
        // 報告は乗っ取られたサーバーが書いたものかもしれないので、agent の上限をここでも確かめる
        let count: usize = data.locks.values().flatten().map(Lock::count).sum();
        if data.locks.len() > cargo::MAX_LOCKS || count > cargo::MAX_CRATES {
            let mut out = Self::unknown();
            out.unchecked.insert("クレート (数が多すぎる)".into());
            return out;
        }
        let mut out = Self::default();
        let mut unread = BTreeSet::new();
        for (program, lock) in data.locks {
            let Some(lock) = lock else {
                // cargo モジュールが所見を出す
                unread.insert(program);
                continue;
            };
            if !osv::valid_name(&program) {
                out.unchecked.insert(program.clone());
                unread.insert(program);
                continue;
            }
            let other = lock.other.iter().map(|name| format!("{program}:{name}"));
            out.unchecked.extend(other);
            for (name, versions) in lock.crates {
                for version in versions {
                    let component = format!("{program}:{name}");
                    if !osv::valid_name(&name) || !osv::valid_version(&version) {
                        out.unchecked.insert(component);
                        unread.insert(program.clone());
                        continue;
                    }
                    out.targets.push(Target {
                        component,
                        kernel: false,
                        name: name.clone(),
                        version,
                    });
                }
            }
        }
        out.unread = Unread::Programs(unread);
        out
    }

    fn unknown() -> Self {
        Crates {
            unread: Unread::All,
            ..Self::default()
        }
    }
}

fn packages(report: &Report) -> Result<Data, Error> {
    let module = report
        .modules
        .get(Packages.manifest().id)
        .filter(|m| m.version == Packages.manifest().version)
        .ok_or(Error::NoPackages)?;
    match &module.outcome {
        Outcome::Ok { facts } => facts.typed().map_err(|_| Error::NoPackages),
        _ => Err(Error::NoPackages),
    }
}

/// 問い合わせるものと、問い合わせても正しい答えにならないもの。`go` は Go のモジュールとして照らすもの
fn targets(data: &Data, go: &[Target]) -> (Vec<Target>, BTreeSet<String>) {
    let mut out = BTreeSet::new();
    let mut unchecked = BTreeSet::new();
    if !data.packages.iter().any(|p| p.kernel) {
        unchecked.insert(format!("動いているカーネル {}", data.kernel_release));
    }
    for package in &data.packages {
        if !package.official && go.iter().any(|t| t.component == package.source) {
            continue;
        }
        let names = names(package);
        let valid = names
            .iter()
            .all(|(n, v)| osv::valid_name(n) && osv::valid_version(v));
        // 一覧はモジュールの系列 (nodejs:22 など) を区別しないので、別の系列の修正に当たってしまう
        if !package.official || package.stream.is_some() || names.is_empty() || !valid {
            unchecked.insert(match &package.stream {
                Some(stream) => format!("{} ({stream})", package.source),
                None => package.source.clone(),
            });
            continue;
        }
        out.extend(names.into_iter().map(|(name, version)| Target {
            component: package.source.clone(),
            kernel: package.kernel,
            name: name.to_owned(),
            version: version.to_owned(),
        }));
    }
    (out.into_iter().collect(), unchecked)
}

/// ディストリビューションが作っていないパッケージのうち、`go_modules` に書いたもの。版は上流の版にする
fn go_targets(data: &Data, policy: &Policy) -> Vec<Target> {
    let mut out = BTreeSet::new();
    for package in data.packages.iter().filter(|p| !p.official) {
        let Some(module) = policy.go_modules.get(&package.source) else {
            continue;
        };
        // 読めない版のものは、照らせないパッケージとして知らせる
        let Some(version) = package.version.as_deref().and_then(upstream) else {
            continue;
        };
        out.insert(Target {
            component: package.source.clone(),
            kernel: false,
            name: module.clone(),
            version,
        });
    }
    out.into_iter().collect()
}

/// 方針の `ghsa` に書いた部品を、作者が GitHub で出した勧告と比べて `items` に足す。
/// `listed` は、ディストリビューションの脆弱性の一覧があるか
fn authors(
    web: &dyn Web,
    cache: &Path,
    data: &Data,
    policy: &Policy,
    listed: bool,
    items: &mut Items,
    now: OffsetDateTime,
) -> Result<Vec<Finding>, Error> {
    let mut targets = Vec::new();
    let mut unread = Vec::new();
    let mut add = |component, installed, author, numbered| {
        let Some(source) = policy.ghsa.get(component) else {
            return;
        };
        let installed: &str = installed;
        match upstream(installed.strip_prefix('v').unwrap_or(installed)) {
            Some(version) => targets.push(ghsa::Target {
                component,
                source,
                installed,
                version,
                author,
                numbered,
            }),
            None => unread.push(format!("{component} (入っている版 {installed} を読めない)")),
        }
    };
    for package in &data.packages {
        let binary = || package.binaries.values().next();
        let Some(installed) = package.version.as_ref().or_else(binary) else {
            continue;
        };
        let author = if package.official {
            Author::Repackaged
        } else {
            Author::Same
        };
        let covered = listed && package.official && package.stream.is_none();
        add(&package.source, installed, author, !covered);
    }
    let snaps = data.snaps.iter().filter_map(|s| s.installed.as_ref());
    // 同じ名前のパッケージもあるときは、どちらの結果か分からなくなるので、パッケージだけを比べる
    let (both, snaps): (Vec<_>, Vec<_>) = snaps
        .flatten()
        .partition(|(name, _)| data.packages.iter().any(|p| p.source == **name));
    for (component, installed) in snaps {
        add(component, installed, Author::Same, true);
    }
    let both = both.iter().filter(|(c, _)| policy.ghsa.contains_key(*c));
    unread.extend(both.map(|(c, _)| format!("{c} の snap (同じ名前のパッケージだけを比べた)")));
    let (hits, findings) = ghsa::check(web, cache, &targets, unread, now)?;
    for ghsa::Hit {
        target,
        advisory,
        fixed,
    } in hits
    {
        let component = target.component;
        let mut names = BTreeSet::from([advisory.id.clone()]);
        names.extend(advisory.cve.clone());
        // 同じ問題を Go のモジュールとしても見つけていれば、作者の勧告のほうが確か
        items.retain(|_, i| !(i.go && i.component == component && !i.names.is_disjoint(&names)));
        let since = advisory.published.min(now);
        let cve = advisory.cve.unwrap_or(advisory.id);
        let item = Item {
            component: component.to_owned(),
            cve,
            names,
            kernel: false,
            scheme: Some(Scheme::SemVer),
            installed: target.installed.to_owned(),
            fixable_since: fixed.as_ref().map(|_| since),
            fixed,
            high: advisory.high,
            vector: advisory.vector,
            subsystem: None,
            exploited: false,
            go: false,
            author: Some(target.author),
            epss: None,
            first_seen: since,
        };
        items.insert(item.key(), item);
    }
    Ok(findings)
}

/// 前身の `upstream_version`。エポックと、`-` から後の改訂を除いた、先頭の `数.数.数` だけ。
/// `5:29.10.1-1~ubuntu.26.04~resolute` (deb) から `29.10.1`、`3:29.1.3-1.el9` (RPM) から `29.1.3`
fn upstream(version: &str) -> Option<String> {
    let mut rest = match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    };
    let mut parts = Vec::new();
    for i in 0..3 {
        if i > 0 {
            rest = rest.strip_prefix('.')?;
        }
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        let (digits, tail) = rest.split_at(end);
        parts.push(digits);
        rest = tail;
    }
    Some(parts.join(".")).filter(|v| osv::valid_version(v))
}

/// snap は OSV.dev に一覧が無いので照らせない。`kev_names` で探すものも、照らしてはいない
fn snaps(data: &Data) -> Vec<String> {
    let Some(snaps) = &data.snaps else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match &snaps.installed {
        Some(installed) => out.extend(installed.keys().map(|n| format!("{n} (snap)"))),
        None => out.push("snap (一覧を取れなかった)".to_owned()),
    }
    if snaps.unreadable > 0 {
        out.push(format!("snap (形の違う {} 行)", snaps.unreadable));
    }
    out
}

/// このホストにある部品の名前。ソースパッケージと snap
fn present(data: &Data) -> BTreeSet<&str> {
    let snaps = data
        .snaps
        .iter()
        .filter_map(|s| s.installed.as_ref())
        .flat_map(|i| i.keys());
    data.packages
        .iter()
        .map(|p| p.source.as_str())
        .chain(snaps.map(String::as_str))
        .collect()
}

/// Rocky Linux の古い記録にはソースの名前しか無いので、RPM はソースとバイナリの両方で聞く
fn names(package: &Package) -> Vec<(&str, &str)> {
    let source = package
        .version
        .as_deref()
        .map(|v| (package.source.as_str(), v));
    let binaries = package
        .binaries
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()));
    source.into_iter().chain(binaries).collect()
}

type Items = BTreeMap<(String, String), Item>;

fn collect(
    items: &mut Items,
    ecosystem: &Ecosystem,
    targets: &[Target],
    hits: &[BTreeSet<String>],
    records: &BTreeMap<String, osv::Record>,
    now: OffsetDateTime,
) {
    for (target, ids) in targets.iter().zip(hits) {
        for record in ids.iter().filter_map(|id| records.get(id)) {
            let Some(fixed) = record.matches(&target.name, &target.version, ecosystem.scheme)
            else {
                continue;
            };
            // モジュールの系列の修正は、ふつうのパッケージには当たらない
            if fixed.as_deref().is_some_and(|f| f.contains(".module")) {
                continue;
            }
            for cve in record.cves.clone() {
                let item = items
                    .entry((target.component.clone(), cve.clone()))
                    .or_insert_with(|| Item {
                        component: target.component.clone(),
                        cve,
                        names: BTreeSet::new(),
                        kernel: target.kernel,
                        scheme: Some(ecosystem.scheme),
                        installed: target.version.clone(),
                        fixed: None,
                        high: false,
                        vector: None,
                        subsystem: None,
                        exploited: false,
                        go: ecosystem.is_go(),
                        author: None,
                        epss: None,
                        first_seen: now,
                        fixable_since: None,
                    });
                if let Some(fixed) = &fixed
                    && item
                        .fixed
                        .as_ref()
                        .is_none_or(|old| ecosystem.scheme.compare(fixed, old).is_gt())
                {
                    item.fixed = Some(fixed.clone());
                    item.fixable_since = Some(now);
                }
                item.names.extend(record.names.iter().cloned());
                item.high |= record.high == Some(true);
                item.vector = item.vector.or(record.vector);
                if item.subsystem.is_none() {
                    item.subsystem.clone_from(&record.subsystem);
                }
            }
        }
    }
}

/// 同じ問題の記録のうち、CVE の番号があるものと無いものを、CVE のほうにまとめる
fn merge_aliases(items: &mut Items) {
    let (mut cves, others): (Items, Items) = std::mem::take(items)
        .into_iter()
        .partition(|(_, item)| osv::is_cve(&item.cve));
    let mut rest = Items::new();
    for (key, other) in others {
        let mut found = false;
        for item in cves.values_mut() {
            if item.component != other.component || item.names.is_disjoint(&other.names) {
                continue;
            }
            found = true;
            let newer = match (&item.fixed, &other.fixed, item.scheme) {
                (Some(a), Some(b), Some(scheme)) => scheme.compare(b, a).is_gt(),
                (None, Some(_), _) => true,
                _ => false,
            };
            if newer {
                item.fixed.clone_from(&other.fixed);
                item.fixable_since = other.fixable_since;
            }
            item.high |= other.high;
            item.vector = item.vector.or(other.vector);
            item.names.extend(other.names.iter().cloned());
        }
        if !found {
            rest.insert(key, other);
        }
    }
    items.append(&mut cves);
    items.append(&mut rest);
}

/// 前の結果から、いつからあるかを引き継ぐ。今回は見つからなくても、消えたと言えない (`keep`) ものは残す
fn carry_over(items: &mut Items, before: &State, keep: impl Fn(&Item) -> bool) {
    let inherit = |item: &mut Item, old: &Item| {
        item.first_seen = item.first_seen.min(old.first_seen);
        if item.fixed.is_some() {
            let since = item.fixable_since.into_iter().chain(old.fixable_since);
            item.fixable_since = since.min();
        }
    };
    for old in &before.items {
        if let Some(item) = items.get_mut(&old.key()) {
            inherit(item, old);
            continue;
        }
        let mut found = false;
        for item in items.values_mut().filter(|i| i.renamed_from(old)) {
            inherit(item, old);
            found = true;
        }
        if !found && keep(old) {
            items.insert(old.key(), old.clone());
        }
    }
}

/// 同じフォルダを 2 つの照合が同時に書かないようにする。返したものを捨てると外れる
fn exclusive(cache: &Path, wait: Duration) -> Result<File, Error> {
    lock::exclusive(&cache.join("lock"), wait)?.ok_or(Error::Busy(wait.as_secs()))
}

/// `before` より後に使っていない控えを消し、消した数を返す。消すのは脆弱性の記録
/// (`osv/<一覧>/*.json`) と、照らさなくなったホストの前の結果 (`hosts/*.json`)、途中で止まった
/// ときの一時ファイルだけ。ほかのものと、リンクの先には触れない
pub fn prune(cache: &Path, before: OffsetDateTime, wait: Duration) -> Result<usize, Error> {
    let _lock = exclusive(cache, wait)?;
    let before = SystemTime::from(before);
    let mut dirs = vec![cache.join("hosts")];
    for entry in list(&cache.join("osv"))? {
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    let mut removed = 0;
    for dir in dirs {
        for entry in list(&dir)? {
            let path = entry.path();
            let ours = path.extension().is_some_and(|e| e == "json")
                || entry.file_name().to_string_lossy().starts_with(".tmp");
            let meta = entry.metadata()?;
            if ours && meta.is_file() && meta.modified()? < before {
                std::fs::remove_file(path)?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// フォルダの中身。まだ無ければ空
fn list(dir: &Path) -> Result<Vec<DirEntry>, Error> {
    match std::fs::read_dir(dir) {
        Ok(entries) => Ok(entries.collect::<Result<_, _>>()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// 控えを使った日を、ファイルの時刻に残す ([`prune`] が見る)。1 日に 1 度だけ書く。
/// 書けなくても、消えてまた取りに行くだけなので、照合は止めない
fn touch(path: &Path) {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let fresh = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age < DAY));
    if !fresh {
        let _ = File::options()
            .append(true)
            .open(path)
            .and_then(|f| f.set_modified(SystemTime::now()));
    }
}

/// 控えのファイル 1 つの大きさの上限
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// 読めなければ `None`。控えなら取り直す
fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let mut data = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_end(&mut data)
        .ok()?;
    serde_json::from_slice(&data).ok()
}

/// 途中で止まっても、壊れたファイルを残さない
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), Error> {
    let data = serde_json::to_vec(value)?;
    // 次に読めないものを書いて、前の結果を失わないようにする
    if data.len() as u64 > MAX_FILE {
        return Err(Error::Answer(format!(
            "{} に書くものが大きすぎる",
            path.display()
        )));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&data)?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}
