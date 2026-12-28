//! 作者が GitHub のリポジトリで出した、セキュリティの勧告 (GHSA)。
//!
//! GitHub 全体の一覧 (GitHub Advisory Database) の確かめ済みの勧告は、OSV.dev に入っている。ここで読むのは、
//! CVE の番号が無いものや、OS のパッケージと snap のもののように、リポジトリにしか無いもの。
//!
//! 版の範囲は作者が自由に書くので、読めた書き方だけで判定する。題と本文は読まない。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hell_audit_core::text::clean;
use hell_audit_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::feeds::{Dated, fresh, source_failed};
use crate::judge::list;
use crate::osv::{is_cve, valid_version};
use crate::version::Scheme;
use crate::web::Web;
use crate::{Author, Error, read_json, write_json};

const API: &str = "https://api.github.com/repos";
/// GitHub の API は、認証しないと 1 つのアドレスから 1 時間に 60 回まで。何台を照らしても、1 日に 1 回だけ読む。
/// 毎日の照合の時刻が少し早まっても 1 日空かないように、24 時間より短くする
const AGE: Duration = Duration::hours(12);
/// どのホストの方針からも消えたリポジトリの控えを捨てるまで
const KEEP: Duration = Duration::days(30);
/// 範囲と直った版の、長さの上限。超えたものは、途中で切って読み違えないように、読めないものとして扱う
const MAX_RANGE: usize = 500;

/// 方針の `[modules.cve.ghsa]` の 1 つ
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    /// `owner/name`
    pub(crate) repo: String,
    /// 勧告の中での製品の名前。大文字と小文字は区別しない
    pub(crate) packages: Vec<String>,
}

impl Source {
    /// 比べやすい形にする。使えない書き方なら、その理由
    pub(crate) fn normalize(&mut self) -> Result<(), &'static str> {
        let part = |p: &str| {
            !matches!(p, "" | "." | "..")
                && p.len() <= 100
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
        };
        if !self
            .repo
            .split_once('/')
            .is_some_and(|(owner, name)| part(owner) && part(name))
        {
            return Err("repo は owner/name の形で書く");
        }
        for name in &mut self.packages {
            *name = name.trim().to_lowercase();
        }
        if self.packages.is_empty() || self.packages.iter().any(String::is_empty) {
            return Err("packages に、空の名前があるか、名前が無い");
        }
        Ok(())
    }
}

/// 調べるもの 1 つ。`component` は見せるときの名前
pub(crate) struct Target<'a> {
    pub(crate) component: &'a str,
    pub(crate) source: &'a Source,
    /// 見せるときの版
    pub(crate) installed: &'a str,
    /// 比べる版 (上流の `数.数.数`)
    pub(crate) version: String,
    pub(crate) author: Author,
    /// CVE の番号がある勧告も比べるか。ディストリビューションの一覧で照らしているものは、それに任せる
    pub(crate) numbered: bool,
}

/// 勧告のうち、照合に使う所だけ
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Advisory {
    pub(crate) id: String,
    pub(crate) cve: Option<String>,
    pub(crate) high: bool,
    /// CVSS の攻撃元 (`N` `A` `L` `P`)
    pub(crate) vector: Option<char>,
    #[serde(with = "time::serde::rfc3339")]
    pub(crate) published: OffsetDateTime,
    parts: Vec<Part>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Part {
    /// 小文字にした製品の名前。書かれていなければ空
    name: String,
    range: String,
    patched: String,
}

/// 1 つの版と 1 つの勧告を比べた結果
#[derive(Debug, PartialEq, Eq)]
enum Match {
    /// 当たる。直った版が分かれば、それも
    Hit(Option<String>),
    Miss,
    /// 範囲を読めない
    Unread,
    /// この製品のことが書かれていない
    Other,
}

impl Advisory {
    fn matches(&self, packages: &[String], version: &str) -> Match {
        let mut out = Match::Other;
        for part in &self.parts {
            // 名前が空なら、そのリポジトリの製品とみなす
            if !part.name.is_empty() && !packages.contains(&part.name) {
                continue;
            }
            out = match (out, part.check(version)) {
                (hit @ Match::Hit(_), _) | (_, hit @ Match::Hit(_)) => return hit,
                (Match::Unread, _) | (_, Match::Unread) => Match::Unread,
                _ => Match::Miss,
            };
        }
        out
    }
}

impl Part {
    fn check(&self, version: &str) -> Match {
        let less = |a: &str, b: &str| Scheme::SemVer.compare(a, b).is_lt();
        let patched: Vec<Option<&str>> = self
            .patched
            .split(',')
            .map(|p| self::version(p.trim().trim_start_matches(">=").trim()))
            .collect();
        let Some(spans) = spans(&self.range) else {
            // 直った版が全部読めて、そのどれよりも古くなければ当たらない
            return if patched.iter().all(|p| p.is_some_and(|p| !less(version, p))) {
                Match::Miss
            } else {
                Match::Unread
            };
        };
        let Some(span) = spans.iter().find(|s| s.contains(version)) else {
            return Match::Miss;
        };
        let fixed = match span.high {
            Some((high, false)) => Some(high),
            _ => patched
                .into_iter()
                .flatten()
                .filter(|p| less(version, p))
                .min_by(|a, b| Scheme::SemVer.compare(a, b)),
        };
        Match::Hit(fixed.map(str::to_owned))
    }
}

/// 版の範囲。境の版と、それを含むか
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Span<'a> {
    low: Option<(&'a str, bool)>,
    high: Option<(&'a str, bool)>,
}

impl Span<'_> {
    fn contains(&self, version: &str) -> bool {
        let compare = |other| Scheme::SemVer.compare(version, other);
        self.low
            .is_none_or(|(v, with)| compare(v).is_gt() || with && compare(v).is_eq())
            && self
                .high
                .is_none_or(|(v, with)| compare(v).is_lt() || with && compare(v).is_eq())
    }
}

/// `v3.0.18` や `2.0.0-beta.25`。`3.0.x` のように、数でない所があるものは読まない
fn version(text: &str) -> Option<&str> {
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    let core = text.split(['-', '+']).next()?;
    let numbers = core
        .split('.')
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    (numbers && valid_version(text)).then_some(text)
}

/// `>= 2.1.0, < 2.1.9, >= 2.2.0, < 2.2.5`、`3.0.0 - 3.0.16`、`3.0.13`、`All versions` を読む。
/// 1 か所でも読めなければ `None`
fn spans(text: &str) -> Option<Vec<Span<'_>>> {
    let text = text.trim();
    if ["all versions", "all version", "all"]
        .iter()
        .any(|all| text.eq_ignore_ascii_case(all))
    {
        return Some(vec![Span::default()]);
    }
    let mut out: Vec<Span<'_>> = Vec::new();
    // 上の境を待っている、下の境
    let mut low = None;
    for piece in text.split(',') {
        let mut words = piece.split_whitespace().peekable();
        // `1.0,,2.0` や、終わりの `,`
        words.peek()?;
        while let Some(word) = words.next() {
            let digits = word.trim_start_matches(['<', '>', '=']);
            let mark = word.strip_suffix(digits)?;
            let at = version(if digits.is_empty() {
                words.next()?
            } else {
                digits
            })?;
            match mark {
                ">" | ">=" => {
                    let bound = Some((at, mark == ">="));
                    match out.last_mut() {
                        // `< 2.0, >= 1.0` の順に書いた 1 つの範囲
                        Some(Span {
                            low: first @ None,
                            high: Some((high, _)),
                        }) if low.is_none() && Scheme::SemVer.compare(at, high).is_lt() => {
                            *first = bound;
                        }
                        _ if low.is_none() => low = bound,
                        _ => return None,
                    }
                }
                "<" | "<=" => out.push(Span {
                    low: low.take(),
                    high: Some((at, mark == "<=")),
                }),
                "" | "=" | "==" if low.is_none() => {
                    let to = if mark.is_empty() && words.next_if_eq(&"-").is_some() {
                        version(words.next()?)?
                    } else {
                        at
                    };
                    out.push(Span {
                        low: Some((at, true)),
                        high: Some((to, true)),
                    });
                }
                _ => return None,
            }
        }
    }
    if low.is_some() {
        out.push(Span { low, high: None });
    }
    Some(out)
}

/// 当たった勧告
pub(crate) struct Hit<'a> {
    pub(crate) target: &'a Target<'a>,
    pub(crate) advisory: Advisory,
    pub(crate) fixed: Option<String>,
}

type Cache = BTreeMap<String, Dated<Vec<Advisory>>>;

/// 当たった勧告と、読めなかったものの所見。`unread` は、比べる前に分かった、比べられないもの
pub(crate) fn check<'a>(
    web: &dyn Web,
    cache: &Path,
    targets: &'a [Target<'a>],
    mut unread: Vec<String>,
    now: OffsetDateTime,
) -> Result<(Vec<Hit<'a>>, Vec<Finding>), Error> {
    let mut findings = Vec::new();
    let mut hits = Vec::new();
    let file = cache.join("ghsa.json");
    let mut stored: Cache = read_json(&file).unwrap_or_default();
    let repos: BTreeSet<&str> = targets.iter().map(|t| t.source.repo.as_str()).collect();
    let mut changed = false;
    for repo in repos {
        if stored.get(repo).is_some_and(|s| fresh(s.at, now, AGE)) {
            continue;
        }
        match fetch(web, repo) {
            Ok(data) => {
                stored.insert(repo.to_owned(), Dated { at: now, data });
                changed = true;
            }
            Err(e) => findings.push(source_failed(
                &format!("GitHub {repo}"),
                "作者の勧告に当たるかの判定",
                &e,
            )),
        }
    }
    if changed {
        stored.retain(|_, s| fresh(s.at, now, KEEP));
        write_json(&file, &stored)?;
    }
    for target in targets {
        let Some(advisories) = stored.get(&target.source.repo) else {
            continue;
        };
        let mut others = BTreeSet::new();
        let wanted = |a: &&Advisory| target.numbered || a.cve.is_none();
        for advisory in advisories.data.iter().filter(wanted) {
            match advisory.matches(&target.source.packages, &target.version) {
                Match::Hit(fixed) => hits.push(Hit {
                    target,
                    advisory: advisory.clone(),
                    fixed,
                }),
                Match::Miss => {}
                Match::Unread => unread.push(format!(
                    "{} の {} (版の範囲を読めない)",
                    target.component, advisory.id
                )),
                Match::Other => others.extend(advisory.parts.iter().map(|p| p.name.as_str())),
            }
        }
        if !others.is_empty() {
            let names = list(others.into_iter());
            unread.push(format!(
                "{} のリポジトリの別の名前の製品 ({names})",
                target.component
            ));
        }
    }
    if !unread.is_empty() {
        let message = format!(
            "作者が GitHub で出した勧告のうち、比べていないもの: {}",
            list(unread.iter().map(String::as_str))
        );
        findings.push(Finding::new(
            Severity::Info,
            "cve_ghsa_not_checked",
            "",
            message,
        ));
    }
    Ok((hits, findings))
}

fn fetch(web: &dyn Web, repo: &str) -> Result<Vec<Advisory>, String> {
    #[derive(Deserialize)]
    struct Raw {
        ghsa_id: String,
        #[serde(default)]
        cve_id: Option<String>,
        #[serde(default)]
        severity: Option<String>,
        #[serde(default)]
        published_at: Option<String>,
        #[serde(default)]
        withdrawn_at: Option<String>,
        #[serde(default)]
        cvss_severities: Option<Scores>,
        #[serde(default)]
        vulnerabilities: Option<Vec<RawPart>>,
    }
    #[derive(Deserialize)]
    struct Scores {
        #[serde(default)]
        cvss_v3: Option<Score>,
        #[serde(default)]
        cvss_v4: Option<Score>,
    }
    #[derive(Deserialize)]
    struct Score {
        #[serde(default)]
        vector_string: Option<String>,
    }
    #[derive(Deserialize)]
    struct RawPart {
        #[serde(default)]
        package: Option<Package>,
        #[serde(default)]
        vulnerable_version_range: Option<String>,
        #[serde(default)]
        patched_versions: Option<String>,
    }
    #[derive(Deserialize)]
    struct Package {
        #[serde(default)]
        name: Option<String>,
    }

    let url = format!("{API}/{repo}/security-advisories?state=published&per_page=100");
    let mut out = Vec::new();
    for page in web.get_pages(&url)? {
        // 勧告を 1 つも出していないリポジトリは、空の一覧を返す。名前が変わったものは、一覧でない答えを返す
        let raw: Vec<Raw> =
            serde_json::from_slice(&page).map_err(|e| format!("勧告の一覧の形が違う: {e}"))?;
        for raw in raw {
            if !is_ghsa(&raw.ghsa_id) {
                return Err("勧告の番号を読めない".into());
            }
            if raw.withdrawn_at.is_some() {
                continue;
            }
            let published = raw
                .published_at
                .and_then(|at| OffsetDateTime::parse(&at, &Rfc3339).ok())
                .ok_or("勧告を公開した日を読めない")?;
            let vector = raw.cvss_severities.and_then(|s| {
                let vectors = [s.cvss_v3, s.cvss_v4].into_iter().flatten();
                vectors.filter_map(|s| s.vector_string).find_map(|v| {
                    let from = v.split("/AV:").nth(1)?.chars().next()?;
                    matches!(from, 'N' | 'A' | 'L' | 'P').then_some(from)
                })
            });
            let text = |t: Option<String>| t.filter(|t| t.len() <= MAX_RANGE).unwrap_or_default();
            let parts = raw.vulnerabilities.unwrap_or_default();
            out.push(Advisory {
                id: raw.ghsa_id,
                cve: raw.cve_id.filter(|c| is_cve(c)),
                high: matches!(raw.severity.as_deref(), Some("high" | "critical")),
                vector,
                published,
                parts: parts
                    .into_iter()
                    .map(|p| Part {
                        name: name(p.package.and_then(|p| p.name).as_deref()),
                        range: clean(&text(p.vulnerable_version_range), MAX_RANGE),
                        patched: clean(&text(p.patched_versions), MAX_RANGE),
                    })
                    .collect(),
            });
        }
    }
    Ok(out)
}

/// 製品の名前。所見に出るので、名前らしい字だけにして短く切る
fn name(text: Option<&str>) -> String {
    let text = clean(text.unwrap_or_default(), 60).to_lowercase();
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " ._/+-@:".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// `GHSA-xxxx-xxxx-xxxx`
fn is_ghsa(text: &str) -> bool {
    text.strip_prefix("GHSA-").is_some_and(|rest| {
        rest.split('-').count() == 3
            && rest.split('-').all(|p| {
                p.len() == 4
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hit(range: &str, version: &str) -> Option<bool> {
        spans(range).map(|s| s.iter().any(|s| s.contains(version)))
    }

    /// 書き方は、2026-12-24 に GitHub で公開されていた勧告から
    #[test]
    fn ranges_as_authors_write_them() {
        let many = ">= 2.1.0, < 2.1.9, >= 2.2.0, < 2.2.5, >= 2.3.0, < 2.3.2";
        let loose = ">= 2.1.0 < 2.2.7,  >= 2.3.0 < 2.3.4";
        for (range, version, expected) in [
            ("<= 3.0.18", "3.0.14", true),
            ("<= 3.0.18", "3.0.18", true),
            ("<= 3.0.18", "3.0.19", false),
            ("<=v2.0.0-beta.28", "2.0.0", false),
            ("<1.32.3", "1.9.0", true),
            (">=1.34.0, <1.38.2", "1.33.0", false),
            (many, "2.1.8", true),
            (many, "2.1.9", false),
            (many, "2.3.1", true),
            (many, "2.4.0", false),
            (loose, "2.2.6", true),
            (loose, "2.2.7", false),
            ("3.0.0 - 3.0.16", "3.0.16", true),
            ("3.0.0 - 3.0.16", "3.0.17", false),
            ("3.0.13", "3.0.13", true),
            ("3.0.13", "3.0.14", false),
            ("26.0.0, 26.0.1", "26.0.1", true),
            ("= 2.4.0", "2.4.0", true),
            (">= 2.3.0 < 2.3.6, 2.4.0", "2.4.0", true),
            ("<= 25.0.18, 26.0.0 - 29.8.1", "25.0.20", false),
            ("<= 25.0.18, 26.0.0 - 29.8.1", "29.1.0", true),
            ("<= v25.0.18, > v26.0.0", "26.0.0", false),
            ("<= v25.0.18, > v26.0.0", "29.0.0", true),
            // 上の境を先に書いた、1 つの範囲
            ("< 2.0.0, >= 1.0.0", "3.0.0", false),
            ("< 2.0.0, >= 1.0.0", "0.9.0", false),
            ("< 2.0.0, >= 1.0.0", "1.5.0", true),
            ("All versions", "9.9.9", true),
        ] {
            assert_eq!(hit(range, version), Some(expected), "{range} {version}");
        }
        for range in [
            "",
            "28.2.x, 28.3.0",
            "before 3.0",
            ">= 1.0, >= 2.0, < 3",
            "< 1.0 or > 2.0",
            ">",
            "1.0 -",
            "~> 1.2",
            "< 1.0,",
            "=> 1.0",
        ] {
            assert_eq!(spans(range), None, "{range}");
        }
    }

    #[test]
    fn the_first_version_that_fixes_it() {
        let check = |range: &str, patched: &str, version| {
            Part {
                name: String::new(),
                range: range.into(),
                patched: patched.into(),
            }
            .check(version)
        };
        let fixed = |v: &str| Match::Hit(Some(v.to_owned()));
        assert_eq!(check("<= 3.0.18", "3.0.19", "3.0.14"), fixed("3.0.19"));
        assert_eq!(check("< 5.10.0", ">= 5.10.0", "5.9.0"), fixed("5.10.0"));
        let patched = "2.3.9, v2.0.15, 2.4.4";
        assert_eq!(check("<= 2.4.3", patched, "2.3.1"), fixed("2.3.9"));
        assert_eq!(check("<= 3.0.18", "", "3.0.14"), Match::Hit(None));
        assert_eq!(check("<= 28.5.2", "None", "28.0.0"), Match::Hit(None));
        // 範囲を読めないとき
        assert_eq!(check("28.2.x", ">= 28.3.3", "29.0.0"), Match::Miss);
        assert_eq!(check("28.2.x", ">= 28.3.3", "28.2.1"), Match::Unread);
        assert_eq!(check("28.2.x", "28.3.3, soon", "29.0.0"), Match::Unread);
        assert_eq!(check("28.2.x", "", "29.0.0"), Match::Unread);
    }

    #[test]
    fn ids() {
        assert!(is_ghsa("GHSA-rcw9-2f5r-7p88"));
        for bad in [
            "GHSA-rcw9-2f5r",
            "GHSA-rcw9-2f5r-7p8é",
            "CVE-2026-1001",
            "GHSA-rcw9-2f5r-7p88-aaaa",
        ] {
            assert!(!is_ghsa(bad), "{bad}");
        }
    }
}
