//! OSV.dev への問い合わせと、その記録の読み取り。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hell_audit_core::OsInfo;
use hell_audit_core::text::clean;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::version::Scheme;
use crate::web::Web;
use crate::{Error, read_json, write_json};

const API: &str = "https://api.osv.dev/v1";
/// 1 回の問い合わせに入れられる数 (OSV.dev の決まり)
const BATCH: usize = 1000;
/// 1 回に並べて取る記録の数。カーネルの記録は 1 件 1 MB 近くあるので、分けて読む
const FETCH: usize = 64;
/// 1 回の照合で取る記録の上限。残りは次の回に取る
const MAX_FETCH: usize = 3000;

/// どの一覧と照らすか
#[derive(Debug, PartialEq, Eq)]
pub struct Ecosystem {
    pub scheme: Scheme,
    /// 問い合わせに書く名前 (OSV.dev の ecosystem)
    query: String,
    /// 記録の中で、このサーバーに当てはまる名前
    accept: String,
    /// `accept` の後ろに `.1` や `::baseos` が続くものも含める
    prefix: bool,
    cache: String,
}

impl Ecosystem {
    pub fn crates_io() -> Self {
        Ecosystem {
            scheme: Scheme::SemVer,
            query: "crates.io".into(),
            accept: "crates.io".into(),
            prefix: false,
            cache: "crates.io".into(),
        }
    }

    /// ディストリビューションが作っていないパッケージを、上流の Go のモジュールとして照らす
    pub fn go() -> Self {
        Ecosystem {
            scheme: Scheme::SemVer,
            query: "Go".into(),
            accept: "Go".into(),
            prefix: false,
            cache: "go".into(),
        }
    }

    pub fn is_go(&self) -> bool {
        self.query == "Go"
    }

    /// 対応する一覧が無ければ `None`
    pub fn from_os(os: &OsInfo) -> Option<Self> {
        let digits =
            |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
        let (major, minor) = os
            .version_id
            .split_once('.')
            .unwrap_or((os.version_id.as_str(), "0"));
        if !digits(major) || !digits(minor) {
            return None;
        }
        let exact = |scheme, name: String| Ecosystem {
            scheme,
            query: name.clone(),
            accept: name,
            prefix: false,
            cache: format!("{}-{major}", os.id),
        };
        Some(match os.id.as_str() {
            "ubuntu" => {
                let lts = minor == "04" && major.parse::<u32>().is_ok_and(|y| y % 2 == 0);
                let name = format!("Ubuntu:{major}.{minor}{}", if lts { ":LTS" } else { "" });
                Ecosystem {
                    cache: format!("ubuntu-{major}.{minor}"),
                    ..exact(Scheme::Deb, name)
                }
            }
            "rocky" => exact(Scheme::Rpm, format!("Rocky Linux:{major}")),
            "almalinux" => exact(Scheme::Rpm, format!("AlmaLinux:{major}")),
            "rhel" => Ecosystem {
                // 9 は `…:9::baseos`、10 は `…:10.1` と書き方が違うので、まとめて聞いて後で選ぶ
                query: "Red Hat".into(),
                prefix: true,
                ..exact(Scheme::Rpm, format!("Red Hat:enterprise_linux:{major}"))
            },
            _ => return None,
        })
    }

    fn accepts(&self, ecosystem: &str) -> bool {
        match ecosystem.strip_prefix(&self.accept) {
            Some("") => true,
            Some(rest) => self.prefix && rest.starts_with(['.', ':']),
            None => false,
        }
    }
}

/// 調べるもの 1 つ。`component` は見せるときの名前で、RPM では名前が違う
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    pub component: String,
    pub kernel: bool,
    pub name: String,
    pub version: String,
}

/// 記録のうち、照合に使う所だけ
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// CVE の番号。無ければ、記録の id
    pub cves: BTreeSet<String>,
    /// 記録の id と別名
    #[serde(default)]
    pub names: BTreeSet<String>,
    /// 配布元が重いと言っているか。書かれていなければ `None`
    pub high: Option<bool>,
    /// CVSS の攻撃元 (`N` `A` `L` `P`)
    pub vector: Option<char>,
    /// カーネルの記録の、直した所 (`tcp` など)
    pub subsystem: Option<String>,
    affected: Vec<Affected>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Affected {
    name: String,
    ranges: Vec<Vec<(Event, String)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Event {
    Introduced,
    Fixed,
    LastAffected,
}

/// 入れている版に当たるか。当たれば、直った版 (無ければ `None`)
impl Record {
    pub fn matches(&self, name: &str, version: &str, scheme: Scheme) -> Option<Option<String>> {
        let mut hit = false;
        let mut fix: Option<&str> = None;
        for affected in self.affected.iter().filter(|a| a.name == name) {
            // 範囲の無い記録は、OSV.dev が版で選んだことを信じる
            hit |= affected.ranges.is_empty();
            for range in &affected.ranges {
                let Some(fixed) = in_range(range, version, scheme) else {
                    continue;
                };
                hit = true;
                if let Some(f) = fixed
                    && fix.is_none_or(|old| scheme.compare(f, old).is_gt())
                {
                    fix = Some(f);
                }
            }
        }
        hit.then(|| fix.map(str::to_owned))
    }
}

fn in_range<'a>(
    range: &'a [(Event, String)],
    version: &str,
    scheme: Scheme,
) -> Option<Option<&'a str>> {
    let at_least = |v: &str| v == "0" || scheme.compare(version, v).is_ge();
    let mut open = false;
    for (event, at) in range {
        match event {
            Event::Introduced => open = at_least(at),
            Event::Fixed if open && scheme.compare(version, at) == Ordering::Less => {
                return Some(Some(at));
            }
            Event::LastAffected if open && scheme.compare(version, at).is_le() => {
                return Some(None);
            }
            Event::Fixed | Event::LastAffected => open = false,
        }
    }
    open.then_some(None)
}

pub fn valid_name(text: &str) -> bool {
    valid(text, "+._-", 200)
}

pub fn valid_version(text: &str) -> bool {
    valid(text, "+._-~^:", 150)
}

fn valid(text: &str, marks: &str, max: usize) -> bool {
    text.len() <= max
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || marks.contains(c))
}

pub fn is_cve(text: &str) -> bool {
    text.strip_prefix("CVE-")
        .and_then(|t| t.split_once('-'))
        .is_some_and(|(year, n)| {
            let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
            year.len() == 4 && digits(year) && (4..=10).contains(&n.len()) && digits(n)
        })
}

#[derive(Deserialize)]
struct BatchAnswer {
    results: Vec<Option<BatchResult>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BatchResult {
    vulns: Vec<Hit>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Hit {
    id: String,
    #[serde(default)]
    modified: String,
}

/// 記録の id → 更新の時刻
pub type Ids = BTreeMap<String, String>;

/// それぞれの版に当たる記録の id と、全部の id の更新の時刻
pub fn query(
    web: &dyn Web,
    ecosystem: &Ecosystem,
    targets: &[Target],
) -> Result<(Vec<BTreeSet<String>>, Ids), Error> {
    let mut hits = vec![BTreeSet::new(); targets.len()];
    let mut ids = Ids::new();
    let mut waiting: Vec<(usize, Option<String>)> = (0..targets.len()).map(|i| (i, None)).collect();
    let mut rounds = 0;
    while !waiting.is_empty() {
        rounds += 1;
        if rounds > 50 {
            return Err(Error::Answer("OSV.dev の答えが終わらない".into()));
        }
        let mut next = Vec::new();
        for chunk in waiting.chunks(BATCH) {
            let queries: Vec<Value> = chunk
                .iter()
                .filter_map(|(i, token)| targets.get(*i).map(|t| (t, token)))
                .map(|(t, token)| {
                    let mut q = json!({
                        "package": {"ecosystem": ecosystem.query, "name": t.name},
                        "version": t.version,
                    });
                    if let (Some(token), Some(q)) = (token, q.as_object_mut()) {
                        q.insert("page_token".into(), json!(token));
                    }
                    q
                })
                .collect();
            let body = serde_json::to_vec(&json!({ "queries": queries }))?;
            let answer = web
                .post_json(&format!("{API}/querybatch"), &body)
                .map_err(|e| Error::Web("OSV.dev", e))?;
            let answer: BatchAnswer = serde_json::from_slice(&answer)
                .map_err(|e| Error::Answer(format!("OSV.dev の答え: {e}")))?;
            // 数が違えば、どの答えがどの問いのものか分からない
            if answer.results.len() != chunk.len() {
                return Err(Error::Answer("OSV.dev の答えの数が違う".into()));
            }
            for ((i, _), result) in chunk.iter().zip(answer.results) {
                let result = result.unwrap_or_default();
                for hit in result.vulns {
                    if !valid(&hit.id, "._:-", 100) {
                        return Err(Error::Answer("OSV.dev の記録の id が読めない".into()));
                    }
                    if let Some(set) = hits.get_mut(*i) {
                        set.insert(hit.id.clone());
                    }
                    ids.insert(hit.id, hit.modified);
                }
                if let Some(token) = result.next_page_token.filter(|t| !t.is_empty()) {
                    next.push((*i, Some(token)));
                }
            }
        }
        waiting = next;
    }
    Ok((hits, ids))
}

#[derive(Serialize, Deserialize)]
struct Cached {
    modified: String,
    record: Record,
}

/// 記録を手元の控えか OSV.dev から読む。2 つ目は、読めなかった数
pub fn records(
    web: &dyn Web,
    ecosystem: &Ecosystem,
    ids: &Ids,
    cache: &Path,
) -> Result<(BTreeMap<String, Record>, usize), Error> {
    let dir = cache.join("osv").join(&ecosystem.cache);
    let file = |id: &str| dir.join(format!("{}.json", id.replace(':', "_")));
    let mut out = BTreeMap::new();
    let mut wanted = Vec::new();
    for (id, modified) in ids {
        match read_json::<Cached>(&file(id)) {
            // CVE の番号も別名も無いのは、別名を残していなかったころの控え
            Some(c)
                if c.modified == *modified
                    && (!c.record.names.is_empty() || c.record.cves.iter().any(|i| is_cve(i))) =>
            {
                crate::touch(&file(id));
                out.insert(id.clone(), c.record);
            }
            _ => wanted.push((id, modified)),
        }
    }
    let mut missing = wanted.len().saturating_sub(MAX_FETCH);
    wanted.truncate(MAX_FETCH);
    for chunk in wanted.chunks(FETCH) {
        let urls: Vec<String> = chunk
            .iter()
            .map(|(id, _)| format!("{API}/vulns/{id}"))
            .collect();
        let bodies = web.get_all(&urls).map_err(|e| Error::Web("OSV.dev", e))?;
        for ((id, modified), body) in chunk.iter().zip(bodies) {
            let Some(record) = body.and_then(|b| parse_record(&b, id, ecosystem)) else {
                missing += 1;
                continue;
            };
            let cached = Cached {
                modified: (*modified).clone(),
                record,
            };
            write_json(&file(id), &cached)?;
            out.insert((*id).clone(), cached.record);
        }
    }
    Ok((out, missing))
}

#[derive(Deserialize)]
struct Raw {
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<RawSeverity>,
    #[serde(default)]
    affected: Vec<RawAffected>,
    #[serde(default)]
    database_specific: Option<RawSpecific>,
}

#[derive(Deserialize)]
struct RawSeverity {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct RawAffected {
    package: Option<RawPackage>,
    #[serde(default)]
    ranges: Vec<RawRange>,
    #[serde(default)]
    database_specific: Option<RawSpecific>,
}

#[derive(Deserialize)]
struct RawSpecific {
    /// GHSA の重さ
    #[serde(default)]
    severity: Option<Value>,
    /// RUSTSEC の、脆弱性でないお知らせの種類
    #[serde(default)]
    informational: Option<Value>,
}

#[derive(Deserialize)]
struct RawPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct RawRange {
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

fn parse_record(body: &[u8], id: &str, ecosystem: &Ecosystem) -> Option<Record> {
    let raw: Raw = serde_json::from_slice(body).ok()?;
    if raw.id != id {
        return None;
    }
    let mut cves: BTreeSet<String> = [raw.id.as_str()]
        .into_iter()
        .chain(raw.upstream.iter().chain(&raw.aliases).map(String::as_str))
        .map(|i| i.strip_prefix("UBUNTU-").unwrap_or(i))
        .filter(|i| is_cve(i))
        .map(str::to_owned)
        .collect();
    // CVE の番号が無いものは、別名のうちの 1 つに決める。同じ問題の GHSA と RUSTSEC を 2 つに数えない
    let names: BTreeSet<String> = raw
        .aliases
        .iter()
        .filter(|a| valid(a, "._:-", 100))
        .chain([&raw.id])
        .cloned()
        .collect();
    if cves.is_empty() {
        cves.extend(names.first().cloned());
    }
    let score = |kind: &str| {
        raw.severity
            .iter()
            .find(|s| s.kind == kind)
            .map(|s| s.score.as_str())
    };
    let cvss = score("CVSS_V3").or_else(|| score("CVSS_V4"));
    let high = if let Some(priority) = score("Ubuntu") {
        Some(matches!(priority, "high" | "critical"))
    } else {
        match raw.summary.split_once(": ").map(|(level, _)| level) {
            Some("Critical" | "Important") => Some(true),
            Some("Moderate" | "Low") => Some(false),
            _ => score("CVSS_V3")
                .and_then(cvss3)
                .map(|s| s >= 7.0)
                .or_else(|| {
                    let severity = raw.database_specific.as_ref()?.severity.as_ref()?;
                    Some(matches!(severity.as_str()?, "HIGH" | "CRITICAL"))
                }),
        }
    };
    let affected = raw
        .affected
        .into_iter()
        // 手入れされていない、というだけのお知らせは脆弱性に数えない
        .filter(|a| {
            let kind = a
                .database_specific
                .as_ref()
                .and_then(|d| d.informational.as_ref())
                .and_then(Value::as_str);
            !matches!(kind, Some("unmaintained" | "notice"))
        })
        .filter_map(|a| a.package.map(|p| (p, a.ranges)))
        .filter(|(p, _)| ecosystem.accepts(&p.ecosystem))
        .map(|(p, ranges)| Affected {
            name: p.name,
            ranges: ranges
                .into_iter()
                .map(|r| r.events.into_iter().flatten().filter_map(event).collect())
                .collect(),
        })
        .collect();
    Some(Record {
        cves,
        names,
        high,
        vector: cvss
            .and_then(|v| v.split("/AV:").nth(1))
            .and_then(|v| v.chars().next())
            .filter(|c| matches!(c, 'N' | 'A' | 'L' | 'P')),
        subsystem: raw
            .details
            .split_once("has been resolved:")
            .and_then(|(_, rest)| rest.split_once(':'))
            .map(|(s, _)| clean(s, 60).to_lowercase()),
        affected,
    })
}

fn event((kind, version): (String, String)) -> Option<(Event, String)> {
    let kind = match kind.as_str() {
        "introduced" => Event::Introduced,
        "fixed" => Event::Fixed,
        "last_affected" => Event::LastAffected,
        _ => return None,
    };
    Some((kind, clean(&version, 150)))
}

/// CVSS 3.x の基本の点数
fn cvss3(vector: &str) -> Option<f64> {
    let parts: BTreeMap<&str, &str> = vector
        .split('/')
        .filter_map(|p| p.split_once(':'))
        .collect();
    let changed = *parts.get("S")? == "C";
    let weigh = |name: &str, table: &[(&str, f64)]| {
        let value = parts.get(name)?;
        table.iter().find(|(k, _)| k == value).map(|(_, w)| *w)
    };
    let impact = |name| weigh(name, &[("H", 0.56), ("L", 0.22), ("N", 0.0)]);
    let iss = 1.0 - (1.0 - impact("C")?) * (1.0 - impact("I")?) * (1.0 - impact("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let privileges = if changed {
        [("N", 0.85), ("L", 0.68), ("H", 0.5)]
    } else {
        [("N", 0.85), ("L", 0.62), ("H", 0.27)]
    };
    let exploit = 8.22
        * weigh("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?
        * weigh("AC", &[("L", 0.77), ("H", 0.44)])?
        * weigh("PR", &privileges)?
        * weigh("UI", &[("N", 0.85), ("R", 0.62)])?;
    let factor = if changed { 1.08 } else { 1.0 };
    let base = (factor * (impact + exploit)).min(10.0);
    // 小数第 1 位に切り上げる。計算の誤差で 1 つ上がらないようにする
    Some((base * 10.0 - 1e-6).ceil() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_matching_list() {
        let ecosystem = |id: &str, version: &str| {
            Ecosystem::from_os(&OsInfo::parse(&format!(
                "ID={id}\nVERSION_ID=\"{version}\"\n"
            )))
        };
        assert_eq!(
            ecosystem("ubuntu", "26.04").unwrap().query,
            "Ubuntu:26.04:LTS"
        );
        assert_eq!(ecosystem("ubuntu", "25.10").unwrap().query, "Ubuntu:25.10");
        assert_eq!(ecosystem("ubuntu", "25.04").unwrap().query, "Ubuntu:25.04");
        assert_eq!(ecosystem("rocky", "10.3").unwrap().query, "Rocky Linux:10");
        assert_eq!(ecosystem("almalinux", "9.8").unwrap().query, "AlmaLinux:9");
        let rhel = ecosystem("rhel", "10.1").unwrap();
        assert!(rhel.accepts("Red Hat:enterprise_linux:10.2"));
        assert!(rhel.accepts("Red Hat:enterprise_linux:10::baseos"));
        assert!(!rhel.accepts("Red Hat:enterprise_linux:100"));
        assert!(!rhel.accepts("Red Hat:enterprise_linux_eus:10.2"));
        assert!(
            !ecosystem("rocky", "10")
                .unwrap()
                .accepts("Rocky Linux:10.1")
        );
        for (id, version) in [("centos", "10"), ("ubuntu", "../x"), ("debian", "13")] {
            assert_eq!(ecosystem(id, version), None);
        }
    }

    #[test]
    fn scores() {
        // 点数は FIRST の CVSS 3.1 の例
        for (vector, expected) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            let score = cvss3(vector).unwrap();
            assert!((score - expected).abs() < 1e-9, "{vector}: {score}");
        }
        assert_eq!(cvss3("CVSS:3.1/AV:N"), None);
    }

    #[test]
    fn ranges() {
        let range = [
            (Event::Introduced, "0".to_owned()),
            (Event::Fixed, "1.2-1".to_owned()),
            (Event::Introduced, "2.0-1".to_owned()),
        ];
        let at = |v| in_range(&range, v, Scheme::Deb);
        assert_eq!(at("1.1-1"), Some(Some("1.2-1")));
        assert_eq!(at("1.2-1"), None);
        assert_eq!(at("2.1-1"), Some(None));
    }

    #[test]
    fn cve_numbers() {
        assert!(is_cve("CVE-2026-113425"));
        for bad in [
            "CVE-26-1",
            "CVE-2026-1",
            "CVE-2026-12a4",
            "USN-1-1",
            "CVE-2026-1234&x",
        ] {
            assert!(!is_cve(bad), "{bad}");
        }
    }
}
