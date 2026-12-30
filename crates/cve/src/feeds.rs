//! 実際に攻撃に使われているかの情報: CISA KEV と FIRST EPSS。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hell_audit_core::text::clean;
use hell_audit_core::{Finding, Severity};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

use crate::osv::is_cve;
use crate::web::Web;
use crate::{Error, Items, read_json, write_json};

const KEV: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS: &str = "https://api.first.org/data/v1/epss";
/// 2 時間ごとの照合が、毎回取り直すように、2 時間より少し短くする (始まる時刻は毎回少しずれる)
const KEV_AGE: Duration = Duration::minutes(105);
const EPSS_AGE: Duration = Duration::hours(24);
/// 1 回に聞ける CVE の数
const EPSS_CHUNK: usize = 100;

#[derive(Serialize, Deserialize)]
pub(crate) struct Dated<T> {
    #[serde(with = "time::serde::rfc3339")]
    pub(crate) at: OffsetDateTime,
    pub(crate) data: T,
}

/// 控えを取ってから `age` より前か
pub(crate) fn fresh(at: OffsetDateTime, now: OffsetDateTime, age: Duration) -> bool {
    at <= now && now - at < age
}

/// 一覧を新しくできなかった。`what` は、それで分からなくなること
pub(crate) fn source_failed(name: &str, what: &str, error: &str) -> Finding {
    let message = format!("{name} を新しくできない。{what}が古いか、欠けている: {error}");
    Finding::new(Severity::Warning, "cve_source_failed", name, message)
}

/// KEV に載っている CVE 1 つ。名前で探す (`kev_names`) ときに、作った所、製品、載った日を使う
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KevEntry {
    /// `vendorProject`
    pub vendor: String,
    pub product: String,
    /// `dateAdded`。読めなければ `None`
    pub added: Option<Date>,
}

/// CVE の番号 → 載っている内容
pub type Kev = BTreeMap<String, KevEntry>;

#[derive(Deserialize)]
#[serde(untagged)]
enum Stored {
    Now(Dated<Kev>),
    /// CVE の番号だけを残していたころの控え。古いとみなして取り直し、取れなければ番号だけを使う
    Old(Dated<BTreeSet<String>>),
}

/// 点数の無い CVE は `None` で覚えて、聞き直さない
type Scores = BTreeMap<String, Option<f64>>;

/// CISA KEV を控えか CISA から読む。取れなければ、古い控えと所見
pub fn kev(
    web: &dyn Web,
    cache: &Path,
    now: OffsetDateTime,
) -> Result<(Kev, Option<Finding>), Error> {
    let file = cache.join("kev.json");
    let old = match read_json::<Stored>(&file) {
        Some(Stored::Now(k)) if fresh(k.at, now, KEV_AGE) => return Ok((k.data, None)),
        Some(Stored::Now(k)) => k.data,
        Some(Stored::Old(k)) => k
            .data
            .into_iter()
            .map(|cve| (cve, KevEntry::default()))
            .collect(),
        None => Kev::new(),
    };
    match fetch_kev(web) {
        Ok(data) => {
            write_json(
                &file,
                &Dated {
                    at: now,
                    data: &data,
                },
            )?;
            Ok((data, None))
        }
        Err(e) => {
            let what = "攻撃に使われているかの判定";
            Ok((old, Some(source_failed("CISA KEV", what, &e))))
        }
    }
}

/// 項目に印を付ける。取れなかった一覧は所見で知らせる
pub fn apply(
    web: &dyn Web,
    cache: &Path,
    items: &mut Items,
    kev: &Kev,
    now: OffsetDateTime,
) -> Result<Vec<Finding>, Error> {
    let mut findings = Vec::new();
    let file = cache.join("epss.json");
    let cves: BTreeSet<&str> = items
        .values()
        .map(|i| i.cve.as_str())
        .filter(|c| is_cve(c))
        .collect();
    let old: Option<Dated<Scores>> = read_json(&file);
    let stale = old.as_ref().map(|o| o.data.clone()).unwrap_or_default();
    let mut scores = old.filter(|e| fresh(e.at, now, EPSS_AGE)).unwrap_or(Dated {
        at: now,
        data: Scores::new(),
    });
    let wanted: Vec<&str> = cves
        .into_iter()
        .filter(|c| !scores.data.contains_key(*c))
        .collect();
    if !wanted.is_empty() {
        match fetch_epss(web, &wanted) {
            Ok(new) => {
                scores.data.extend(new);
                write_json(&file, &scores)?;
            }
            Err(e) => findings.push(source_failed(
                "FIRST EPSS",
                "攻撃に使われているかの判定",
                &e,
            )),
        }
    }

    for item in items.values_mut() {
        item.exploited = kev.contains_key(&item.cve);
        item.epss = scores
            .data
            .get(&item.cve)
            .or_else(|| stale.get(&item.cve))
            .copied()
            .flatten();
    }
    Ok(findings)
}

fn get<T: DeserializeOwned>(web: &dyn Web, urls: &[String]) -> Result<Vec<T>, String> {
    web.get_all(urls)?
        .into_iter()
        .map(|body| {
            let body = body.ok_or("取れなかった")?;
            serde_json::from_slice(&body).map_err(|e| e.to_string())
        })
        .collect()
}

fn fetch_kev(web: &dyn Web) -> Result<Kev, String> {
    #[derive(Deserialize)]
    struct Catalog {
        vulnerabilities: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        #[serde(rename = "cveID")]
        cve: String,
        #[serde(rename = "vendorProject", default)]
        vendor: Option<String>,
        #[serde(default)]
        product: Option<String>,
        #[serde(rename = "dateAdded", default)]
        added: Option<String>,
    }
    let catalogs: Vec<Catalog> = get(web, &[KEV.to_owned()])?;
    let day = format_description!("[year]-[month]-[day]");
    let found: Kev = catalogs
        .into_iter()
        .flat_map(|c| c.vulnerabilities)
        .map(|e| {
            let entry = KevEntry {
                vendor: clean(e.vendor.as_deref().unwrap_or_default(), 100),
                product: clean(e.product.as_deref().unwrap_or_default(), 100),
                added: e.added.and_then(|a| Date::parse(&a, day).ok()),
            };
            (e.cve, entry)
        })
        .collect();
    // 空の一覧を「攻撃に使われているものは無い」と読まない
    if found.is_empty() {
        return Err("一覧が空".into());
    }
    Ok(found)
}

fn fetch_epss(web: &dyn Web, cves: &[&str]) -> Result<Scores, String> {
    #[derive(Deserialize)]
    struct Answer {
        data: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Row {
        cve: String,
        epss: String,
    }
    let urls: Vec<String> = cves
        .chunks(EPSS_CHUNK)
        .map(|c| format!("{EPSS}?limit={EPSS_CHUNK}&cve={}", c.join(",")))
        .collect();
    let answers: Vec<Answer> = get(web, &urls)?;
    let mut scores: Scores = cves.iter().map(|c| ((*c).to_owned(), None)).collect();
    for row in answers.into_iter().flat_map(|a| a.data) {
        let score: f64 = row.epss.parse().map_err(|_| "点数を読めない")?;
        scores.insert(row.cve, Some(score));
    }
    Ok(scores)
}
