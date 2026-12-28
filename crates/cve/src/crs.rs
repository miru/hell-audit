//! OWASP CRS の新しい版。ModSecurity の監査ログに書かれた版より新しいリリースを、GitHub で探す。
//!
//! CRS は OS のパッケージでないことが多く、OSV.dev では照らせない。送るのは決まった URL だけ。

use std::collections::BTreeSet;
use std::path::Path;

use hell_audit_core::report::{Outcome, Report};
use hell_audit_core::{Finding, Module, Severity};
use hell_audit_modules::bundled::modsecurity::{self, ModSecurity};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::feeds::{Dated, fresh, source_failed};
use crate::judge::list;
use crate::web::Web;
use crate::{Error, read_json, write_json};

const RELEASES: &str = "https://api.github.com/repos/coreruleset/coreruleset/releases?per_page=20";
/// GitHub の API は、認証しないと 1 つのアドレスから 1 時間に 60 回まで。
/// 何台を照らしても 1 日 1 回にする。CRS のリリースは多くて月に数回で、取り込みも人の手でするので、1 日遅れても困らない
const AGE: Duration = Duration::hours(24);
const NAME: &str = "OWASP CRS";

/// 新しい版のリリース 1 つ
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Release {
    version: [u64; 3],
    /// 本文に GHSA、CVE の番号、`security` のどれかがある
    security: bool,
}

/// ModSecurity の結果がある報告の所見。版を読めなければ `unchecked` に足す
pub(crate) fn check(
    web: &dyn Web,
    cache: &Path,
    report: &Report,
    now: OffsetDateTime,
    unchecked: &mut BTreeSet<String>,
) -> Result<Vec<Finding>, Error> {
    let Some(installed) = installed(report) else {
        return Ok(Vec::new());
    };
    let Some(version) = parse(&installed) else {
        unchecked.insert(format!("{NAME} (版 {installed} を読めない)"));
        return Ok(Vec::new());
    };
    let mut findings = Vec::new();
    let file = cache.join("crs.json");
    let old: Option<Dated<Vec<Release>>> = read_json(&file);
    let releases = match old {
        Some(o) if fresh(o.at, now, AGE) => o.data,
        old => match fetch(web) {
            Ok(data) => {
                write_json(
                    &file,
                    &Dated {
                        at: now,
                        data: &data,
                    },
                )?;
                data
            }
            Err(e) => {
                findings.push(source_failed(NAME, "新しい版があるかの判定", &e));
                old.map(|o| o.data).unwrap_or_default()
            }
        },
    };
    let mut newer: Vec<&Release> = releases.iter().filter(|r| r.version > version).collect();
    if newer.is_empty() {
        return Ok(findings);
    }
    newer.sort_by_key(|r| std::cmp::Reverse(r.version));
    // セキュリティの修正のある版が出ていれば、取り込みを急ぐ
    let severity = if newer.iter().any(|r| r.security) {
        Severity::Warning
    } else {
        Severity::Info
    };
    let shown: Vec<String> = newer
        .iter()
        .map(|r| {
            let [a, b, c] = r.version;
            let note = if r.security {
                " (セキュリティの修正あり)"
            } else {
                ""
            };
            format!("{a}.{b}.{c}{note}")
        })
        .collect();
    let message = format!(
        "{NAME} {installed} より新しい版がある: {}",
        list(shown.iter().map(String::as_str))
    );
    findings.push(Finding::new(severity, "cve_crs_update", NAME, message));
    Ok(findings)
}

/// ModSecurity の監査ログに書かれた CRS の版。結果が無いか、版が違えば `None`
fn installed(report: &Report) -> Option<String> {
    let module = report.modules.get(ModSecurity.manifest().id)?;
    if module.version != ModSecurity.manifest().version {
        return None;
    }
    let Outcome::Ok { facts } = &module.outcome else {
        return None;
    };
    let data: modsecurity::Data = facts.typed().ok()?;
    data.log?.crs
}

/// `4.31.0`。`v4.31.0` も受ける (前身の `CRS_VERSION_RE`)
fn parse(text: &str) -> Option<[u64; 3]> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.');
    let mut number = || {
        let part = parts.next()?;
        let digits =
            !part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| part.parse().ok()).flatten()
    };
    let version = [number()?, number()?, number()?];
    parts.next().is_none().then_some(version)
}

fn fetch(web: &dyn Web) -> Result<Vec<Release>, String> {
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default)]
        tag_name: Option<String>,
        #[serde(default)]
        prerelease: bool,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        body: Option<String>,
    }
    let body = web
        .get_all(&[RELEASES.to_owned()])?
        .into_iter()
        .next()
        .flatten()
        .ok_or("取れなかった")?;
    let raw: Vec<Raw> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    // 空の一覧を「新しい版は無い」と読まない
    if raw.is_empty() {
        return Err("一覧が空".into());
    }
    Ok(raw
        .into_iter()
        .filter(|r| !r.prerelease && !r.draft)
        .filter_map(|r| {
            let version = parse(r.tag_name.as_deref()?)?;
            let security = security(r.body.as_deref().unwrap_or_default());
            Some(Release { version, security })
        })
        .collect())
}

/// 前身と同じく、本文に `GHSA-`、`CVE-<年>-`、`security` (大文字と小文字を区別しない) があるか
fn security(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    body.contains("ghsa-")
        || body.contains("security")
        || body.match_indices("cve-").any(|(at, _)| {
            let rest = body.get(at + 4..).unwrap_or_default().as_bytes();
            rest.len() >= 5
                && rest.iter().take(4).all(u8::is_ascii_digit)
                && rest.get(4) == Some(&b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse("4.31.0"), Some([4, 31, 0]));
        assert_eq!(parse("v4.32.1"), Some([4, 32, 1]));
        for bad in [
            "4.31",
            "4.31.0.1",
            "4.31.0-rc1",
            "v",
            "",
            "4..1",
            "+4.1.1",
            "4.1.9999999999",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn security_notes() {
        for yes in [
            "Fixes GHSA-abcd-efgh-ijkl",
            "fix for cve-2025-12345",
            "## Security fixes",
        ] {
            assert!(security(yes), "{yes}");
        }
        for no in ["New rules for PHP", "CVE-25-1", "cve-2025"] {
            assert!(!security(no), "{no}");
        }
    }
}
