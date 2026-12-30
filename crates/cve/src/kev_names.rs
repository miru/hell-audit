//! OSV.dev で照らせない部品 (snap、ディストリビューションが作っていないパッケージ) を、
//! CISA KEV の作った所と製品の名前で探す (`kev_names`)。
//!
//! 名前で探すだけなので、入っている版に当たるかは人が確かめる。

use std::collections::BTreeSet;

use hell_audit_core::text::clean;
use hell_audit_core::{Finding, Severity};
use time::OffsetDateTime;

use crate::Item;
use crate::feeds::{Kev, KevEntry};
use crate::judge::{Policy, list};

/// KEV に載ってからこの日数までは critical (前身の `KEV_NAME_NEW_DAYS`)
const NEW_DAYS: i64 = 7;
/// 載ってからこの日数までは warning で知らせる。それより前のものは、語を決めたときに確かめたものとみなす (前身の `KEV_NAME_KEEP_DAYS`)
const KEEP_DAYS: i64 = 30;

/// 語を決めた部品のうち、このホストにあるもの (`present`) の所見
pub(crate) fn judge(
    kev: &Kev,
    policy: &Policy,
    present: &BTreeSet<&str>,
    items: &[Item],
    now: OffsetDateTime,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (component, words) in &policy.kev_names {
        if !present.contains(component.as_str()) {
            continue;
        }
        let mut hits: Vec<Hit<'_>> = Vec::new();
        for (cve, entry) in kev {
            let text = format!("{} {}", entry.vendor, entry.product).to_lowercase();
            if !words.iter().any(|w| text.contains(w.as_str())) {
                continue;
            }
            // OSV.dev で当たったものは、cve_exploited で知らせている
            if items
                .iter()
                .any(|i| i.component == *component && i.cve == *cve)
            {
                continue;
            }
            // 載った日が読めないものは、古いと言えないので残す
            let age = entry.added.map(|added| (now.date() - added).whole_days());
            if age.is_some_and(|a| a > KEEP_DAYS) {
                continue;
            }
            hits.push(Hit {
                cve,
                entry,
                age,
                acknowledged: policy.acknowledges(component, cve, now),
            });
        }
        if hits.is_empty() {
            continue;
        }
        let open = hits.iter().filter(|h| !h.acknowledged);
        let severity = open.fold(Severity::Info, |severity, hit| severity.max(hit.severity()));
        let critical = hits
            .iter()
            .filter(|h| !h.acknowledged && h.severity() == Severity::Critical);
        let cves = critical.map(|h| clean(h.cve, 60)).collect();
        // 確かめていないもの、新しいものが先
        hits.sort_by_key(|h| (h.acknowledged, h.age.unwrap_or(i64::MIN), h.cve));
        let count = hits.len();
        let shown: Vec<String> = hits.iter().map(Hit::describe).collect();
        let shown = list(shown.iter().map(String::as_str));
        let message = format!(
            "{component} の名前が、CISA KEV に最近載った CVE {count} 件に当たった。名前で探しただけなので、入っている版に当たるかを確かめる: {shown}"
        );
        let mut finding = Finding::new(severity, "cve_kev_name", component, message);
        finding.cves = cves;
        out.push(finding);
    }
    out
}

struct Hit<'a> {
    cve: &'a str,
    entry: &'a KevEntry,
    /// 載ってからの日数
    age: Option<i64>,
    acknowledged: bool,
}

impl Hit<'_> {
    fn severity(&self) -> Severity {
        if self.age.is_some_and(|a| a <= NEW_DAYS) {
            Severity::Critical
        } else {
            Severity::Warning
        }
    }

    fn describe(&self) -> String {
        let name = format!("{} {}", self.entry.vendor, self.entry.product);
        let added = self
            .entry
            .added
            .map_or("載った日は分からない".to_owned(), |d| {
                format!("{d} に載った")
            });
        let checked = if self.acknowledged {
            "、影響がないと確かめた"
        } else {
            ""
        };
        format!("{} ({}、{added}{checked})", self.cve, name.trim())
    }
}
