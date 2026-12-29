//! 監査サーバーの側の流れ: 報告と履歴と方針から、所見をまとめて出す。

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use time::{Duration, OffsetDateTime};

use crate::finding::{Finding, Severity};
use crate::module::{CorrelateInput, EvalInput, Facts, ModuleError, ModuleSet};
use crate::policy::Policy;
use crate::report::{ModuleReport, Outcome, Report};

/// 報告の枠 (古さ、欠けたモジュールなど) についての所見に付けるモジュール名
pub const AGENT: &str = "agent";
/// 複数のモジュールを突き合わせた所見のモジュール名。方針でもこの名前を使う
pub const CORRELATE: &str = "correlate";
/// 同じモジュールの同じ所見を、1 台でこの数まで出す
const MAX_SAME: usize = 100;

/// `host` は監査サーバーが知っている名前。報告が名乗った名前は使わない。
/// `history` は同じホストの前の報告で、順番は問わない。
pub fn evaluate(
    modules: &ModuleSet,
    host: &str,
    report: &Report,
    history: &[Report],
    policy: &Policy,
    now: OffsetDateTime,
) -> Vec<Finding> {
    let mut history: Vec<&Report> = history
        .iter()
        .filter(|r| r.generated_at < report.generated_at)
        .collect();
    history.sort_by_key(|r| std::cmp::Reverse(r.generated_at));

    let mut findings: Vec<Finding> = freshness(report, policy.max_age_hours(host), now)
        .into_iter()
        .map(|f| f.assigned(host, AGENT))
        .collect();
    // 監査サーバーが知らないモジュールの結果は判定できない。黙って捨てない
    let unknown: Vec<&str> = report
        .modules
        .keys()
        .map(String::as_str)
        .filter(|id| modules.get(id).is_none())
        .collect();
    if !unknown.is_empty() {
        let shown = unknown
            .iter()
            .take(10)
            .copied()
            .collect::<Vec<_>>()
            .join("、");
        let f = Finding::new(
            Severity::Warning,
            "module_unknown",
            "",
            format!(
                "監査サーバーが知らないモジュールの結果が {} 件ある: {shown}",
                unknown.len()
            ),
        );
        findings.push(f.assigned(host, AGENT));
    }
    let turned_off: BTreeSet<&str> = modules.turned_off(report).collect();
    for module in modules.iter() {
        let id = module.manifest().id;
        let wanted = policy.enabled(host, id);
        let off_here = modules.can_turn_off(id) && wanted == Some(false);
        // 前の報告で使っていたか (AIDE の設定が消えた、設定で切られたなどに気付くため)
        let was_ok = history
            .first()
            .and_then(|r| r.modules.get(id))
            .is_some_and(|m| matches!(m.outcome, Outcome::Ok { .. }));
        if off_here {
            let message = format!("{id} は監査サーバーの方針で切っている");
            let f = Finding::new(Severity::Info, "module_disabled", id, message);
            findings.push(f.assigned(host, AGENT));
            continue;
        }
        let current = report.modules.get(id);
        // コアのモジュールを切ったと書いた報告は信じない (下の module_absent になる)
        if turned_off.contains(id) {
            // サーバーを乗っ取った相手も切れるので、必須のものと、今まで動いていたものは警告にする
            let (severity, code, message) = if wanted == Some(true) {
                let m = format!("方針で使うと決めた {id} を、サーバーの設定で切っている");
                (Severity::Warning, "module_disabled", m)
            } else if was_ok {
                let m = format!("前の報告で使っていた {id} を、サーバーの設定で切った");
                (Severity::Warning, "module_disappeared", m)
            } else {
                let m = format!("{id} はサーバーの設定で切っている");
                (Severity::Info, "module_disabled", m)
            };
            findings.push(Finding::new(severity, code, id, message).assigned(host, AGENT));
            continue;
        }
        let Some(current) = current else {
            let f = Finding::new(
                Severity::Warning,
                "module_absent",
                id,
                format!("報告に {id} の結果が無い"),
            );
            findings.push(f.assigned(host, AGENT));
            continue;
        };
        findings.extend(
            frame(id, current)
                .into_iter()
                .map(|f| f.assigned(host, AGENT)),
        );
        if let (true, Outcome::Skipped { reason }) = (was_ok, &current.outcome) {
            let f = Finding::new(
                Severity::Warning,
                "module_disappeared",
                id,
                format!("前の報告で使っていた {id} を、使わなくなった: {reason}"),
            );
            findings.push(f.assigned(host, AGENT));
        }
        let Outcome::Ok { facts } = &current.outcome else {
            continue;
        };
        let past: Vec<&Facts> = history
            .iter()
            .filter_map(|r| r.modules.get(id))
            .filter(|m| m.version == current.version)
            .filter_map(|m| match &m.outcome {
                Outcome::Ok { facts } => Some(facts),
                _ => None,
            })
            .collect();
        let result = if current.version == module.manifest().version {
            guarded(|| {
                module.evaluate(&EvalInput {
                    facts,
                    history: &past,
                    policy: &policy.module(host, id),
                    now,
                })
            })
        } else {
            Err(format!(
                "モジュールの版が違う (報告 {}、監査サーバー {})",
                current.version,
                module.manifest().version
            ))
        };
        match result {
            Ok(list) => findings.extend(list.into_iter().map(|f| f.assigned(host, id))),
            // 判定できないことを「問題なし」に見せない
            Err(e) => findings.push(
                Finding::new(
                    Severity::Warning,
                    "evaluation_failed",
                    id,
                    format!("{id} を判定できない: {e}"),
                )
                .assigned(host, AGENT),
            ),
        }
    }
    let policy_value = policy.module(host, CORRELATE);
    let input = CorrelateInput {
        report,
        history: &history,
        policy: &policy_value,
        now,
        modules,
    };
    for correlation in modules.correlations() {
        match guarded(|| correlation.evaluate(&input)) {
            Ok(list) => findings.extend(list.into_iter().map(|f| f.assigned(host, CORRELATE))),
            Err(e) => findings.push(
                Finding::new(
                    Severity::Warning,
                    "evaluation_failed",
                    CORRELATE,
                    format!("{CORRELATE} を判定できない: {e}"),
                )
                .assigned(host, AGENT),
            ),
        }
    }
    policy.acknowledge(host, &mut findings, now);
    findings.sort_by(|a, b| {
        (b.severity, &a.module, &a.code, &a.subject)
            .cmp(&(a.severity, &b.module, &b.code, &b.subject))
    });
    limit(host, findings)
}

/// 判定する。報告は乗っ取られたサーバーからも来るので、判定の中の不具合を突かれても、
/// 残りのモジュールとほかのサーバーの監査を続ける
fn guarded(
    evaluate: impl FnOnce() -> Result<Vec<Finding>, ModuleError>,
) -> Result<Vec<Finding>, String> {
    match catch_unwind(AssertUnwindSafe(evaluate)) {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err("モジュールの内部エラー".into()),
    }
}

/// 1 台が大量の所見を出して、ほかのサーバーの結果を埋もれさせるのを防ぐ。
/// 重い順に並んだものを受け取り、省いたことは所見に残す
fn limit(host: &str, findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut omitted: BTreeMap<String, (Severity, usize)> = BTreeMap::new();
    let mut kept = Vec::new();
    for f in findings {
        let n = seen.entry((f.module.clone(), f.code.clone())).or_default();
        *n += 1;
        if *n <= MAX_SAME {
            kept.push(f);
        } else {
            // 重い順なので、最初に省いたものがいちばん重い
            omitted
                .entry(format!("{}/{}", f.module, f.code))
                .or_insert((f.severity, 0))
                .1 += 1;
        }
    }
    kept.extend(omitted.into_iter().map(|(what, (severity, n))| {
        let message = format!("{what} が多すぎるので、{n} 件を省いた");
        Finding::new(severity, "findings_omitted", what, message).assigned(host, AGENT)
    }));
    kept
}

fn freshness(report: &Report, max_age_hours: u32, now: OffsetDateTime) -> Option<Finding> {
    let age = now - report.generated_at;
    if age > Duration::hours(i64::from(max_age_hours)) {
        return Some(Finding::new(
            Severity::Warning,
            "report_stale",
            "",
            format!(
                "最後の報告が {} 時間前 (上限 {max_age_hours} 時間)",
                age.whole_hours()
            ),
        ));
    }
    // 先の時刻の報告を許すと、止まった収集を新しく見せられる
    (age < Duration::minutes(-10)).then(|| {
        Finding::new(
            Severity::Warning,
            "report_from_future",
            "",
            format!("報告の時刻が {} 分先になっている", -age.whole_minutes()),
        )
    })
}

fn frame(id: &str, module: &ModuleReport) -> Vec<Finding> {
    let mut out = Vec::new();
    match &module.outcome {
        Outcome::Ok { .. } => {}
        Outcome::Skipped { reason } => out.push(Finding::new(
            Severity::Info,
            "module_skipped",
            id,
            format!("{id} は使っていない: {reason}"),
        )),
        Outcome::Failed { reason } => out.push(Finding::new(
            Severity::Warning,
            "module_failed",
            id,
            format!("{id} の収集に失敗した: {reason}"),
        )),
    }
    out.extend(module.errors.iter().map(|e| {
        Finding::new(
            Severity::Warning,
            "collection_error",
            format!("{id}/{}", e.what),
            format!("{id}: {}: {}", e.what, e.error),
        )
    }));
    out
}
