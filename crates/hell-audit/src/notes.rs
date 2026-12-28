//! AI の見立て。AI (Claude の定期タスク) が書いた JSON を確かめて、レポートに入れる。
//!
//! AI は所見の重大度を変えたり、所見を消したりできない。書けるのは、根拠の所見の id を
//! 添えた意見だけ。形が違うもの、今の所見に無い id を挙げたものは捨てる。
//! AI の文は、ログや報告の中の文 (攻撃者が書ける) を読んで書かれるので、外から来た文として扱う。

use std::collections::BTreeMap;

use hell_audit_core::Finding;
use hell_audit_core::text::clean;
use serde::Deserialize;
use serde_json::Value;
use time::{Date, Duration, OffsetDateTime};

/// 見立ての形の版
pub const SCHEMA: u32 = 1;
/// 読むファイルの大きさの上限 (バイト)
pub const MAX_BYTES: usize = 256 * 1024;
/// これより古い見立ては使わない。1 日 1 回の監査で、1 回抜けても次の監査までは残る
const MAX_AGE: Duration = Duration::hours(36);
const MAX_ITEMS: usize = 50;
const MAX_IDS: usize = 20;
/// 1 つの文の段落の上限
const MAX_PARAGRAPHS: usize = 30;
/// 申し送りと、前回の申し送りの確認結果の上限
const MAX_HANDOVER: usize = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: u32,
    #[serde(with = "time::serde::rfc3339")]
    written_at: OffsetDateTime,
    summary: String,
    /// AI の全体の判断。無くてもよい (前の形の見立て)
    #[serde(default)]
    verdict: Option<Verdict>,
    items: Vec<Value>,
    /// 次の回に確かめること
    #[serde(default)]
    handover: Vec<Value>,
    /// 前回の申し送りを確かめた結果
    #[serde(default)]
    handover_results: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHandover {
    since: String,
    title: String,
    check: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResult {
    title: String,
    status: Followed,
    result: String,
}

/// 次の回に確かめること。所見が消えた後も見続けることがあるので、所見の id は要らない
#[derive(Debug, Clone, PartialEq)]
pub struct Handover {
    /// 最初に申し送った日
    pub since: Date,
    pub title: String,
    pub check: String,
}

/// 前回の申し送りを確かめた結果
#[derive(Debug, Clone, PartialEq)]
pub struct FollowUp {
    pub title: String,
    pub status: Followed,
    pub result: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Followed {
    /// 確かめて済んだ
    Resolved,
    /// 次の回も見る (申し送りにも残す)
    Carried,
    /// 悪くなった
    Worse,
}

impl Followed {
    pub fn label(self) -> &'static str {
        match self {
            Followed::Resolved => "🟢 済み",
            Followed::Carried => "🟡 引き続き見る",
            Followed::Worse => "🔴 悪くなった",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    findings: Vec<String>,
    priority: Priority,
    title: String,
    opinion: String,
    #[serde(default)]
    recommendation: String,
    /// 起きたことの原因
    #[serde(default)]
    cause: String,
    /// 原因が安全か
    #[serde(default)]
    safety: Option<Safety>,
    /// 安全と言い切れないときに、追加で確かめること
    #[serde(default)]
    check: String,
}

/// AI の全体の判断。所見の重大度とは別に、AI が見立てとして書く
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Safe,
    Warning,
    Critical,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Safe => "🟢 安全",
            Verdict::Warning => "🟡 問題あり",
            Verdict::Critical => "🔴 重大な問題",
        }
    }
}

/// 起きたことの原因が安全か
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Safety {
    Safe,
    Check,
    Danger,
}

impl Safety {
    pub fn label(self) -> &'static str {
        match self {
            Safety::Safe => "🟢 安全",
            Safety::Check => "🟡 要確認",
            Safety::Danger => "🔴 危険",
        }
    }
}

/// 見る順番。所見の重大度とは別のもの
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    High,
    Medium,
    Low,
}

impl Priority {
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::High => "高",
            Priority::Medium => "中",
            Priority::Low => "低",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// 根拠の所見。どれも今の所見にある
    pub findings: Vec<Finding>,
    pub priority: Priority,
    pub title: String,
    pub opinion: String,
    pub recommendation: String,
    pub cause: String,
    pub safety: Option<Safety>,
    pub check: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Notes {
    pub written_at: OffsetDateTime,
    pub summary: String,
    pub verdict: Option<Verdict>,
    /// 見る順に並べたもの
    pub items: Vec<Item>,
    /// 捨てた意見の数と、最初の理由
    pub dropped: usize,
    pub first_drop: Option<String>,
    pub handover: Vec<Handover>,
    pub results: Vec<FollowUp>,
    /// 捨てた申し送りと確認結果の数と、最初の理由
    pub handover_dropped: usize,
    pub first_handover_drop: Option<String>,
}

/// 見立てを読めたか。読めなくてもレポートは作る (AI が止まっていても監査は動く)
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Used(Notes),
    Rejected(String),
}

pub fn read(data: &[u8], findings: &[Finding], now: OffsetDateTime) -> Outcome {
    match parse(data, findings, now) {
        Ok(notes) => Outcome::Used(notes),
        Err(reason) => Outcome::Rejected(clean(&reason, 300)),
    }
}

fn parse(data: &[u8], findings: &[Finding], now: OffsetDateTime) -> Result<Notes, String> {
    if data.len() > MAX_BYTES {
        return Err(format!("{MAX_BYTES} バイトより大きい"));
    }
    let raw: Raw = serde_json::from_slice(data).map_err(|e| format!("形が違う: {e}"))?;
    if raw.schema != SCHEMA {
        return Err(format!("版 {} は読めない", raw.schema));
    }
    if raw.written_at > now + Duration::minutes(10) {
        return Err("書いた時刻が先の時刻".into());
    }
    if now - raw.written_at > MAX_AGE {
        return Err(format!(
            "{} 時間前に書いたもので古い",
            (now - raw.written_at).whole_hours()
        ));
    }
    if raw.items.len() > MAX_ITEMS {
        return Err(format!("意見が {MAX_ITEMS} 件より多い"));
    }
    if raw.handover.len() > MAX_HANDOVER || raw.handover_results.len() > MAX_HANDOVER {
        return Err(format!("申し送りか確認結果が {MAX_HANDOVER} 件より多い"));
    }
    let (mut handover_dropped, mut first_handover_drop) = (0, None);
    let mut drop = |what: &str, i: usize, reason: String| {
        handover_dropped += 1;
        first_handover_drop.get_or_insert_with(|| format!("{what} {} 件目: {reason}", i + 1));
    };
    let mut handover = Vec::new();
    for (i, value) in raw.handover.into_iter().enumerate() {
        match handover_item(value) {
            Ok(h) => handover.push(h),
            Err(reason) => drop("申し送り", i, reason),
        }
    }
    let mut results = Vec::new();
    for (i, value) in raw.handover_results.into_iter().enumerate() {
        match result_item(value) {
            Ok(r) => results.push(r),
            Err(reason) => drop("確認結果", i, reason),
        }
    }
    let by_id: BTreeMap<&str, &Finding> = findings.iter().map(|f| (f.id.as_str(), f)).collect();
    let (mut items, mut dropped, mut first_drop) = (Vec::new(), 0, None);
    for (i, value) in raw.items.into_iter().enumerate() {
        match item(value, &by_id) {
            Ok(item) => items.push(item),
            Err(reason) => {
                dropped += 1;
                first_drop.get_or_insert_with(|| format!("{} 件目: {reason}", i + 1));
            }
        }
    }
    items.sort_by_key(|i| i.priority);
    Ok(Notes {
        written_at: raw.written_at,
        summary: paragraphs(&raw.summary, 2000),
        verdict: raw.verdict,
        items,
        dropped,
        first_drop: first_drop.map(|r| clean(&r, 300)),
        handover,
        results,
        handover_dropped,
        first_handover_drop: first_handover_drop.map(|r| clean(&r, 300)),
    })
}

fn handover_item(value: Value) -> Result<Handover, String> {
    let raw: RawHandover = serde_json::from_value(value).map_err(|e| format!("形が違う: {e}"))?;
    let format = time::macros::format_description!("[year]-[month]-[day]");
    let since = Date::parse(&raw.since, format)
        .map_err(|_| format!("形が違う: 日付 {}", clean(&raw.since, 20)))?;
    let (title, check) = (clean(&raw.title, 200), clean(&raw.check, 300));
    if title.is_empty() || check.is_empty() {
        return Err("題か確かめることが空".into());
    }
    Ok(Handover {
        since,
        title,
        check,
    })
}

fn result_item(value: Value) -> Result<FollowUp, String> {
    let raw: RawResult = serde_json::from_value(value).map_err(|e| format!("形が違う: {e}"))?;
    let (title, result) = (clean(&raw.title, 200), clean(&raw.result, 300));
    if title.is_empty() || result.is_empty() {
        return Err("題か結果が空".into());
    }
    Ok(FollowUp {
        title,
        status: raw.status,
        result,
    })
}

fn item(value: Value, by_id: &BTreeMap<&str, &Finding>) -> Result<Item, String> {
    let raw: RawItem = serde_json::from_value(value).map_err(|e| format!("形が違う: {e}"))?;
    if raw.findings.is_empty() || raw.findings.len() > MAX_IDS {
        return Err(format!("根拠の所見は 1〜{MAX_IDS} 個"));
    }
    let mut findings = Vec::new();
    for id in &raw.findings {
        let found = by_id
            .get(id.as_str())
            .ok_or_else(|| format!("今の所見に無い id: {}", clean(id, 40)))?;
        if !findings.iter().any(|f: &Finding| f.id == found.id) {
            findings.push((*found).clone());
        }
    }
    let title = clean(&raw.title, 200);
    let opinion = paragraphs(&raw.opinion, 2000);
    if title.is_empty() || opinion.is_empty() {
        return Err("題か意見が空".into());
    }
    Ok(Item {
        findings,
        priority: raw.priority,
        title,
        opinion,
        recommendation: paragraphs(&raw.recommendation, 2000),
        cause: clean(&raw.cause, 300),
        safety: raw.safety,
        check: clean(&raw.check, 300),
    })
}

/// 改行で分けた段落を残して整える。段落は 1 行ずつ `clean` にかけ (見えない文字や制御文字を除き)、
/// 空の段落は捨てる。文字数の上限は全体にかける。段落の区切りは `\n` 1 つにそろえる
fn paragraphs(raw: &str, max: usize) -> String {
    let capped: String = raw.chars().take(max).collect();
    capped
        .split('\n')
        .map(|line| clean(line, max))
        .filter(|line| !line.is_empty())
        .take(MAX_PARAGRAPHS)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use hell_audit_core::Severity;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-17 06:00 UTC);

    fn findings() -> Vec<Finding> {
        vec![
            Finding::new(Severity::Warning, "disk_high", "/", "85%").assigned("web1", "host"),
            Finding::new(Severity::Critical, "cve_exploited", "nginx", "x").assigned("web1", "cve"),
        ]
    }

    fn notes(items: Value) -> Vec<u8> {
        serde_json::json!({
            "schema": 1, "written_at": "2026-12-17T05:00:00Z",
            "summary": "全体\nとして\n\n \t\n続き\u{202e}", "verdict": "warning", "items": items,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn keeps_only_opinions_about_findings_that_exist() {
        let f = findings();
        let data = notes(serde_json::json!([
            {"findings": [f[0].id], "priority": "low", "title": "ディスク\n容量", "opinion": "増えている"},
            {"findings": [f[1].id, f[1].id], "priority": "high", "title": "nginx", "opinion": "更新する",
             "recommendation": "apt", "cause": "古い版\nのまま", "safety": "danger", "check": "版を見る"},
            {"findings": [f[0].id], "priority": "high", "title": "x", "opinion": "y", "safety": "unknown"},
            {"findings": ["0000000000000000"], "priority": "high", "title": "x", "opinion": "y"},
            {"findings": [f[0].id], "priority": "high", "title": "x", "opinion": "y", "severity": "info"},
            {"findings": [], "priority": "high", "title": "x", "opinion": "y"},
        ]));
        let Outcome::Used(n) = read(&data, &f, NOW) else {
            panic!("読めない")
        };
        // 改行は段落として残し、空の行と見えない文字は除く
        assert_eq!(n.summary, "全体\nとして\n続き");
        assert_eq!(n.items.len(), 2);
        assert_eq!(n.items[0].title, "nginx");
        assert_eq!(n.items[0].findings, vec![f[1].clone()]);
        // 原因と追加で確かめることは 1 行。判断は決めた 3 つだけ
        assert_eq!(n.items[0].cause, "古い版 のまま");
        assert_eq!(n.items[0].safety, Some(Safety::Danger));
        assert_eq!(n.items[0].check, "版を見る");
        assert_eq!(n.items[1].safety, None);
        assert_eq!(n.verdict, Some(Verdict::Warning));
        // 題は 1 行のまま
        assert_eq!(n.items[1].title, "ディスク 容量");
        assert_eq!(n.dropped, 4);
        assert!(n.first_drop.unwrap().starts_with("3 件目: 形が違う"));
    }

    #[test]
    fn reads_handover_and_what_became_of_the_last_one() {
        let f = findings();
        let data = serde_json::json!({
            "schema": 1, "written_at": "2026-12-17T05:00:00Z", "summary": "", "items": [],
            "handover": [
                {"since": "2026-12-16", "title": "aide の\n基準", "check": "aide --check を見る\u{202e}"},
                {"since": "16-12-2026", "title": "x", "check": "y"},
                {"since": "2026-12-16", "title": "", "check": "y"},
                {"since": "2026-12-16", "title": "x", "check": "y", "severity": "info"},
            ],
            "handover_results": [
                {"title": "webscan の除外", "status": "resolved", "result": "遮断は\n無かった"},
                {"title": "x", "status": "done", "result": "y"},
            ],
        })
        .to_string()
        .into_bytes();
        let Outcome::Used(n) = read(&data, &f, NOW) else {
            panic!("読めない")
        };
        // 申し送りは所見の id が要らない。どの欄も 1 行
        assert_eq!(n.handover.len(), 1);
        assert_eq!(n.handover[0].since, time::macros::date!(2026 - 12 - 16));
        assert_eq!(n.handover[0].title, "aide の 基準");
        assert_eq!(n.handover[0].check, "aide --check を見る");
        assert_eq!(n.results.len(), 1);
        assert_eq!(n.results[0].status, Followed::Resolved);
        assert_eq!(n.results[0].result, "遮断は 無かった");
        // 形の違う申し送りと結果は、意見とは別に数える
        assert_eq!(n.dropped, 0);
        assert_eq!(n.handover_dropped, 4);
        assert!(
            n.first_handover_drop
                .unwrap()
                .starts_with("申し送り 2 件目: 形が違う")
        );
    }

    #[test]
    fn rejects_the_whole_file_when_it_is_not_what_was_asked() {
        let f = findings();
        let check = |data: &[u8], reason: &str| match read(data, &f, NOW) {
            Outcome::Rejected(r) => assert!(r.contains(reason), "{r}"),
            Outcome::Used(_) => panic!("{reason}"),
        };
        check(b"{", "形が違う");
        let old = serde_json::json!({"schema": 1, "written_at": "2026-12-15T05:00:00Z",
            "summary": "", "items": []});
        check(old.to_string().as_bytes(), "古い");
        let future = serde_json::json!({"schema": 1, "written_at": "2026-12-18T05:00:00Z",
            "summary": "", "items": []});
        check(future.to_string().as_bytes(), "先の時刻");
        let extra = serde_json::json!({"schema": 1, "written_at": "2026-12-17T05:00:00Z",
            "summary": "", "items": [], "severity_override": {}});
        check(extra.to_string().as_bytes(), "形が違う");
        check(&vec![b' '; MAX_BYTES + 1], "大きい");
        let verdict = serde_json::json!({"schema": 1, "written_at": "2026-12-17T05:00:00Z",
            "summary": "", "verdict": "fine", "items": []});
        check(verdict.to_string().as_bytes(), "形が違う");
    }
}
