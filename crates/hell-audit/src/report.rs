//! 何台分かの報告を 1 つにまとめた Markdown のレポート。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use hell_audit_core::policy::Policy;
use hell_audit_core::report::{Outcome, Report};
use hell_audit_core::text::clean;
use hell_audit_core::{Acknowledgement, Finding, Severity, audit};
use hell_audit_modules::builtin;

use crate::notes;
use time::OffsetDateTime;
use time::macros::format_description;

/// 比べるために使う報告の数。1 日 1 回集めていれば 7 日分の推移になる
pub(crate) const HISTORY: usize = 7;
/// 推移を出す数値。`モジュール/数値` と見出し
pub(crate) const TRENDS: [(&str, &str, &str); 7] = [
    ("host", "root_disk_pct", "/ の使用率 (%)"),
    ("updates", "security_updates", "セキュリティ更新"),
    ("lynis", "hardening_index", "lynis の点数"),
    ("logins", "ssh_failed", "SSH の失敗"),
    ("blocks", "blocked_packets", "止めた通信"),
    ("nginx", "probe_requests", "弱い所を探すリクエスト"),
    ("integrity", "modified_package_files", "改ざんの疑い"),
];

pub struct Host {
    pub name: String,
    /// いちばん新しいものが先。事実 (`data`) は捨て、数値だけを残している
    pub reports: Vec<Report>,
    pub findings: Vec<Finding>,
    /// 前の報告の所見の id。比べる報告が無ければ `None`
    pub(crate) before: Option<BTreeSet<String>>,
    pub resolved: Vec<Finding>,
    pub cve_at: Option<OffsetDateTime>,
    /// 短い間隔の流れ (`cve --watch`) が、最後に CVE を照らした時刻
    pub cve_watched_at: Option<OffsetDateTime>,
    /// 報告ごとの所見の数。`reports` と同じ順。CVE の照合の所見は入らない
    pub counts: Vec<Counts>,
}

/// 1 つの報告を、それが届いたときに判定した所見の数
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub at: OffsetDateTime,
    pub warning: usize,
    pub critical: usize,
}

/// 前の報告と比べた所見の変化
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    New,
    Continuing,
}

impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Change::New => "new",
            Change::Continuing => "continuing",
        }
    }
}

impl Host {
    /// 前の報告と比べられないもの (初めての報告、CVE の照合、読めない報告) は `None`
    pub fn change(&self, f: &Finding) -> Option<Change> {
        // 照合の結果は 1 回分しか残していない。前に読めなかったかどうかは分からない
        if f.module == hell_audit_cve::ID || f.code == "report_unreadable" {
            return None;
        }
        let before = self.before.as_ref()?;
        Some(if before.contains(&f.id) {
            Change::Continuing
        } else {
            Change::New
        })
    }

    pub fn state(&self) -> Option<Severity> {
        worst(&self.findings).filter(|s| *s >= Severity::Warning)
    }
}

pub fn load(
    dir: &Path,
    cve_cache: Option<&Path>,
    policy: &Policy,
    now: OffsetDateTime,
) -> Result<Vec<Host>> {
    // 方針に書いたサーバーは、一度も報告が届いていなくても出す
    let mut dirs: BTreeMap<String, Option<PathBuf>> = policy
        .hosts
        .keys()
        .map(|name| (name.clone(), None))
        .collect();
    let entries = std::fs::read_dir(dir).with_context(|| dir.display().to_string())?;
    for entry in entries {
        let entry = entry?;
        // リンクの先も見る (毎日の流れの CVE の照合も、リンクをたどってホストを選ぶ)。
        // 黙って飛ばすと、照らしたのにレポートに出ないホストになる
        if !std::fs::metadata(entry.path()).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let name = crate::host_name(&name)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("フォルダの名前 {name}"))?;
        dirs.insert(name, Some(entry.path()));
    }
    let mut hosts = dirs
        .into_iter()
        .map(|(name, dir)| load_host(name, dir.as_deref(), cve_cache, policy, now))
        .collect::<Result<Vec<_>>>()?;
    // 空のフォルダを「どのサーバーにも問題なし」と見せない
    ensure!(
        !hosts.is_empty(),
        "{}: ホストのフォルダが無い",
        dir.display()
    );
    hosts.sort_by(|a, b| (worst(&b.findings), &a.name).cmp(&(worst(&a.findings), &b.name)));
    Ok(hosts)
}

fn load_host(
    name: String,
    dir: Option<&Path>,
    cve_cache: Option<&Path>,
    policy: &Policy,
    now: OffsetDateTime,
) -> Result<Host> {
    let (mut reports, unreadable) = match dir {
        // 一部のモジュールだけの報告を全体の報告と取り違えると、ほかのモジュールが消えたように見える
        Some(dir) => read_reports(dir, |r| !r.partial)?,
        None => Default::default(),
    };
    let modules = builtin();
    for report in &mut reports {
        policy.turn_off(&name, &modules, report);
    }
    let off: BTreeSet<String> = reports
        .first()
        .map(|r| modules.turned_off(r).map(str::to_owned).collect())
        .unwrap_or_default();
    let judge = |at: usize, now: OffsetDateTime| {
        let (current, past) = reports.get(at..)?.split_first()?;
        Some(audit::evaluate(&modules, &name, current, past, policy, now))
    };
    // ここで足す所見にも、方針の承認を効かせる (evaluate の所見には、もう効いている)
    let own = |f: Finding| {
        let mut f = [f.assigned(&name, audit::AGENT)];
        policy.acknowledge(&name, &mut f, now);
        f
    };
    let mut findings = judge(0, now).unwrap_or_else(|| {
        own(Finding::new(
            Severity::Warning,
            "report_missing",
            "",
            "報告が 1 つも無い",
        ))
        .into()
    });
    if let Some((path, error)) = unreadable.first() {
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let message = format!(
            "読めない報告が {} 件ある: {file}: {error}",
            unreadable.len()
        );
        let f = Finding::new(Severity::Warning, "report_unreadable", "", message);
        findings.extend(own(f));
    }
    // 前の報告が届いたときに判定したのと同じ結果にする
    let previous = reports.get(1).and_then(|r| judge(1, r.generated_at));
    let ids = |list: &[Finding]| list.iter().map(|f| f.id.clone()).collect::<BTreeSet<_>>();
    let current = ids(&findings);
    let before = previous.as_deref().map(ids);
    let counts = (0..reports.len())
        .filter_map(|at| {
            let found = judge(at, reports.get(at)?.generated_at)?;
            Some(Counts {
                at: reports.get(at)?.generated_at,
                warning: count(&found, Severity::Warning),
                critical: count(&found, Severity::Critical),
            })
        })
        .collect();
    let resolved = previous
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.severity >= Severity::Warning && !current.contains(&f.id))
        // 切ったモジュールの問題は、直ったのではなく、見なくなっただけ
        .filter(|f| !off.contains(&f.module))
        .collect();

    let (mut cve_at, mut cve_watched_at) = (None, None);
    if let Some(cache) = cve_cache {
        let ages = hell_audit_cve::Policy::ages(&policy.module(&name, hell_audit_cve::ID));
        let mut problems = Vec::new();
        match hell_audit_cve::last(cache, &name) {
            // 1 台の壊れた控えで、ほかのサーバーのレポートを止めない
            Err(e) => problems.push(("cve_state_unreadable", format!("CVE の照合の控え: {e}"))),
            Ok(last) => {
                match last.checked {
                    None => {
                        let message = "CVE をまだ照らしていない".to_owned();
                        problems.push(("cve_check_missing", message));
                    }
                    Some(checked) => {
                        cve_at = Some(checked.at);
                        findings.extend(checked.findings);
                        let age = now - checked.at;
                        if age > ages.check {
                            let message =
                                format!("最後の CVE の照合が {} 時間前", age.whole_hours());
                            problems.push(("cve_check_stale", message));
                        }
                    }
                }
                cve_watched_at = last.watched;
                // 毎日の照合が cve_check_stale を隠すので、短い間隔の流れは別に見る
                let what = "短い間隔の CVE の照合 (cve --watch)";
                let stale = match (ages.watch, last.watched) {
                    (None, _) => None,
                    (Some(_), None) => Some(format!("{what} が、まだ 1 度も動いていない")),
                    (Some(max), Some(at)) => (now - at > max).then(|| {
                        let hours = (now - at).whole_hours();
                        format!("{what} の最後が {hours} 時間前。止まっているかもしれない")
                    }),
                };
                problems.extend(stale.map(|message| ("cve_watch_stale", message)));
            }
        }
        for (code, message) in problems {
            let f = Finding::new(Severity::Warning, code, "", message);
            findings.push(f.assigned(&name, hell_audit_cve::ID));
        }
    }
    findings.sort_by(|a, b| {
        (b.severity, &a.module, &a.code, &a.subject)
            .cmp(&(a.severity, &b.module, &b.code, &b.subject))
    });
    // この先で使うのは数値だけ。何台分もの事実をメモリに溜めない
    for module in reports.iter_mut().flat_map(|r| r.modules.values_mut()) {
        if let Outcome::Ok { facts } = &mut module.outcome {
            facts.data = Default::default();
        }
    }
    Ok(Host {
        name,
        reports,
        findings,
        before,
        resolved,
        cve_at,
        cve_watched_at,
        counts,
    })
}

/// フォルダの中で `generated_at` がいちばん新しい報告。ファイルの名前の順ではなく、
/// レポートが判定するのと同じものを選ぶ
pub fn newest(dir: &Path) -> Result<Report> {
    let (reports, unreadable) = read_reports(dir, |r| !r.partial)?;
    first(dir, reports, &unreadable)
}

/// パッケージだけの報告のフォルダの中で、いちばん新しいもの。まだ 1 つも無ければ `None`
pub fn newest_packages(dir: &Path) -> Result<Option<Report>> {
    let (reports, unreadable) = read_reports(dir, |_| true)?;
    if reports.is_empty() && unreadable.is_empty() {
        return Ok(None);
    }
    first(dir, reports, &unreadable).map(Some)
}

fn first(dir: &Path, reports: Vec<Report>, unreadable: &Unreadable) -> Result<Report> {
    reports.into_iter().next().with_context(|| {
        let first = unreadable
            .first()
            .map(|(p, e)| format!(" ({}: {e})", p.display()));
        format!(
            "{}: 読める報告が無い{}",
            dir.display(),
            first.unwrap_or_default()
        )
    })
}

type Unreadable = Vec<(PathBuf, String)>;

/// 新しい順の報告と、読めなかったもの。報告はサーバーが書くので、1 台の壊れた報告で
/// ほかのサーバーの監査を止めない。`wanted` でないものは、無いものとして扱う
fn read_reports(dir: &Path, wanted: fn(&Report) -> bool) -> Result<(Vec<Report>, Unreadable)> {
    let (mut reports, mut unreadable) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        match crate::read_report(&path) {
            Ok(report) if wanted(&report) => reports.push(report),
            Ok(_) => {}
            Err(e) => unreadable.push((path, format!("{:#}", e.root_cause()))),
        }
        // 使わない古い報告を、メモリに溜めない
        reports.sort_by_key(|r: &Report| std::cmp::Reverse(r.generated_at));
        reports.truncate(HISTORY + 1);
    }
    unreadable.sort();
    Ok((reports, unreadable))
}

fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity).max()
}

pub(crate) fn count(findings: &[Finding], severity: Severity) -> usize {
    findings.iter().filter(|f| f.severity == severity).count()
}

/// 方針で承認した問題。info に下げてある
pub(crate) fn acknowledged(
    findings: &[Finding],
) -> impl Iterator<Item = (&Finding, &Acknowledgement)> {
    findings
        .iter()
        .filter_map(|f| Some((f, f.acknowledged.as_ref()?)))
}

fn state(findings: &[Finding]) -> &'static str {
    match worst(findings) {
        Some(Severity::Critical) => "🔴 問題",
        Some(Severity::Warning) => "🟡 注意",
        _ => "🟢 正常",
    }
}

/// 報告の中の文は攻撃者が書けるので、Markdown や HTML として働かせない
pub(crate) fn text(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '#' | '~' | '!' => {
                out.push('\\');
                out.push(c);
            }
            '@' => out.push_str("&#64;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    // 文の中の URL を、自動でリンクにさせない
    out.replace("://", "&#58;//").replace("www.", "www&#46;")
}

pub(crate) fn when(at: OffsetDateTime) -> String {
    at.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[year]-[month]-[day] [hour]:[minute]"))
        .unwrap_or_default()
}

/// レポートに足すもの
#[derive(Default)]
pub struct Extras<'a> {
    /// AI の見立て
    pub notes: Option<&'a notes::Outcome>,
    /// ダッシュボードの図のファイル名 (レポートと同じフォルダに置く)
    pub dashboard: Option<&'a str>,
}

pub fn markdown(hosts: &[Host], now: OffsetDateTime, extras: &Extras) -> String {
    let mut out = String::new();
    // String への書き込みは失敗しない
    let _ = write(&mut out, hosts, now, extras);
    out
}

fn write(
    out: &mut String,
    hosts: &[Host],
    now: OffsetDateTime,
    extras: &Extras,
) -> std::fmt::Result {
    let all = |severity| -> usize { hosts.iter().map(|h| count(&h.findings, severity)).sum() };
    let (critical, warning) = (all(Severity::Critical), all(Severity::Warning));
    writeln!(out, "# サーバー監査レポート\n")?;
    writeln!(
        out,
        "{} 台を監査し、critical が {critical} 件、warning が {warning} 件ありました{}。時刻は UTC で、このレポートは {} に作りました。\n",
        hosts.len(),
        match hosts
            .iter()
            .map(|h| acknowledged(&h.findings).count())
            .sum()
        {
            0usize => String::new(),
            n => format!(" (ほかに、承認済みの問題が {n} 件)"),
        },
        when(now)
    )?;
    writeln!(
        out,
        "| ホスト | 状態 | critical | warning | OS | 最後の報告 | CVE の照合 |\n| --- | --- | --- | --- | --- | --- | --- |"
    )?;
    for h in hosts {
        let latest = h.reports.first();
        writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} |",
            text(&h.name),
            state(&h.findings),
            count(&h.findings, Severity::Critical),
            count(&h.findings, Severity::Warning),
            text(&latest.map_or(String::new(), |r| clean(&r.os.pretty_name, 100))),
            latest.map_or("なし".into(), |r| when(r.generated_at)),
            h.cve_at.map_or("なし".into(), when),
        )?;
    }
    if let Some(file) = extras.dashboard {
        writeln!(out, "\n![報告ごとの所見の数と数値の推移]({})", text(file))?;
    }
    if let Some(outcome) = extras.notes {
        let all_findings: Vec<Finding> = hosts.iter().flat_map(|h| h.findings.clone()).collect();
        ai_notes(out, outcome, (state(&all_findings), critical, warning))?;
    }
    shared(out, hosts)?;
    for h in hosts {
        section(out, h)?;
    }
    Ok(())
}

fn ai_notes(
    out: &mut String,
    outcome: &notes::Outcome,
    rules: (&str, usize, usize),
) -> std::fmt::Result {
    writeln!(out, "\n## AI の見立て\n")?;
    let n = match outcome {
        notes::Outcome::Rejected(reason) => {
            return writeln!(out, "AI の見立ては使わなかった: {}", text(reason));
        }
        notes::Outcome::Used(n) => n,
    };
    writeln!(
        out,
        "{} に AI が書いた意見です。所見の重大度と一覧は、決まった規則で判定したもので、AI は変えていません。根拠の所見があることだけを確かめています。\n",
        when(n.written_at)
    )?;
    let (state, critical, warning) = rules;
    if n.verdict.is_some() || !n.summary.is_empty() {
        match n.verdict {
            Some(v) => writeln!(out, "### 結論: {}\n", v.label())?,
            None => writeln!(out, "### 結論\n")?,
        }
        // AI の判断は意見なので、決まった規則での判定と並べて出す
        writeln!(
            out,
            "AI の判断です。決まった規則での判定は {state} (critical {critical} 件、warning {warning} 件) です。\n"
        )?;
        if !n.summary.is_empty() {
            writeln!(out, "{}\n", paragraphs(&n.summary))?;
        }
    }
    if !n.results.is_empty() {
        writeln!(
            out,
            "### 前回の申し送りの確認結果\n\n| # | 申し送り | 結果 | 確かめたこと |\n| --- | --- | --- | --- |"
        )?;
        for (i, r) in n.results.iter().enumerate() {
            writeln!(
                out,
                "| {} | {} | {} | {} |",
                i + 1,
                text(&r.title),
                r.status.label(),
                text(&r.result)
            )?;
        }
        writeln!(out)?;
    }
    let safety = |item: &notes::Item| item.safety.map_or("未記入", |s| s.label());
    let or_dash = |s: &str| {
        if s.is_empty() {
            "—".to_owned()
        } else {
            text(s)
        }
    };
    if !n.items.is_empty() {
        writeln!(
            out,
            "### 起きたことと判断\n\n| # | 優先度 | 起きたこと | 原因 | 判断 | 追加で確かめること |\n| --- | --- | --- | --- | --- | --- |"
        )?;
        for (i, item) in n.items.iter().enumerate() {
            writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                i + 1,
                item.priority.as_str(),
                text(&item.title),
                or_dash(&item.cause),
                safety(item),
                or_dash(&item.check)
            )?;
        }
        writeln!(out)?;
    }
    for (i, item) in n.items.iter().enumerate() {
        writeln!(
            out,
            "### {}. {} (優先度 {}、{})\n",
            i + 1,
            text(&item.title),
            item.priority.as_str(),
            safety(item)
        )?;
        if !item.cause.is_empty() {
            writeln!(out, "**原因:** {}\n", text(&item.cause))?;
        }
        writeln!(out, "{}\n", paragraphs(&item.opinion))?;
        if !item.check.is_empty() {
            writeln!(out, "**追加で確かめること:** {}\n", text(&item.check))?;
        }
        if !item.recommendation.is_empty() {
            writeln!(out, "**推奨:** {}\n", paragraphs(&item.recommendation))?;
        }
        let basis: Vec<String> = item
            .findings
            .iter()
            .map(|f| {
                let subject = if f.subject.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", text(&f.subject))
                };
                format!("{} `{}/{}`{subject}", text(&f.host), f.module, f.code)
            })
            .collect();
        writeln!(out, "**対象の所見:** {}\n", basis.join("、"))?;
    }
    if !n.handover.is_empty() {
        writeln!(
            out,
            "### 申し送り (次の回に確かめること)\n\n| # | 申し送った日 | 何を | どう確かめるか |\n| --- | --- | --- | --- |"
        )?;
        for (i, h) in n.handover.iter().enumerate() {
            writeln!(
                out,
                "| {} | {} | {} | {} |",
                i + 1,
                h.since,
                text(&h.title),
                text(&h.check)
            )?;
        }
        writeln!(out)?;
    }
    if let Some(reason) = &n.first_handover_drop {
        writeln!(
            out,
            "形が違う申し送りか確認結果 {} 件を捨てた ({})\n",
            n.handover_dropped,
            text(reason)
        )?;
    }
    if let Some(reason) = &n.first_drop {
        writeln!(
            out,
            "形が違うか、今の所見に無いものを挙げた意見 {} 件を捨てた ({})",
            n.dropped,
            text(reason)
        )?;
    }
    Ok(())
}

/// AI の文の段落 (`\n` で区切ったもの) を、Markdown の段落にする。どの段落も `text` で
/// 書式として働かないようにし、行の頭で箇条書き、番号、見出しの下線、字下げのコードに
/// ならないようにする
fn paragraphs(raw: &str) -> String {
    raw.split('\n')
        .map(|line| {
            let mut t = text(line.trim_start());
            if t.starts_with(['-', '+', '=']) {
                t.insert(0, '\\');
            } else if let Some(end) = t
                .find(|c: char| !c.is_ascii_digit())
                .filter(|&e| e > 0 && t.get(e..).is_some_and(|r| r.starts_with(['.', ')'])))
            {
                t.insert(end, '\\');
            }
            t
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// 2 台以上に出ている問題。1 台ずつ見ると気付きにくい
fn shared(out: &mut String, hosts: &[Host]) -> std::fmt::Result {
    let mut found: BTreeMap<(&str, &str, &str), BTreeSet<&str>> = BTreeMap::new();
    for f in hosts.iter().flat_map(|h| &h.findings) {
        if f.severity >= Severity::Warning {
            found
                .entry((&f.module, &f.code, &f.subject))
                .or_default()
                .insert(&f.host);
        }
    }
    found.retain(|_, hosts| hosts.len() > 1);
    if found.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "\n## 何台かに共通する問題\n\n| 所見 | 対象 | ホスト |\n| --- | --- | --- |"
    )?;
    for ((module, code, subject), hosts) in found {
        let hosts: Vec<String> = hosts.into_iter().map(text).collect();
        writeln!(
            out,
            "| `{module}/{code}` | {} | {} |",
            text(subject),
            hosts.join("、")
        )?;
    }
    Ok(())
}

fn section(out: &mut String, h: &Host) -> std::fmt::Result {
    writeln!(out, "\n## {}\n", text(&h.name))?;
    let (problems, notes): (Vec<_>, Vec<_>) = h
        .findings
        .iter()
        .filter(|f| f.acknowledged.is_none())
        .partition(|f| f.severity >= Severity::Warning);
    if problems.is_empty() {
        writeln!(out, "warning 以上の所見はありません。")?;
    } else {
        writeln!(
            out,
            "| 重大度 | 所見 | 対象 | 内容 | 前の報告と比べて |\n| --- | --- | --- | --- | --- |"
        )?;
        for f in problems {
            let change = match h.change(f) {
                None => "",
                Some(Change::Continuing) => "続いている",
                Some(Change::New) => "**新しい**",
            };
            writeln!(
                out,
                "| {} | `{}/{}` | {} | {} | {change} |",
                f.severity.as_str(),
                f.module,
                f.code,
                text(&f.subject),
                text(&f.message)
            )?;
        }
    }
    // 隠したままにせず、何を受け入れているかを毎回見せる
    if acknowledged(&h.findings).next().is_some() {
        writeln!(
            out,
            "\n承認済みの問題 (期限までは知らせない):\n\n| 元の重大度 | 所見 | 対象 | 内容 | 理由 | 期限 |\n| --- | --- | --- | --- | --- | --- |"
        )?;
        for (f, a) in acknowledged(&h.findings) {
            writeln!(
                out,
                "| {} | `{}/{}` | {} | {} | {} | {} |",
                a.severity.as_str(),
                f.module,
                f.code,
                text(&f.subject),
                text(&f.message),
                text(&a.reason),
                text(&a.until)
            )?;
        }
    }
    if !h.resolved.is_empty() {
        writeln!(out, "\n前の報告にあって、なくなったもの:\n")?;
        for f in &h.resolved {
            writeln!(out, "- `{}/{}` {}", f.module, f.code, text(&f.message))?;
        }
    }
    trends(out, &h.reports)?;
    if !notes.is_empty() {
        writeln!(
            out,
            "\n<details><summary>info {} 件</summary>\n",
            notes.len()
        )?;
        for f in notes {
            writeln!(out, "- `{}/{}` {}", f.module, f.code, text(&f.message))?;
        }
        writeln!(out, "\n</details>")?;
    }
    Ok(())
}

/// 報告の中の数値
pub(crate) fn metric(r: &Report, module: &str, metric: &str) -> Option<f64> {
    match &r.modules.get(module)?.outcome {
        Outcome::Ok { facts } => facts.metrics.get(metric).copied(),
        _ => None,
    }
}

fn trends(out: &mut String, reports: &[Report]) -> std::fmt::Result {
    let value = metric;
    let columns: Vec<_> = TRENDS
        .iter()
        .filter(|(module, metric, _)| reports.iter().any(|r| value(r, module, metric).is_some()))
        .collect();
    if reports.len() < 2 || columns.is_empty() {
        return Ok(());
    }
    let titles: Vec<&str> = columns.iter().map(|(_, _, title)| *title).collect();
    writeln!(
        out,
        "\n| 報告 | {} |\n| --- |{}",
        titles.join(" | "),
        " --- |".repeat(titles.len())
    )?;
    for r in reports {
        let cells: Vec<String> = columns
            .iter()
            .map(|(module, metric, _)| {
                value(r, module, metric).map_or("".into(), |v| format!("{v}"))
            })
            .collect();
        writeln!(out, "| {} | {} |", when(r.generated_at), cells.join(" | "))?;
    }
    Ok(())
}

/// 要約の形の版
pub const SUMMARY_SCHEMA: u32 = 1;

/// 通知と AI が読む、機械向けの要約。Markdown と同じ判定の結果
pub fn summary(hosts: &[Host], now: OffsetDateTime) -> serde_json::Value {
    let rfc = |at: OffsetDateTime| {
        at.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    let hosts: Vec<_> = hosts
        .iter()
        .map(|h| {
            let findings: Vec<_> = h
                .findings
                .iter()
                .map(|f| {
                    let mut value = serde_json::to_value(f).unwrap_or_default();
                    if let Some(map) = value.as_object_mut() {
                        let change = h.change(f).map(Change::as_str);
                        map.insert("change".into(), change.into());
                    }
                    value
                })
                .collect();
            serde_json::json!({
                "name": h.name,
                "state": h.state().map_or("ok", Severity::as_str),
                "os": h.reports.first().map(|r| clean(&r.os.pretty_name, 100)),
                "last_report": h.reports.first().map(|r| rfc(r.generated_at)),
                "cve_checked_at": h.cve_at.map(rfc),
                "cve_watched_at": h.cve_watched_at.map(rfc),
                "findings": findings,
                "resolved": h.resolved,
            })
        })
        .collect();
    serde_json::json!({
        "schema": SUMMARY_SCHEMA,
        "generated_at": rfc(now),
        "hosts": hosts,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn newest_goes_by_the_time_in_the_report_not_the_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let report = |at: &str| {
            format!(
                r#"{{"schema":1,"agent_version":"0","hostname":"x","os":{{"id":"ubuntu","version_id":"26.04","pretty_name":"","family":"debian"}},"generated_at":"{at}","modules":{{}}}}"#
            )
        };
        std::fs::write(dir.path().join("z.json"), report("2001-01-01T00:00:00Z")).unwrap();
        std::fs::write(dir.path().join("a.json"), report("2001-01-03T00:00:00Z")).unwrap();
        std::fs::write(dir.path().join("zz.json"), "{").unwrap();
        let found = newest(dir.path()).unwrap();
        assert_eq!(found.generated_at.day(), 3);
        let empty = tempfile::tempdir().unwrap();
        assert!(newest(empty.path()).is_err());
    }

    /// 配っている見本 (`examples/ai-report`) が、今のレポートの形と同じか。形を変えたら
    /// `UPDATE_SAMPLES=1 cargo test -p hell-audit sample` で作り直し、差分を読む
    #[test]
    fn sample_ai_report_matches_what_is_written_today() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let sample = root.join("examples/ai-report");
        let read = |path: &Path| std::fs::read_to_string(path).unwrap();
        let now = time::macros::datetime!(2026-01-15 22:55 UTC);
        let (reports, cve) = (sample.join("reports"), sample.join("cve"));
        let hosts = load(&reports, Some(&cve), &Policy::default(), now).unwrap();
        let findings: Vec<Finding> = hosts.iter().flat_map(|h| h.findings.clone()).collect();
        let used = |data: &str, now| match notes::read(data.as_bytes(), &findings, now) {
            notes::Outcome::Used(n) => {
                assert_eq!((n.dropped, n.handover_dropped), (0, 0), "{n:?}");
                n
            }
            notes::Outcome::Rejected(reason) => panic!("{reason}"),
        };
        let notes = notes::Outcome::Used(used(&read(&sample.join("notes.json")), now));
        let extras = Extras {
            notes: Some(&notes),
            dashboard: Some("dashboard.svg"),
        };
        let written = markdown(&hosts, now, &extras);
        for (name, made) in [
            ("report-ai.md", &written),
            ("dashboard.svg", &crate::dashboard::svg(&hosts)),
        ] {
            let path = sample.join(name);
            if std::env::var_os("UPDATE_SAMPLES").is_some() {
                std::fs::write(&path, made).unwrap();
            }
            assert!(read(&path) == *made, "{name} が今の形と違う");
        }

        // README の出力例は、見本からの抜粋。引用の中の表と文が見本にあるか
        let readme = read(&root.join("README_ja.md"));
        let quoted: Vec<&str> = readme
            .lines()
            .filter_map(|l| l.strip_prefix("> "))
            .filter(|l| !l.starts_with("**"))
            .collect();
        assert!(quoted.len() > 10);
        for line in quoted {
            assert!(written.contains(line), "README_ja.md: {line}");
        }

        // 指示のひな形の JSON の例を、そのままの欄で読めるか
        let prompt = read(&root.join("tools/ai/daily-review.md"));
        let example = prompt.split("```json\n").nth(1).unwrap();
        let example = example.split("```").next().unwrap();
        let id = &findings.first().unwrap().id;
        let example = example.replace("<get_findings が返した id>", id);
        let n = used(&example, time::macros::datetime!(2026-01-15 23:00 UTC));
        assert!(n.verdict.is_some());
        assert_eq!(
            (n.items.len(), n.handover.len(), n.results.len()),
            (1, 1, 1)
        );
    }
}
