//! 通知。`hell-audit report --json` の要約から、問題を知らせる。AI は使わない。
//! 送り先 (Slack、Discord、ほかの Webhook) は設定のファイル (`notify.toml`) で選ぶ。
//!
//! 問題 (warning 以上の所見) がある間は、毎回 1 件送る (前身と同じ)。新しい問題と
//! 続いている問題を分けて書く。問題がなくなったら、そのことを 1 回だけ送る。
//! 送れたときだけ、何を知らせたかを控えに書く。送れなければ、次の回にまた新しい問題として送る。
//!
//! 知らせる重さの下限とモジュールは設定で絞れる。critical の CVE は、所見が部品ごとにまとまるので、
//! 番号ごとに新しいかを見る。

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use hell_audit_core::runner::{CommandSpec, Runner};
use hell_audit_core::text::clean;
use hell_audit_core::{Finding, Severity, audit, lock as file_lock};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::report::SUMMARY_SCHEMA;

/// 1 回の通知に 1 件ずつ書く新しい問題の数
const MAX_LINES: usize = 15;
/// 前から知らせている部品に増えた CVE を、番号で書く数
const MAX_CVES: usize = 5;
const STATE_FILE: &str = "notified.json";
const FAILURES_FILE: &str = "failures.json";
const USER_AGENT: &str = concat!("hell-audit/", env!("CARGO_PKG_VERSION"));

/// 知らせる先。足すときは、ここに実装を足す
pub trait Notifier {
    /// `text` は外から来た文を含む、ただの文字列。知らせる先の書式に合わせて無害にするのは実装の役目
    fn send(&self, text: &str) -> Result<()>;
}

/// 通知の設定 (`notify.toml`)。どこに送るかを、コードを変えずに選ぶ
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// 新しい問題か、なくなった問題があるときだけ送る
    #[serde(default)]
    pub only_changes: bool,
    /// これ以上の重さの所見だけを知らせる。warning か critical
    #[serde(default = "warning")]
    pub min_severity: Severity,
    /// このモジュールの所見だけを知らせる。書かなければ全部
    #[serde(default)]
    pub modules: Option<BTreeSet<String>>,
    /// 変わっていないこと (監査に出てこないホスト、同じ --failure) を、もう一度知らせるまでの時間
    #[serde(default = "repeat_hours")]
    pub repeat_hours: u32,
    #[serde(rename = "destination")]
    pub destinations: Vec<Destination>,
}

/// 1 日 1 回の流れで、始まる時刻が少し早い日も数えるように、24 時間より短くする
fn repeat_hours() -> u32 {
    20
}

fn warning() -> Severity {
    Severity::Warning
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub kind: Kind,
    /// Webhook の URL を 1 行だけ書いたファイル。相対のパスは設定のファイルのフォルダから
    pub url_file: PathBuf,
}

/// 送り先の種類。本文の形と、外から来た文の逃がし方が違う
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Slack の Incoming Webhook
    Slack,
    /// Discord の Webhook
    Discord,
    /// `{"text": "…"}` を受ける、ほかの Webhook。書式の逃がしは受け手に任せる
    Webhook,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Slack => "Slack",
            Kind::Discord => "Discord",
            Kind::Webhook => "Webhook",
        }
    }

    fn body(self, text: &str) -> serde_json::Value {
        match self {
            // 所見の文の URL を押せるリンクにせず、Slack にも取りに行かせない (unfurl)
            Kind::Slack => serde_json::json!({
                "text": defang(&slack_escape(text)),
                "mrkdwn": false,
                "unfurl_links": false,
                "unfurl_media": false,
            }),
            Kind::Discord => serde_json::json!({
                "content": discord_block(text),
                // @everyone やロールを鳴らさない
                "allowed_mentions": {"parse": []},
            }),
            Kind::Webhook => serde_json::json!({"text": text}),
        }
    }
}

impl Config {
    pub fn options(&self, now: OffsetDateTime, only_changes: bool) -> Options {
        Options {
            now,
            only_changes: only_changes || self.only_changes,
            scope: Scope {
                min_severity: self.min_severity,
                modules: self.modules.clone(),
            },
            repeat: time::Duration::hours(self.repeat_hours.into()),
        }
    }
}

/// 設定を読む。送り先が 1 つも無い設定は、黙って何も送らないことになるので断る
pub fn read_config(path: &Path) -> Result<Config> {
    let text = String::from_utf8(crate::read(path, 64 * 1024)?)
        .with_context(|| format!("{}: UTF-8 でない", path.display()))?;
    let mut config: Config = toml::from_str(&text).with_context(|| path.display().to_string())?;
    ensure!(
        !config.destinations.is_empty(),
        "{}: [[destination]] が無い",
        path.display()
    );
    ensure!(
        config.min_severity >= Severity::Warning,
        "{}: min_severity は warning か critical",
        path.display()
    );
    ensure!(
        (1..=8760).contains(&config.repeat_hours),
        "{}: repeat_hours は 1 から 8760",
        path.display()
    );
    if let Some(modules) = &config.modules {
        // 綴りの間違いで、黙って何も知らせなくなるのを防ぐ
        let builtin = hell_audit_modules::builtin();
        let own = [audit::AGENT, audit::CORRELATE, hell_audit_cve::ID];
        let known = |name: &str| builtin.get(name).is_some() || own.contains(&name);
        ensure!(
            !modules.is_empty(),
            "{}: modules が空。全部を知らせるなら書かない",
            path.display()
        );
        if let Some(name) = modules.iter().find(|m| !known(m)) {
            bail!("{}: {name} というモジュールは無い", path.display());
        }
    }
    let base = path.parent().unwrap_or(Path::new("."));
    for d in &mut config.destinations {
        if d.url_file.is_relative() {
            d.url_file = base.join(&d.url_file);
        }
    }
    Ok(config)
}

/// 設定に書いた全部の送り先。1 つでも送れなければ失敗にする (控えを書き換えない)
pub struct Destinations<'a> {
    hooks: Vec<Webhook<'a>>,
}

impl<'a> Destinations<'a> {
    pub fn new(runner: &'a dyn Runner, config: &Config, proxy: Option<OsString>) -> Result<Self> {
        let hooks = config
            .destinations
            .iter()
            .map(|d| Webhook::from_file(runner, d.kind, &d.url_file, proxy.clone()))
            .collect::<Result<_>>()?;
        Ok(Destinations { hooks })
    }
}

impl Notifier for Destinations<'_> {
    fn send(&self, text: &str) -> Result<()> {
        let errors: Vec<String> = self
            .hooks
            .iter()
            .filter_map(|h| h.send(text).err().map(|e| format!("{e:#}")))
            .collect();
        ensure!(errors.is_empty(), "{}", errors.join("。"));
        Ok(())
    }
}

/// Webhook。URL を引数に出さないように、curl の設定のファイルで渡す
pub struct Webhook<'a> {
    runner: &'a dyn Runner,
    kind: Kind,
    url: String,
    proxy: Option<OsString>,
}

impl<'a> Webhook<'a> {
    /// URL を書いたファイルを読む。秘密なので、持ち主のほかが読めるファイルは断る
    pub fn from_file(
        runner: &'a dyn Runner,
        kind: Kind,
        path: &Path,
        proxy: Option<OsString>,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).with_context(|| path.display().to_string())?;
        ensure!(
            meta.mode() & 0o077 == 0,
            "{}: 持ち主のほかも読める。chmod 600 にする",
            path.display()
        );
        let data = crate::read(path, 4096)?;
        let url = String::from_utf8(data)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| valid_url(s))
            .with_context(|| format!("{}: https:// で始まる URL でない", path.display()))?;
        Ok(Webhook {
            runner,
            kind,
            url,
            proxy,
        })
    }
}

fn valid_url(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() > "https://".len()
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\'))
}

/// Slack が書式として読む 3 文字を逃がす。`<!channel>` やリンクを作らせない
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// 文の中の URL を、リンクとして働かない形にする (`https[:]//`、`www[.]`)。報告の文は
/// 攻撃者が書けるので、「直すにはここを開く」のような URL を押せるようにしない
fn defang(text: &str) -> String {
    text.replace("://", "[:]//").replace("www.", "www[.]")
}

/// 文の中の `https://` から空白までを `***` にする。curl のエラーの文は切り詰められているので、
/// URL を丸ごと探して置き換えるだけでは、切れた URL の頭が残る
fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let next = |t: &str| {
        ["https://", "http://"]
            .iter()
            .filter_map(|p| t.find(p))
            .min()
    };
    while let Some(at) = next(rest) {
        let (before, url) = rest.split_at(at);
        out.push_str(before);
        out.push_str("***");
        let end = url.find(char::is_whitespace).unwrap_or(url.len());
        rest = url.get(end..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// Discord の上限 (2000 文字) に収め、コードの枠に入れて、書式とリンクとして働かせない
fn discord_block(text: &str) -> String {
    const MAX: usize = 1980;
    let mut body: String = text.replace('`', "'").chars().take(MAX).collect();
    if text.chars().count() > MAX {
        body.push('…');
    }
    format!("```\n{body}\n```")
}

impl Notifier for Webhook<'_> {
    fn send(&self, text: &str) -> Result<()> {
        let body = self.kind.body(text);
        let mut data = tempfile::NamedTempFile::new()?;
        data.write_all(body.to_string().as_bytes())?;
        let mut config = tempfile::NamedTempFile::new()?;
        writeln!(config, "url = \"{}\"", self.url)?;
        let mut data_arg = OsString::from("@");
        data_arg.push(data.path());
        // -q: 利用者の .curlrc を読まない。転送 (3xx) は追わない
        let mut spec = CommandSpec::new("curl")
            .args(["-q", "--silent", "--show-error", "--fail"])
            .args(["--proto", "=https", "--connect-timeout", "20"])
            .args(["--max-time", "60", "--user-agent", USER_AGENT])
            .args(["--header", "Content-Type: application/json"])
            .arg("--data-binary")
            .arg(data_arg)
            .arg("--config")
            .arg(config.path())
            .timeout(Duration::from_secs(90))
            .max_output(64 * 1024);
        if let Some(proxy) = &self.proxy {
            spec = spec.env("https_proxy", proxy);
        }
        self.runner.run(&spec).map_err(|e| {
            // curl のエラーに URL が入っても、外に出さない
            anyhow::anyhow!(
                "{} に送れなかった: {}",
                self.kind.name(),
                redact_urls(&e.to_string().replace(&self.url, "***"))
            )
        })?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct Summary {
    schema: u32,
    hosts: Vec<SummaryHost>,
}

#[derive(Deserialize)]
struct SummaryHost {
    name: String,
    findings: Vec<SummaryFinding>,
}

#[derive(Deserialize)]
struct SummaryFinding {
    #[serde(flatten)]
    finding: Finding,
    change: Option<String>,
}

/// 前に知らせた問題。id と重大度
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct State {
    problems: BTreeMap<String, Severity>,
    /// 問題の id と、そのホスト。要約から消えたホストの問題を「なくなった」と数えないため。
    /// 前の版の控えには無い
    #[serde(default)]
    hosts: BTreeMap<String, String>,
    /// critical の問題の id と、知らせた CVE の番号。0.3.0 までの控えには無い
    #[serde(default)]
    cves: BTreeMap<String, BTreeSet<String>>,
    /// 監査に出てこないと知らせたホストと、その時刻 (UNIX 時刻の秒)
    #[serde(default)]
    missing: BTreeMap<String, i64>,
}

/// 送ったかどうか
#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    Yes,
    /// 知らせることが無い
    Nothing,
}

pub struct Options {
    pub now: OffsetDateTime,
    /// 新しい問題か、なくなった問題があるときだけ送る
    pub only_changes: bool,
    pub scope: Scope,
    /// 変わっていないことを、もう一度知らせるまでの時間
    pub repeat: time::Duration,
}

impl Options {
    /// `at` (UNIX 時刻の秒) に知らせたことを、もう一度知らせてよいか。先の時刻 (時計が戻った) は信じない
    fn due(&self, at: i64) -> bool {
        let now = self.now.unix_timestamp();
        at > now || now - at >= self.repeat.whole_seconds()
    }
}

/// 知らせる所見の範囲
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    min_severity: Severity,
    modules: Option<BTreeSet<String>>,
}

impl Scope {
    fn covers(&self, f: &Finding) -> bool {
        f.severity >= self.min_severity
            && self.modules.as_ref().is_none_or(|m| m.contains(&f.module))
    }

    /// 絞っているときの説明。「問題は無い」を、見ていない所まで無いと読ませないため
    fn describe(&self) -> Option<String> {
        let modules = self.modules.as_ref().map(|m| {
            let names: Vec<&str> = m.iter().map(String::as_str).collect();
            names.join("、")
        });
        let critical = self.min_severity == Severity::Critical;
        match (modules, critical) {
            (None, false) => None,
            (None, true) => Some("critical だけ".into()),
            (Some(m), false) => Some(format!("{m} だけ")),
            (Some(m), true) => Some(format!("{m} の critical だけ")),
        }
    }
}

/// 同じ控えを使う通知を、同時に動かさない。返したものを捨てると外れる
pub fn lock(dir: &Path, wait: Duration) -> Result<std::fs::File> {
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    file_lock::exclusive(&dir.join("lock"), wait)
        .with_context(|| dir.display().to_string())?
        .with_context(|| {
            format!(
                "{}: 同じ控えを使う通知が動いていて、{} 秒待っても終わらない",
                dir.display(),
                wait.as_secs()
            )
        })
}

/// 監査が終わらなかったことを知らせる。`state_dir` があれば、同じ文を `repeat` の間は繰り返さない
pub fn failure(
    notifier: &dyn Notifier,
    text: &str,
    state_dir: Option<&Path>,
    options: &Options,
) -> Result<Sent> {
    let text = clean(text, 500);
    let mut message = format!("hell-audit: 監査が終わらなかった: {text}");
    let Some(dir) = state_dir else {
        notifier.send(&message)?;
        return Ok(Sent::Yes);
    };
    // 控えが壊れていても、失敗は知らせる
    let mut told: BTreeMap<String, i64> = crate::read(&dir.join(FAILURES_FILE), 1024 * 1024)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default();
    told.retain(|_, at| !options.due(*at));
    if told.contains_key(&text) {
        return Ok(Sent::Nothing);
    }
    let hours = options.repeat.whole_hours();
    let _ = write!(
        message,
        "\n(続いていても、同じ知らせは {hours} 時間は繰り返さない)"
    );
    notifier.send(&message)?;
    told.insert(text, options.now.unix_timestamp());
    write_json(dir, FAILURES_FILE, &told)?;
    Ok(Sent::Yes)
}

/// 知らせていない問題
struct News<'a> {
    finding: &'a Finding,
    /// 前から知らせている問題に増えた、critical の CVE。問題そのものが新しければ空
    added: Vec<&'a str>,
}

impl<'a> News<'a> {
    /// 前に知らせていないもの、重くなったもの、critical の CVE が増えたもの
    fn of(finding: &'a Finding, before: &State) -> Option<Self> {
        let known = before
            .problems
            .get(&finding.id)
            .is_some_and(|s| *s >= finding.severity);
        if !known {
            return Some(News {
                finding,
                added: Vec::new(),
            });
        }
        // 0.3.0 までの控えには番号が無い。そのときは今の番号を控えるだけで、全部を新しいとは言わない
        let told = before.cves.get(&finding.id)?;
        let added: Vec<&str> = finding
            .cves
            .iter()
            .filter(|c| !told.contains(*c))
            .map(String::as_str)
            .collect();
        (!added.is_empty()).then_some(News { finding, added })
    }

    fn line(&self) -> String {
        let f = self.finding;
        let subject = if f.subject.is_empty() {
            String::new()
        } else {
            format!(" {}", clean(&f.subject, 60))
        };
        let added = if self.added.is_empty() {
            String::new()
        } else {
            let shown: Vec<String> = self
                .added
                .iter()
                .take(MAX_CVES)
                .map(|c| clean(c, 60))
                .collect();
            let more = match self.added.len().saturating_sub(MAX_CVES) {
                0 => String::new(),
                n => format!(" ほか {n} 件"),
            };
            format!("新しい CVE {}{more}。", shown.join("、"))
        };
        format!(
            "- [{}] {} {}/{}{subject}: {added}{}",
            f.severity.as_str(),
            clean(&f.host, 60),
            f.module,
            f.code,
            clean(&f.message, 160)
        )
    }
}

pub fn run(
    notifier: &dyn Notifier,
    summary: &[u8],
    state_dir: &Path,
    options: &Options,
) -> Result<Sent> {
    let summary: Summary = serde_json::from_slice(summary).context("要約を読めない")?;
    ensure!(
        summary.schema == SUMMARY_SCHEMA,
        "要約の版 {} は読めない",
        summary.schema
    );
    let state_path = state_dir.join(STATE_FILE);
    let before: State = match std::fs::read(&state_path) {
        Ok(data) => serde_json::from_slice(&data)
            .with_context(|| format!("{} を読めない", state_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
        Err(e) => bail!("{}: {e}", state_path.display()),
    };

    // 知らせる範囲で絞る前の、warning 以上の所見
    let all: Vec<(&SummaryHost, &SummaryFinding)> = summary
        .hosts
        .iter()
        .flat_map(|h| h.findings.iter().map(move |f| (h, f)))
        .filter(|(_, f)| f.finding.severity >= Severity::Warning)
        .collect();
    let problems: Vec<(&SummaryHost, &SummaryFinding)> = all
        .iter()
        .filter(|(_, f)| options.scope.covers(&f.finding))
        .copied()
        .collect();
    // 前に問題があったのに、要約に出てこないホスト (報告のフォルダが消えた、方針から外した、など)。
    // その問題は直ったと分からないので、なくなったと数えず、持ち越す
    let present: BTreeSet<&str> = summary.hosts.iter().map(|h| h.name.as_str()).collect();
    let carried: Vec<(&String, &Severity, &str)> = before
        .problems
        .iter()
        .filter_map(|(id, severity)| {
            let host = before.hosts.get(id)?;
            (!present.contains(host.as_str())).then_some((id, severity, host.as_str()))
        })
        .collect();
    let missing: BTreeSet<&str> = carried.iter().map(|(_, _, h)| *h).collect();
    // 方針で承認した問題。残っているので、なくなったとは数えない
    let approved: BTreeSet<&str> = summary
        .hosts
        .iter()
        .flat_map(|h| &h.findings)
        .filter(|f| f.finding.acknowledged.is_some())
        .map(|f| f.finding.id.as_str())
        .collect();
    let mut now = State::default();
    for (h, f) in &problems {
        let id = &f.finding.id;
        now.problems.insert(id.clone(), f.finding.severity);
        now.hosts.insert(id.clone(), h.name.clone());
        if !f.finding.cves.is_empty() {
            let cves = f.finding.cves.iter().cloned().collect();
            now.cves.insert(id.clone(), cves);
        }
    }
    for (id, severity, host) in &carried {
        now.problems.insert((*id).clone(), **severity);
        now.hosts.insert((*id).clone(), (*host).to_owned());
        if let Some(cves) = before.cves.get(*id) {
            now.cves.insert((*id).clone(), cves.clone());
        }
    }
    for host in &missing {
        if let Some(at) = before.missing.get(*host) {
            now.missing.insert((*host).to_owned(), *at);
        }
    }
    let new: Vec<News> = problems
        .iter()
        .filter_map(|(_, f)| News::of(&f.finding, &before))
        .collect();
    // 控えにあって、今は知らせる範囲に無いもの。軽くなっただけのものを、なくなったとは言わない
    let left: BTreeSet<&str> = all.iter().map(|(_, f)| f.finding.id.as_str()).collect();
    let (eased, gone): (Vec<&str>, Vec<&str>) = before
        .problems
        .keys()
        .map(String::as_str)
        .filter(|id| !now.problems.contains_key(*id) && !approved.contains(id))
        .partition(|id| left.contains(id));
    let (eased, gone) = (eased.len(), gone.len());
    let missing_due = missing
        .iter()
        .any(|h| before.missing.get(*h).is_none_or(|at| options.due(*at)));
    // 送らなくても、控えは今に合わせる。承認した問題を残すと、期限を過ぎて戻ったときに新しい問題と
    // 数えない。CVE の番号を残さないと、次に増えた番号が分からない
    let nothing = || {
        if now != before {
            write_json(state_dir, STATE_FILE, &now)?;
        }
        Ok(Sent::Nothing)
    };

    let scope = options.scope.describe();
    let text = if problems.is_empty() && missing.is_empty() {
        // 前に知らせた問題を全部承認しただけなら、知らせない
        if gone == 0 && eased == 0 {
            return nothing();
        }
        let scope = scope.map_or_else(String::new, |s| format!("知らせる範囲 ({s}) の"));
        let mut text = format!(
            "hell-audit: {scope}問題はなくなりました ({} 台を監査、前に知らせた {} 件)",
            summary.hosts.len(),
            gone + eased
        );
        if eased > 0 {
            let _ = write!(text, "\n{}", eased_line(eased));
        }
        if !approved.is_empty() {
            let _ = write!(text, "\n承認済みの問題 {} 件は残っている", approved.len());
        }
        text
    } else {
        if options.only_changes && new.is_empty() && gone == 0 && eased == 0 && !missing_due {
            return nothing();
        }
        let mut text = message(&summary, &problems, &new, gone, scope.as_deref());
        if eased > 0 {
            let _ = write!(text, "\n{}", eased_line(eased));
        }
        if !approved.is_empty() {
            let _ = write!(
                text,
                "\n承認済みの問題 {} 件 (数に入れていない)",
                approved.len()
            );
        }
        if !missing.is_empty() {
            let names: Vec<String> = missing.iter().take(10).map(|h| clean(h, 60)).collect();
            let _ = write!(
                text,
                "\n\n前に問題を知らせたのに、今回の監査に出てこないホスト {} 台: {}。報告のフォルダか方針を確かめること (その問題 {} 件は、なくなったとは数えない)",
                missing.len(),
                names.join("、"),
                carried.len()
            );
        }
        text
    };
    notifier.send(&text)?;
    let at = options.now.unix_timestamp();
    now.missing = missing.iter().map(|h| ((*h).to_owned(), at)).collect();
    write_json(state_dir, STATE_FILE, &now)?;
    Ok(Sent::Yes)
}

fn eased_line(eased: usize) -> String {
    format!("軽くなったか、設定で知らせる範囲から外れた問題 {eased} 件 (なくなってはいない)")
}

fn message(
    summary: &Summary,
    problems: &[(&SummaryHost, &SummaryFinding)],
    new: &[News],
    gone: usize,
    scope: Option<&str>,
) -> String {
    let count = |s| {
        problems
            .iter()
            .filter(|(_, f)| f.finding.severity == s)
            .count()
    };
    let mut hosts: BTreeMap<&str, usize> = BTreeMap::new();
    for (h, _) in problems {
        *hosts.entry(h.name.as_str()).or_default() += 1;
    }
    let mut out = format!(
        "hell-audit: {} 台のうち {} 台に問題 (critical {}、warning {})",
        summary.hosts.len(),
        hosts.len(),
        count(Severity::Critical),
        count(Severity::Warning)
    );
    if let Some(scope) = scope {
        let _ = write!(out, "。知らせる範囲は {scope}");
    }
    if !new.is_empty() {
        let _ = write!(out, "\n\n新しい問題 {} 件:", new.len());
        let mut sorted: Vec<&News> = new.iter().collect();
        sorted.sort_by(|a, b| {
            let (a, b) = (a.finding, b.finding);
            (b.severity, &a.host).cmp(&(a.severity, &b.host))
        });
        for news in sorted.iter().take(MAX_LINES) {
            let _ = write!(out, "\n{}", news.line());
        }
        if new.len() > MAX_LINES {
            let _ = write!(out, "\n- ほか {} 件", new.len() - MAX_LINES);
        }
    }
    let continuing = problems.len() - new.len();
    if continuing > 0 {
        let per_host: Vec<String> = hosts
            .iter()
            .map(|(h, n)| format!("{} {n}", clean(h, 60)))
            .collect();
        let _ = write!(
            out,
            "\n\n前から知らせている問題 {continuing} 件 (ホストごとの問題の数: {})",
            per_host.join("、")
        );
    }
    let changed = problems
        .iter()
        .filter(|(_, f)| f.change.as_deref() == Some("new"))
        .count();
    if changed > 0 {
        let _ = write!(out, "\n前の報告から新しく出た所見 {changed} 件");
    }
    if gone > 0 {
        let _ = write!(out, "\nなくなった問題 {gone} 件");
    }
    out
}

fn write_json(dir: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut file, value)?;
    file.persist(dir.join(name))
        .map_err(|e| anyhow::anyhow!("{}: {}", dir.display(), e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use hell_audit_core::testing::FakeRunner;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Inbox {
        sent: RefCell<Vec<String>>,
        fail: bool,
    }

    impl Notifier for Inbox {
        fn send(&self, text: &str) -> Result<()> {
            if self.fail {
                bail!("送れない");
            }
            self.sent.borrow_mut().push(text.to_owned());
            Ok(())
        }
    }

    /// 決まった日の 0 時から数えた時刻に、絞らずに知らせる
    fn options_at(only_changes: bool, hours: i64) -> Options {
        Options {
            now: time::macros::datetime!(2027-01-01 0:00 UTC) + time::Duration::hours(hours),
            only_changes,
            scope: Scope {
                min_severity: Severity::Warning,
                modules: None,
            },
            repeat: time::Duration::hours(20),
        }
    }

    fn options(only_changes: bool) -> Options {
        options_at(only_changes, 0)
    }

    fn summary(findings: &[(Severity, &str)]) -> Vec<u8> {
        let findings: Vec<_> = findings
            .iter()
            .map(|(s, code)| {
                let f = Finding::new(*s, code, "", "<!channel> 見て").assigned("web1", "host");
                let mut v = serde_json::to_value(f).unwrap();
                v["change"] = "new".into();
                v
            })
            .collect();
        serde_json::json!({"schema": 1, "generated_at": "", "hosts": [
            {"name": "web1", "state": "warning", "findings": findings, "resolved": []},
            {"name": "db1", "state": "ok", "findings": [], "resolved": []},
        ]})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn tells_new_problems_apart_and_says_once_when_they_are_gone() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let all = options(false);
        let changes = options(true);
        let one = summary(&[(Severity::Warning, "disk_high"), (Severity::Info, "x")]);
        assert_eq!(run(&out, &one, dir.path(), &all).unwrap(), Sent::Yes);
        assert!(out.sent.borrow()[0].contains("2 台のうち 1 台に問題 (critical 0、warning 1)"));
        assert!(
            out.sent.borrow()[0]
                .contains("新しい問題 1 件:\n- [warning] web1 host/disk_high: <!channel> 見て")
        );

        // 続いているだけなら、only_changes では送らない
        assert_eq!(
            run(&out, &one, dir.path(), &changes).unwrap(),
            Sent::Nothing
        );
        assert_eq!(run(&out, &one, dir.path(), &all).unwrap(), Sent::Yes);
        assert!(out.sent.borrow()[1].contains("前から知らせている問題 1 件"));

        // 重くなったら新しい問題
        let worse = summary(&[(Severity::Critical, "disk_high")]);
        assert_eq!(run(&out, &worse, dir.path(), &changes).unwrap(), Sent::Yes);
        assert!(out.sent.borrow()[2].contains("新しい問題 1 件:\n- [critical]"));

        let none = summary(&[]);
        assert_eq!(run(&out, &none, dir.path(), &changes).unwrap(), Sent::Yes);
        assert!(out.sent.borrow()[3].contains("問題はなくなりました"));
        assert_eq!(run(&out, &none, dir.path(), &all).unwrap(), Sent::Nothing);
    }

    #[test]
    fn acknowledged_problems_are_silent_and_come_back_as_new() {
        let approved = || {
            let mut v: serde_json::Value =
                serde_json::from_slice(&summary(&[(Severity::Info, "disk_high")])).unwrap();
            v["hosts"][0]["findings"][0]["acknowledged"] =
                serde_json::json!({"severity": "warning", "reason": "x", "until": "2027-03-01"});
            v.to_string().into_bytes()
        };
        let one = summary(&[(Severity::Warning, "disk_high")]);
        for only_changes in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let out = Inbox::default();
            let options = options(only_changes);
            let send = |data: &[u8]| run(&out, data, dir.path(), &options).unwrap();
            assert_eq!(send(&one), Sent::Yes);
            // 承認は「なくなった」ではない
            assert_eq!(send(&approved()), Sent::Nothing);
            assert_eq!(send(&approved()), Sent::Nothing);
            // 期限を過ぎたら、前に知らせた問題でも新しい問題として知らせる
            assert_eq!(send(&one), Sent::Yes);
            assert!(out.sent.borrow()[1].contains("新しい問題 1 件"));
        }
    }

    #[test]
    fn other_problems_mention_how_many_are_acknowledged() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let options = options(false);
        let mut v: serde_json::Value = serde_json::from_slice(&summary(&[
            (Severity::Info, "disk_high"),
            (Severity::Warning, "swap_high"),
        ]))
        .unwrap();
        v["hosts"][0]["findings"][0]["acknowledged"] =
            serde_json::json!({"severity": "warning", "reason": "x", "until": "2027-03-01"});
        run(&out, v.to_string().as_bytes(), dir.path(), &options).unwrap();
        let text = out.sent.borrow()[0].clone();
        assert!(text.contains("critical 0、warning 1"), "{text}");
        assert!(text.contains("承認済みの問題 1 件"), "{text}");
        v["hosts"][0]["findings"].as_array_mut().unwrap().pop();
        run(&out, v.to_string().as_bytes(), dir.path(), &options).unwrap();
        let text = out.sent.borrow()[1].clone();
        assert!(text.contains("問題はなくなりました"), "{text}");
        assert!(text.contains("承認済みの問題 1 件は残っている"), "{text}");
    }

    #[test]
    fn a_host_that_vanished_is_not_called_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let all = options(false);
        let one = summary(&[(Severity::Critical, "disk_full")]);
        assert_eq!(run(&out, &one, dir.path(), &all).unwrap(), Sent::Yes);
        // web1 のフォルダが消え、db1 だけが残った
        let gone = serde_json::json!({"schema": 1, "generated_at": "", "hosts": [
            {"name": "db1", "state": "ok", "findings": [], "resolved": []},
        ]})
        .to_string()
        .into_bytes();
        assert_eq!(run(&out, &gone, dir.path(), &all).unwrap(), Sent::Yes);
        let text = out.sent.borrow()[1].clone();
        assert!(!text.contains("問題はなくなりました"), "{text}");
        assert!(
            text.contains("今回の監査に出てこないホスト 1 台: web1"),
            "{text}"
        );
        // 戻ってきたら、続いている問題 (新しい問題ではない)
        assert_eq!(run(&out, &one, dir.path(), &all).unwrap(), Sent::Yes);
        let text = out.sent.borrow()[2].clone();
        assert!(text.contains("前から知らせている問題 1 件"), "{text}");
        assert!(!text.contains("新しい問題"), "{text}");
    }

    #[test]
    fn keeps_the_problem_new_until_it_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let broken = Inbox {
            fail: true,
            ..Inbox::default()
        };
        let one = summary(&[(Severity::Warning, "disk_high")]);
        let options = options(true);
        assert!(run(&broken, &one, dir.path(), &options).is_err());
        let out = Inbox::default();
        assert_eq!(run(&out, &one, dir.path(), &options).unwrap(), Sent::Yes);
        assert!(run(&out, b"{\"schema\":2,\"hosts\":[]}", dir.path(), &options).is_err());
    }

    /// critical の CVE の所見 1 件だけの要約
    fn cve_summary(severity: Severity, cves: &[&str]) -> Vec<u8> {
        let mut f = Finding::new(severity, "cve_match", "openssl", "弱点がある")
            .assigned("web1", hell_audit_cve::ID);
        f.cves = cves.iter().map(|c| (*c).to_owned()).collect();
        serde_json::json!({"schema": 1, "generated_at": "", "hosts": [
            {"name": "web1", "state": "critical", "findings": [f], "resolved": []},
        ]})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_new_critical_cve_in_a_known_package_is_news() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let send = |data: &[u8]| run(&out, data, dir.path(), &options(true)).unwrap();
        let critical = |cves: &[&str]| cve_summary(Severity::Critical, cves);
        assert_eq!(send(&critical(&["CVE-2027-1"])), Sent::Yes);
        assert_eq!(send(&critical(&["CVE-2027-1"])), Sent::Nothing);
        assert_eq!(send(&critical(&["CVE-2027-1", "CVE-2027-2"])), Sent::Yes);
        let text = out.sent.borrow()[1].clone();
        assert!(
            text.contains("新しい問題 1 件") && text.contains("新しい CVE CVE-2027-2。"),
            "{text}"
        );
        assert_eq!(
            send(&critical(&["CVE-2027-1", "CVE-2027-2"])),
            Sent::Nothing
        );
        // 減っただけなら知らせない。戻ってきたら、また新しい
        assert_eq!(send(&critical(&["CVE-2027-2"])), Sent::Nothing);
        assert_eq!(send(&critical(&["CVE-2027-1", "CVE-2027-2"])), Sent::Yes);

        // 番号は報告と外の情報から来る。長い並びも制御文字も、そのまま出さない
        let many: Vec<String> = (0..9).map(|n| format!("X-{n}\n@everyone")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(send(&critical(&many)), Sent::Yes);
        let text = out.sent.borrow().last().unwrap().clone();
        assert!(text.contains("ほか 4 件"), "{text}");
        assert!(!text.contains("\n@everyone"), "{text}");
    }

    #[test]
    fn a_state_from_0_3_0_does_not_make_every_cve_new() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let one = cve_summary(Severity::Critical, &["CVE-2027-1"]);
        let id = {
            let s: Summary = serde_json::from_slice(&one).unwrap();
            s.hosts[0].findings[0].finding.id.clone()
        };
        let old = serde_json::json!({"problems": {&id: "critical"}, "hosts": {&id: "web1"}});
        std::fs::write(dir.path().join(STATE_FILE), old.to_string()).unwrap();
        let send = |data: &[u8]| run(&out, data, dir.path(), &options(true)).unwrap();
        assert_eq!(send(&one), Sent::Nothing);
        // 1 回めで番号を控えたので、次に増えたものは分かる
        let two = cve_summary(Severity::Critical, &["CVE-2027-1", "CVE-2027-2"]);
        assert_eq!(send(&two), Sent::Yes);
    }

    #[test]
    fn scope_narrows_by_severity_and_module_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let mut only = options(true);
        only.scope = Scope {
            min_severity: Severity::Critical,
            modules: Some([hell_audit_cve::ID.to_owned()].into()),
        };
        let send = |data: &[u8]| run(&out, data, dir.path(), &only).unwrap();
        // ほかのモジュールの critical も、cve の warning も知らせない
        assert_eq!(
            send(&summary(&[(Severity::Critical, "disk_full")])),
            Sent::Nothing
        );
        assert_eq!(
            send(&cve_summary(Severity::Warning, &["CVE-2027-1"])),
            Sent::Nothing
        );
        assert_eq!(
            send(&cve_summary(Severity::Critical, &["CVE-2027-1"])),
            Sent::Yes
        );
        let text = out.sent.borrow()[0].clone();
        assert!(
            text.contains("知らせる範囲は cve の critical だけ"),
            "{text}"
        );
        // 軽くなっただけのものを、なくなったとは言わない
        assert_eq!(
            send(&cve_summary(Severity::Warning, &["CVE-2027-1"])),
            Sent::Yes
        );
        let text = out.sent.borrow()[1].clone();
        assert!(
            text.contains("知らせる範囲 (cve の critical だけ) の問題はなくなりました"),
            "{text}"
        );
        assert!(text.contains("軽くなったか"), "{text}");
    }

    #[test]
    fn a_missing_host_is_repeated_only_after_the_interval() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let send =
            |data: &[u8], hours| run(&out, data, dir.path(), &options_at(true, hours)).unwrap();
        assert_eq!(
            send(&summary(&[(Severity::Critical, "disk_full")]), 0),
            Sent::Yes
        );
        let gone = br#"{"schema": 1, "hosts": [{"name": "db1", "findings": []}]}"#;
        assert_eq!(send(gone, 2), Sent::Yes);
        assert_eq!(send(gone, 4), Sent::Nothing);
        assert_eq!(send(gone, 21), Sent::Nothing);
        assert_eq!(send(gone, 22), Sent::Yes);
        assert_eq!(send(gone, 24), Sent::Nothing);
        // 時計が戻って、控えの時刻が先になっていたら、黙ったままにしない
        assert_eq!(send(gone, -100), Sent::Yes);
    }

    #[test]
    fn the_same_failure_is_told_once_per_interval() {
        let dir = tempfile::tempdir().unwrap();
        let out = Inbox::default();
        let state = Some(dir.path());
        let tell =
            |text: &str, hours| failure(&out, text, state, &options_at(false, hours)).unwrap();
        assert_eq!(tell("照合", 0), Sent::Yes);
        assert_eq!(tell("照合", 2), Sent::Nothing);
        assert_eq!(tell("書き出し", 2), Sent::Yes);
        assert_eq!(tell("照合", 20), Sent::Yes);
        assert_eq!(tell("照合", 21), Sent::Nothing);
        // 控えを渡さなければ、今までどおり毎回送る
        for _ in 0..2 {
            assert_eq!(
                failure(&out, "照合", None, &options(false)).unwrap(),
                Sent::Yes
            );
        }
        // 控えが壊れていても、送れなくても、失敗を黙って落とさない
        std::fs::write(dir.path().join(FAILURES_FILE), "{").unwrap();
        assert_eq!(tell("照合", 21), Sent::Yes);
        let broken = Inbox {
            fail: true,
            ..Inbox::default()
        };
        assert!(failure(&broken, "別", state, &options_at(false, 21)).is_err());
        assert_eq!(tell("別", 21), Sent::Yes);
    }

    #[test]
    fn two_notifications_do_not_share_a_state_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock(dir.path(), Duration::ZERO).unwrap();
        let e = lock(dir.path(), Duration::from_millis(50)).unwrap_err();
        assert!(format!("{e:#}").contains("同じ控えを使う通知"), "{e:#}");
        drop(held);
        lock(dir.path(), Duration::ZERO).unwrap();
    }

    #[test]
    fn config_checks_the_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.toml");
        let read = |head: &str| {
            let text = format!("{head}\n[[destination]]\nkind = \"slack\"\nurl_file = \"x\"\n");
            std::fs::write(&path, text).unwrap();
            read_config(&path)
        };
        let config = read("").unwrap();
        assert_eq!(config.min_severity, Severity::Warning);
        assert_eq!((config.modules, config.repeat_hours), (None, 20));
        let config = read("min_severity = \"critical\"\nmodules = [\"cve\", \"host\"]").unwrap();
        assert_eq!(config.min_severity, Severity::Critical);
        assert_eq!(config.modules.unwrap().len(), 2);
        for bad in [
            "min_severity = \"info\"",
            "min_severity = \"high\"",
            "modules = []",
            "modules = [\"cvee\"]",
            "repeat_hours = 0",
            "repeat_hours = 9000",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn slack_gets_escaped_text_and_never_sees_the_url_in_arguments() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webhook");
        let url = "https://hooks.slack.test/services/T0/B0/secret";
        std::fs::write(&file, format!("{url}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let runner = FakeRunner::new().on("curl", 0, "ok");
        assert!(
            Webhook::from_file(&runner, Kind::Slack, &file, None).is_err(),
            "誰でも読める"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let keep = seen.clone();
        let runner = FakeRunner::new().on("curl", 0, "ok").hook(move |spec| {
            let args: Vec<String> = spec
                .args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let read = |flag: &str| {
                let i = args.iter().position(|a| a == flag).unwrap();
                let path = args[i + 1].trim_start_matches('@');
                std::fs::read_to_string(path).unwrap()
            };
            keep.lock()
                .unwrap()
                .push((args.join(" "), read("--data-binary"), read("--config")));
        });
        let slack = Webhook::from_file(&runner, Kind::Slack, &file, None).unwrap();
        slack.send("a <!channel> & <https://evil.test|x>").unwrap();
        let (args, body, config) = seen.lock().unwrap()[0].clone();
        assert!(!args.contains("secret"));
        assert_eq!(config, format!("url = \"{url}\"\n"));
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body["text"],
            "a &lt;!channel&gt; &amp; &lt;https[:]//evil.test|x&gt;"
        );
        assert_eq!(body["unfurl_links"], false);
        assert_eq!(
            redact_urls("curl: (6) Could not resolve host: https://hooks.slack.test/servi"),
            "curl: (6) Could not resolve host: ***"
        );
        assert_eq!(redact_urls("a http://x b https://y"), "a *** b ***");

        std::fs::write(&file, "http://plain.test/x").unwrap();
        assert!(Webhook::from_file(&runner, Kind::Slack, &file, None).is_err());
        std::fs::write(&file, "https://a.test/\"\nurl = \"https://b.test\"").unwrap();
        assert!(Webhook::from_file(&runner, Kind::Slack, &file, None).is_err());
    }

    #[test]
    fn config_chooses_where_to_send_and_bodies_disarm_markup() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "notify.toml",
            "only_changes = true\n[[destination]]\nkind = \"slack\"\nurl_file = \"slack\"\n\n[[destination]]\nkind = \"discord\"\nurl_file = \"/abs/discord\"\n",
        );
        let config = read_config(&dir.path().join("notify.toml")).unwrap();
        assert!(config.only_changes);
        assert_eq!(config.destinations[0].kind, Kind::Slack);
        assert_eq!(config.destinations[0].url_file, dir.path().join("slack"));
        assert_eq!(
            config.destinations[1].url_file,
            PathBuf::from("/abs/discord")
        );
        for bad in [
            "",
            "[[destination]]\nkind = \"mail\"\nurl_file = \"x\"\n",
            "channel = \"#alerts\"\n",
        ] {
            write("bad.toml", bad);
            assert!(read_config(&dir.path().join("bad.toml")).is_err(), "{bad}");
        }

        // 設定のサンプル。写したままでも、書いてある送り先を全部効かせても読める
        let sample = include_str!("../../../examples/notify.toml");
        let all = sample
            .replace("\n#[[", "\n[[")
            .replace("\n#kind", "\nkind")
            .replace("\n#url", "\nurl")
            .replace("\n#only", "\nonly")
            .replace("\n#min", "\nmin")
            .replace("\n#modules", "\nmodules")
            .replace("\n#repeat", "\nrepeat");
        for (text, count) in [(sample, 1), (&all, 3)] {
            write("sample.toml", text);
            let config = read_config(&dir.path().join("sample.toml")).unwrap();
            assert_eq!(config.destinations.len(), count);
            assert!(!config.only_changes);
            assert_eq!(config.min_severity, Severity::Warning);
            assert_eq!(config.repeat_hours, 20);
        }
        write(
            "sample.toml",
            include_str!("../../../examples/notify-cve.toml"),
        );
        let config = read_config(&dir.path().join("sample.toml")).unwrap();
        assert!(config.only_changes);
        assert_eq!(config.min_severity, Severity::Critical);
        assert_eq!(config.modules, Some(["cve".to_owned()].into()));

        let discord = Kind::Discord.body("@everyone [x](https://evil.test) `y`");
        assert_eq!(discord["allowed_mentions"]["parse"], serde_json::json!([]));
        assert_eq!(
            discord["content"],
            "```\n@everyone [x](https://evil.test) 'y'\n```"
        );
        let long = Kind::Discord.body(&"あ".repeat(3000));
        assert!(long["content"].as_str().unwrap().chars().count() <= 2000);
        assert_eq!(Kind::Webhook.body("<b>")["text"], "<b>");
    }

    #[test]
    fn one_failed_destination_fails_the_whole_send() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hook");
        std::fs::write(&file, "https://hooks.test/secret\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = Config {
            only_changes: false,
            min_severity: Severity::Warning,
            modules: None,
            repeat_hours: 20,
            destinations: vec![
                Destination {
                    kind: Kind::Slack,
                    url_file: file.clone(),
                },
                Destination {
                    kind: Kind::Webhook,
                    url_file: file,
                },
            ],
        };
        let failed = hell_audit_core::runner::RunError::Failed {
            code: 6,
            stderr: "curl: (6) Could not resolve host https://hooks.test/secret".into(),
        };
        let runner = FakeRunner::new().on_result("curl", Err(failed));
        let to = Destinations::new(&runner, &config, None).unwrap();
        let e = format!("{:#}", to.send("x").unwrap_err());
        assert!(
            e.contains("Slack に送れなかった") && e.contains("Webhook に送れなかった"),
            "{e}"
        );
        assert!(!e.contains("secret"), "{e}");
    }
}
