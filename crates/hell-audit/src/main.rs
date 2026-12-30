//! `hell-audit`: 監査サーバー (macOS か Linux) で動く。agent の報告を判定して所見を出す。

mod dashboard;
mod mcp;
mod notes;
mod notify;
mod prune;
mod report;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use hell_audit_core::policy::Policy;
use hell_audit_core::report::{MAX_REPORT_BYTES, Report};
use hell_audit_core::runner::SystemRunner;
use hell_audit_core::text::clean;
use hell_audit_core::{Finding, Layer, Severity, audit};
use hell_audit_cve::web::Curl;
use hell_audit_modules::builtin;
use time::OffsetDateTime;

#[derive(Parser)]
#[command(version, about = "サーバーの監査")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 報告を判定して所見を出す。warning 以上があれば終了コード 1、判定できなければ 2
    Evaluate {
        /// 監査サーバーの側で決めたホストの名前 (inventory の名前)
        #[arg(long, value_parser = host_name)]
        host: String,
        /// agent が書いた報告
        report: PathBuf,
        /// 同じホストの前の報告 (何度でも書ける)
        #[arg(long)]
        history: Vec<PathBuf>,
        /// 判定の方針 (TOML)
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// 報告の中のパッケージの版を、公開されている脆弱性の一覧と照らす。
    /// OSV.dev にパッケージの名前と版を、FIRST に CVE の番号を、GitHub に方針の `ghsa` のリポジトリの名前を送る。
    /// 終了コードは evaluate と同じ
    Cve {
        /// 監査サーバーの側で決めたホストの名前 (inventory の名前)
        #[arg(long, value_parser = host_name)]
        host: String,
        /// agent が書いた報告。フォルダなら、その中で `generated_at` がいちばん新しいもの
        /// (`report` が判定するのと同じ報告)
        report: PathBuf,
        /// パッケージだけの報告 (`hell-audit-agent collect --packages-only`) か、それを置いたフォルダ。
        /// 全体の報告より新しければ、パッケージとクレートの版をこちらから読む
        #[arg(long)]
        packages: Option<PathBuf>,
        /// 取った一覧と、ホストごとの前の結果を置くフォルダ。毎回同じものを使う
        #[arg(long)]
        cache: PathBuf,
        /// 同じ --cache を使う照合が動いているとき、終わるのを待つ秒数
        #[arg(long, value_name = "秒", default_value_t = CVE_WAIT)]
        wait: u64,
        /// 短い間隔の流れ (tools/cve-watch.sh) の照合として、時刻を控えに残す。
        /// 止まったことを、方針の `watch_max_age_hours` で毎日の照合と別に知らせるため
        #[arg(long)]
        watch: bool,
        /// 判定の方針 (TOML)
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// 何台分かの報告を判定し、Markdown のレポートを書く。終了コードは evaluate と同じ
    Report {
        /// `<ホストの名前>/*.json` の形で、agent の報告を置いたフォルダ。
        /// それぞれのいちばん新しいものを判定し、残りは比べるために使う
        reports: PathBuf,
        /// `hell-audit cve` に渡した --cache のフォルダ。書くと、最後の照合の結果も入れる
        #[arg(long)]
        cve_cache: Option<PathBuf>,
        /// 判定の方針 (TOML)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// 通知と AI が読む、機械向けの要約 (JSON) も書く
        #[arg(long)]
        json: Option<PathBuf>,
        /// ダッシュボードの図 (SVG) も書き、レポートから参照する。レポートと同じフォルダに置く
        #[arg(long)]
        svg: Option<PathBuf>,
        /// AI が書いた見立て (JSON)。根拠の所見を確かめてから入れる。無くても、読めなくてもレポートは作る
        #[arg(long)]
        notes: Option<PathBuf>,
    },
    /// `report --json` の要約から、問題を知らせる。問題がある間は毎回、なくなったら 1 回送る
    Notify {
        /// `hell-audit report --json` が書いた要約
        #[arg(long, required_unless_present = "failure")]
        summary: Option<PathBuf>,
        /// 何を知らせたかの控えを置くフォルダ。毎回同じものを使う
        #[arg(long, required_unless_present = "failure")]
        state: Option<PathBuf>,
        /// 通知の設定 (TOML)。送り先 (Slack、Discord、ほかの Webhook) と送る条件を書く
        #[arg(long)]
        config: PathBuf,
        /// 新しい問題か、なくなった問題があるときだけ送る (設定の only_changes と同じ)
        #[arg(long)]
        only_changes: bool,
        /// 監査が終わらなかったことを、この文で知らせる (要約は読まない)。--state も書くと、
        /// 同じ文を設定の repeat_hours の間は繰り返さない
        #[arg(long, conflicts_with_all = ["summary", "only_changes"])]
        failure: Option<String>,
    },
    /// AI のための MCP のサーバー (標準入出力)。読むだけで、呼ばれるたびに報告を読み直す
    Mcp {
        /// `report` と同じ、報告を置いたフォルダ
        reports: PathBuf,
        #[arg(long)]
        cve_cache: Option<PathBuf>,
        /// 判定の方針 (TOML)
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// 監査サーバーに溜まった古いファイルを消す。報告、毎日の出力、CVE の控えのうち、
    /// 渡したフォルダだけを見る。報告はホストごとに、出力は全体で、新しいほうから 8 件を残す
    Prune {
        /// 報告を置いたフォルダ (`<ホストの名前>/*.json`)
        #[arg(long)]
        reports: Option<PathBuf>,
        /// 毎日の流れの出力のフォルダ (`<年-月-日>/`)
        #[arg(long)]
        out: Option<PathBuf>,
        /// `hell-audit cve` の --cache のフォルダ
        #[arg(long)]
        cve_cache: Option<PathBuf>,
        /// この日数より古いものを消す
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u16).range(30..))]
        days: u16,
    },
    /// モジュールの一覧 (id、層、説明、使うコマンド)
    Modules,
}

/// 照合を待つ秒数の既定。1 台を初めて照らすときの、記録を取る時間より長くする
const CVE_WAIT: u64 = 600;
/// 通知を待つ時間。送り先 1 つに 90 秒までかかる
const NOTIFY_WAIT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

fn host_name(value: &str) -> Result<String, String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if value.is_empty() || value.len() > 253 || !value.bytes().all(ok) {
        return Err("英数字と . - _ だけ".into());
    }
    Ok(value.to_owned())
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(e) => {
            // ファイルの中身の一部が入ることがあるので、制御文字を除いて出す
            eprintln!("エラー: {}", clean(&format!("{e:#}"), 1000));
            ExitCode::from(2)
        }
    }
}

fn run(command: Command) -> Result<ExitCode> {
    let mut out = io::stdout().lock();
    match command {
        Command::Modules => {
            let modules = builtin();
            for module in modules.iter() {
                let m = module.manifest();
                let layer = match modules.layer(m.id) {
                    Some(Layer::Bundled) => "標準添付",
                    Some(Layer::External) => "外部",
                    _ => "コア",
                };
                let commands = m.commands.join(", ");
                writeln!(out, "{}\t{layer}\t{}\t{commands}", m.id, m.title)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Evaluate {
            host,
            report,
            history,
            policy,
            format,
        } => {
            let policy = policy
                .as_deref()
                .map_or_else(|| Ok(Policy::default()), read_policy)?;
            let modules = builtin();
            let read = |path: &Path| -> Result<Report> {
                let mut report = read_report(path)?;
                policy.turn_off(&host, &modules, &mut report);
                Ok(report)
            };
            let report = read(&report)?;
            let history = history
                .iter()
                .map(|p| read(p))
                .collect::<Result<Vec<_>>>()?;
            let now = OffsetDateTime::now_utc();
            let findings = audit::evaluate(&modules, &host, &report, &history, &policy, now);
            show(&mut out, &findings, format)
        }
        Command::Report {
            reports,
            cve_cache,
            policy,
            json,
            svg,
            notes,
        } => {
            let policy = policy
                .as_deref()
                .map_or_else(|| Ok(Policy::default()), read_policy)?;
            let now = OffsetDateTime::now_utc();
            let hosts = report::load(&reports, cve_cache.as_deref(), &policy, now)?;
            let all: Vec<Finding> = hosts.iter().flat_map(|h| h.findings.clone()).collect();
            let notes = notes.map(|path| match read(&path, notes::MAX_BYTES) {
                Ok(data) => notes::read(&data, &all, now),
                Err(e) => notes::Outcome::Rejected(clean(&format!("{e:#}"), 300)),
            });
            if let Some(path) = &json {
                let summary = serde_json::to_vec_pretty(&report::summary(&hosts, now))?;
                write_file(path, &summary)?;
            }
            let svg_name = match &svg {
                Some(path) => {
                    write_file(path, dashboard::svg(&hosts).as_bytes())?;
                    let name = path.file_name().context("--svg にファイルの名前が無い")?;
                    Some(name.to_string_lossy().into_owned())
                }
                None => None,
            };
            let extras = report::Extras {
                notes: notes.as_ref(),
                dashboard: svg_name.as_deref(),
            };
            out.write_all(report::markdown(&hosts, now, &extras).as_bytes())?;
            Ok(exit_code(&all))
        }
        Command::Notify {
            summary,
            state,
            config,
            only_changes,
            failure,
        } => {
            let runner = SystemRunner;
            let config = notify::read_config(&config)?;
            let to = notify::Destinations::new(&runner, &config, proxy())?;
            // 控えを読んでから書くまでの間に、同じ控えを使う通知を割り込ませない
            let _lock = state
                .as_deref()
                .map(|dir| notify::lock(dir, NOTIFY_WAIT))
                .transpose()?;
            let options = config.options(OffsetDateTime::now_utc(), only_changes);
            let sent = if let Some(text) = failure {
                notify::failure(&to, &text, state.as_deref(), &options)?
            } else {
                let (Some(summary), Some(state)) = (summary, state) else {
                    bail!("--summary と --state が要る");
                };
                let data = read(&summary, 64 * 1024 * 1024)?;
                notify::run(&to, &data, &state, &options)?
            };
            match sent {
                notify::Sent::Yes => writeln!(out, "送った")?,
                notify::Sent::Nothing => writeln!(out, "知らせることは無い")?,
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Mcp {
            reports,
            cve_cache,
            policy,
        } => {
            let policy = policy
                .as_deref()
                .map_or_else(|| Ok(Policy::default()), read_policy)?;
            let server = mcp::Server {
                reports,
                cve_cache,
                policy,
            };
            drop(out);
            server.serve(io::stdin().lock(), io::stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Prune {
            reports,
            out: outputs,
            cve_cache,
            days,
        } => {
            ensure!(
                reports.is_some() || outputs.is_some() || cve_cache.is_some(),
                "--reports、--out、--cve-cache のどれかが要る"
            );
            let now = OffsetDateTime::now_utc();
            if let Some(dir) = reports {
                let n = prune::reports(&dir, days, now)?;
                writeln!(out, "{days} 日より古い報告を {n} 件消した")?;
            }
            if let Some(dir) = outputs {
                let n = prune::outputs(&dir, days, now)?;
                writeln!(out, "{days} 日より古い毎日の出力を {n} 日分消した")?;
            }
            if let Some(dir) = cve_cache {
                let before = now - time::Duration::days(days.into());
                let n = hell_audit_cve::prune(&dir, before, Duration::from_secs(CVE_WAIT))?;
                writeln!(out, "{days} 日使っていない CVE の控えを {n} 件消した")?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Cve {
            host,
            report,
            packages,
            cache,
            wait,
            watch,
            policy,
            format,
        } => {
            let policy = policy
                .as_deref()
                .map_or_else(|| Ok(Policy::default()), read_policy)?;
            let full = if report.is_dir() {
                report::newest(&report)?
            } else {
                read_report(&report)?
            };
            let packages = match packages {
                Some(path) if path.is_dir() => report::newest_packages(&path)?,
                Some(path) => Some(read_report(&path)?),
                None => None,
            };
            let mut report = hell_audit_cve::with_packages(full, packages);
            policy.turn_off(&host, &builtin(), &mut report);
            let web = Curl::new(&SystemRunner, proxy());
            let policy = policy.module(&host, hell_audit_cve::ID);
            let options = hell_audit_cve::Options {
                now: OffsetDateTime::now_utc(),
                wait: Duration::from_secs(wait),
                watch,
            };
            let findings = hell_audit_cve::check(&web, &cache, &host, &report, &policy, &options)?;
            show(&mut out, &findings, format)
        }
    }
}

fn proxy() -> Option<std::ffi::OsString> {
    ["https_proxy", "HTTPS_PROXY"]
        .into_iter()
        .find_map(std::env::var_os)
}

/// 一時ファイルに書いてから置き換える。途中で止まっても半端なファイルを残さない
fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut file =
        tempfile::NamedTempFile::new_in(dir).with_context(|| dir.display().to_string())?;
    file.write_all(data)?;
    file.persist(path)
        .map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e.error))?;
    Ok(())
}

/// 問題があれば 1
fn exit_code(findings: &[Finding]) -> ExitCode {
    let problem = findings.iter().any(|f| f.severity >= Severity::Warning);
    ExitCode::from(u8::from(problem))
}

fn show(out: &mut impl Write, findings: &[Finding], format: Format) -> Result<ExitCode> {
    match format {
        Format::Json => {
            serde_json::to_writer_pretty(&mut *out, findings)?;
            writeln!(out)?;
        }
        Format::Text => write_text(out, findings)?,
    }
    Ok(exit_code(findings))
}

fn write_text(out: &mut impl Write, findings: &[Finding]) -> Result<()> {
    if findings.is_empty() {
        writeln!(out, "所見なし")?;
    }
    for f in findings {
        let note = f.acknowledged.as_ref().map_or_else(String::new, |a| {
            format!(" (承認済み、{} まで: {})", a.until, a.reason)
        });
        writeln!(
            out,
            "{:<8} {} {}/{} {}{note}",
            f.severity.as_str(),
            f.host,
            f.module,
            f.code,
            f.message
        )?;
    }
    Ok(())
}

fn read_policy(path: &Path) -> Result<Policy> {
    let text = String::from_utf8(read(path, 1024 * 1024)?)
        .with_context(|| format!("{}: UTF-8 でない", path.display()))?;
    let policy = Policy::parse(&text).with_context(|| path.display().to_string())?;
    let modules = builtin();
    if let Some(name) = policy
        .module_names()
        .find(|n| modules.get(n).is_none() && *n != hell_audit_cve::ID && *n != audit::CORRELATE)
    {
        bail!("{}: {name} というモジュールは無い", path.display());
    }
    for name in policy.acknowledged_modules() {
        // CVE は組ごとに承認する。部品の名前だけで承認すると、後から出た CVE まで隠れる
        if name == hell_audit_cve::ID {
            bail!(
                "{}: CVE の承認は [[modules.cve.acknowledged]] に、部品と CVE の組で書く",
                path.display()
            );
        }
        if modules.get(name).is_none() && ![audit::AGENT, audit::CORRELATE].contains(&name) {
            bail!(
                "{}: acknowledged の {name} というモジュールは無い",
                path.display()
            );
        }
    }
    if let Some(error) = policy.switch_error(&modules) {
        bail!("{}: {error}", path.display());
    }
    Ok(policy)
}

fn read_report(path: &Path) -> Result<Report> {
    Report::parse(&read(path, MAX_REPORT_BYTES)?).with_context(|| path.display().to_string())
}

pub(crate) fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    // 報告のフォルダに名前付きパイプがあっても、レポートや MCP を止めない
    hell_audit_core::host::open_regular(path)
        .map_err(anyhow::Error::msg)
        .with_context(|| path.display().to_string())?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= limit, "{}: 大きすぎる", path.display());
    Ok(data)
}
