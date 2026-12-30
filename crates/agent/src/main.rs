//! `hell-audit-agent`: 監査されるサーバーで動く。事実を集めて JSON に書くだけで、
//! 待ち受けも、外への通信も、設定の変更もしない。

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use hell_audit_core::collect::Collector;
use hell_audit_core::host::open_regular;
use hell_audit_core::report::Report;
use hell_audit_core::runner::SystemRunner;
use hell_audit_core::settings::Settings;
use hell_audit_core::{Module, ModuleSet, OsInfo};
use hell_audit_modules::builtin;
use hell_audit_modules::bundled::cargo::Cargo;
use hell_audit_modules::packages::Packages;
use time::OffsetDateTime;

const CONFIG: &str = "/etc/hell-audit/agent.toml";
const MAX_CONFIG: u64 = 64 * 1024;

#[derive(Parser)]
#[command(version, about = "監査のための事実を集める (読むだけ)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 事実を集めて報告を書く
    Collect {
        /// 書く先のファイル。無ければ標準出力
        #[arg(long)]
        output: Option<PathBuf>,
        /// このモジュールだけを動かす (何度でも書ける)。設定で切っていても動かす
        #[arg(long = "module")]
        modules: Vec<String>,
        /// CVE の照合に使う、パッケージとクレートの版だけを集める。1 日に何度も動かすためのもの。
        /// 設定で切ったものは動かさない。書いた報告は毎日の判定には使われない (hell-audit cve --packages に渡す)
        #[arg(long, conflicts_with = "modules")]
        packages_only: bool,
        /// どのモジュールを使うかの設定 (TOML)。書かなければ /etc/hell-audit/agent.toml で、無ければ全部を使う
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// 設定のファイルを確かめる。間違いがあれば 0 以外で終わる
    CheckConfig { config: PathBuf },
    /// モジュールの一覧
    Modules,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Collect {
            output,
            modules,
            packages_only,
            config,
        } => {
            let only = if packages_only {
                Only::Packages
            } else {
                Only::Named(&modules)
            };
            collect(output.as_deref(), only, config.as_deref())
        }
        Command::CheckConfig { config } => read_settings(&config, &builtin()).map(|_| ()),
        Command::Modules => {
            let modules = builtin();
            let list: Vec<_> = modules
                .iter()
                .map(|m| {
                    let manifest = m.manifest();
                    let mut value = serde_json::to_value(manifest)?;
                    if let Some(map) = value.as_object_mut() {
                        let layer = serde_json::to_value(modules.layer(manifest.id))?;
                        map.insert("layer".into(), layer);
                    }
                    Ok(value)
                })
                .collect::<Result<_>>()?;
            print(&serde_json::to_vec_pretty(&list)?)
        }
    }
}

/// 設定で切ったモジュール。`config` を書かなければ決まった場所を見て、無ければ何も切らない。
/// あるのに読めないときは失敗にする (切ったつもりのものが動く、その逆も避ける)
fn disabled(config: Option<&Path>, modules: &ModuleSet) -> Result<BTreeSet<String>> {
    let path = match config {
        Some(path) => path,
        None => {
            let path = Path::new(CONFIG);
            if fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                return Ok(BTreeSet::new());
            }
            path
        }
    };
    read_settings(path, modules)
}

fn read_settings(path: &Path, modules: &ModuleSet) -> Result<BTreeSet<String>> {
    let shown = path.display();
    let file = open_regular(path)
        .map_err(anyhow::Error::msg)
        .with_context(|| shown.to_string())?;
    let meta = file.metadata().with_context(|| shown.to_string())?;
    // ほかのユーザーが書ける設定では、root でない人が監査を切れる
    let me = rustix::process::geteuid().as_raw();
    ensure!(
        (meta.uid() == 0 || meta.uid() == me) && meta.mode() & 0o022 == 0,
        "{shown} は root か自分の持ち物で、ほかの人が書けないファイルにする"
    );
    let mut text = String::new();
    file.take(MAX_CONFIG + 1)
        .read_to_string(&mut text)
        .with_context(|| shown.to_string())?;
    ensure!(text.len() as u64 <= MAX_CONFIG, "{shown}: 大きすぎる");
    Settings::disabled(&text, modules).with_context(|| shown.to_string())
}

/// 動かすモジュール
enum Only<'a> {
    /// 挙げたもの。空なら全部
    Named(&'a [String]),
    /// CVE の照合に使うもの
    Packages,
}

fn collect(output: Option<&Path>, only: Only, config: Option<&Path>) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "監査できるのは Linux だけ");
    let modules = builtin();
    let for_cve;
    let (only, by_hand) = match only {
        Only::Named(names) => (names, !names.is_empty()),
        Only::Packages => {
            for_cve = [Packages.manifest().id, Cargo.manifest().id].map(str::to_owned);
            (&for_cve[..], false)
        }
    };
    if let Some(unknown) = only.iter().find(|id| modules.get(id).is_none()) {
        bail!("{unknown} というモジュールは無い");
    }
    // 名前を挙げて動かすのは手での確かめなので、設定で切っていても動かす
    let disabled = if by_hand {
        BTreeSet::new()
    } else {
        disabled(config, &modules)?
    };
    let os = fs::read_to_string("/etc/os-release").context("/etc/os-release を読めない")?;
    let report = Collector {
        os: OsInfo::parse(&os),
        hostname: fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        root: PathBuf::from("/"),
        runner: Arc::new(SystemRunner),
        is_root: rustix::process::geteuid().is_root(),
        disabled,
    }
    .collect(&modules, only, OffsetDateTime::now_utc());
    match output {
        Some(path) => write_report(path, &report),
        None => print(&serde_json::to_vec_pretty(&report)?),
    }
}

fn print(json: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(json)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// 一時ファイルに書いてから置き換える。読む側が書きかけを見ることはない。
///
/// 報告はサーバーの弱い所の一覧でもあるので、持ち主とグループだけが読めるようにする。
fn write_report(path: &Path, report: &Report) -> Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let meta = fs::metadata(dir).with_context(|| format!("{} が無い", dir.display()))?;
    // ほかのユーザーが書けるフォルダでは、置き換えの途中で差し替えられる
    ensure!(
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o022 == 0,
        "{} は自分の持ち物で、ほかの人が書けないフォルダにする",
        dir.display()
    );
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(tmp.as_file_mut(), report)?;
    tmp.as_file_mut().write_all(b"\n")?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o640))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .with_context(|| format!("{} に書けない", path.display()))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
