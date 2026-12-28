//! モジュールがサーバーに触る唯一の入り口。

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rustix::fs::OFlags;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::module::Manifest;
use crate::os::OsInfo;
use crate::report::CollectionError;
use crate::runner::{CommandOutput, CommandSpec, RunError, Runner};
use crate::text::clean;

#[derive(Debug, Error)]
pub enum HostError {
    #[error("{program}: {error}")]
    Command { program: String, error: RunError },
    #[error("{path}: {error}")]
    File { path: String, error: String },
}

/// 1 つのモジュールが使う、サーバーへの窓口。
///
/// 動かせるのは [`Manifest::commands`] に書いたコマンドだけ。失敗は返すだけでなく記録もするので、
/// モジュールが握りつぶしても報告の `errors` に残る。
pub struct HostCtx {
    os: OsInfo,
    root: PathBuf,
    runner: Arc<dyn Runner>,
    commands: &'static [&'static str],
    errors: Mutex<Vec<CollectionError>>,
}

impl HostCtx {
    pub fn new(os: OsInfo, root: PathBuf, runner: Arc<dyn Runner>, manifest: &Manifest) -> Self {
        HostCtx {
            os,
            root,
            runner,
            commands: manifest.commands,
            errors: Mutex::new(Vec::new()),
        }
    }

    pub fn os(&self) -> &OsInfo {
        &self.os
    }

    /// 宣言したコマンドが入っているか
    pub fn has_command(&self, program: &str) -> bool {
        self.commands.contains(&program) && self.runner.find(program)
    }

    pub fn run(&self, spec: CommandSpec) -> Result<CommandOutput, HostError> {
        let result = if self.commands.contains(&spec.program) {
            self.runner.run(&spec)
        } else {
            Err(RunError::NotDeclared)
        };
        result.map_err(|error| {
            self.record(HostError::Command {
                program: spec.program.to_owned(),
                error,
            })
        })
    }

    /// 決まった場所のテキストを読む。`limit` バイトを超えたら失敗にする
    pub fn read(&self, path: &'static str, limit: u64) -> Result<String, HostError> {
        read_limited(&self.resolve(path), limit).map_err(|error| {
            self.record(HostError::File {
                path: path.to_owned(),
                error,
            })
        })
    }

    /// 終わりの `limit` バイトだけを読む。頭が欠けた行は捨てる。戻り値の 2 つ目は、欠けたかどうか
    pub fn read_tail(&self, path: &'static str, limit: u64) -> Result<(String, bool), HostError> {
        let read = || -> Result<(String, bool), String> {
            let mut file = open_regular(&self.resolve(path))?;
            let text = |e: std::io::Error| e.to_string();
            let size = file.metadata().map_err(text)?.len();
            let skip = size.saturating_sub(limit);
            file.seek(SeekFrom::Start(skip)).map_err(text)?;
            let mut data = Vec::new();
            // 読む間に増えた分は、次の回に任せる
            file.take(limit).read_to_end(&mut data).map_err(text)?;
            if skip > 0 {
                // 頭の欠けた行を、文字にする前にバイトのまま捨てる (大きなログを写し直さない)
                let cut = data
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(data.len(), |i| i + 1);
                data.drain(..cut);
            }
            Ok((to_text(data), skip > 0))
        };
        read().map_err(|error| {
            self.record(HostError::File {
                path: path.to_owned(),
                error,
            })
        })
    }

    /// 決まった場所のファイルの SHA-256 (16 進)。`limit` バイトを超えたら失敗にする。
    /// 中身は送らずに、変わったかだけを知るため
    pub fn sha256(&self, path: &'static str, limit: u64) -> Result<String, HostError> {
        hash_limited(&self.resolve(path), limit).map_err(|error| {
            self.record(HostError::File {
                path: path.to_owned(),
                error,
            })
        })
    }

    /// `dir` の直下の、名前が `suffix` で終わる (空なら全部の) フォルダでないもののパスと SHA-256。
    /// リンクなら先を読む。`/dev/null` へのリンク (`systemctl mask` など) は、空のファイルとして扱う。
    /// 読めないものは記録して `None` にする
    pub fn sha256_dir(
        &self,
        dir: &'static str,
        suffix: &'static str,
        limit: u64,
    ) -> Result<Vec<(String, Option<String>)>, HostError> {
        let files = self.list_files(dir)?;
        let wanted = files.into_iter().filter(|(path, _)| path.ends_with(suffix));
        let hashed = wanted.map(|(path, link)| {
            if link.as_deref() == Some("/dev/null") {
                return (path, Some(hex(&Sha256::digest([]))));
            }
            let hash = hash_limited(&self.resolve(&path), limit).map_err(|error| {
                let path = path.clone();
                self.record(HostError::File { path, error })
            });
            (path, hash.ok())
        });
        Ok(hashed.collect())
    }

    /// あるか。権限が無いなどで分からないときは「ある」とし、読むところで失敗にする
    pub fn exists(&self, path: &'static str) -> bool {
        !absent(&self.resolve(path))
    }

    /// 最後に書き換えられた時刻。無ければ `None`
    pub fn modified(&self, path: &'static str) -> Option<SystemTime> {
        fs::metadata(self.resolve(path)).ok()?.modified().ok()
    }

    /// `dir/*/file` を全部読み、フォルダの名前と中身を返す。
    ///
    /// 名前はサーバーの中のデータなので、コマンドの引数に使わない。読めないものは記録して飛ばす
    pub fn read_in_subdirs(
        &self,
        dir: &'static str,
        file: &'static str,
        limit: u64,
    ) -> Result<Vec<(String, String)>, HostError> {
        let failed = |path: String, error: String| self.record(HostError::File { path, error });
        let entries =
            fs::read_dir(self.resolve(dir)).map_err(|e| failed(dir.to_owned(), e.to_string()))?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| failed(dir.to_owned(), e.to_string()))?;
            if !entry.path().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            match read_limited(&entry.path().join(file), limit) {
                Ok(text) => out.push((name, text)),
                Err(error) => {
                    failed(format!("{dir}/{name}/{file}"), error);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// `dir` の直下で、名前が `suffix` で終わるファイルを全部読む
    pub fn read_matching(
        &self,
        dir: &'static str,
        suffix: &'static str,
        limit: u64,
    ) -> Result<Vec<String>, HostError> {
        self.list_files(dir)?
            .iter()
            .filter(|(path, _)| path.ends_with(suffix))
            .map(|(path, _)| {
                read_limited(&self.resolve(path), limit).map_err(|error| {
                    let path = path.clone();
                    self.record(HostError::File { path, error })
                })
            })
            .collect()
    }

    /// `dir` の直下の `<名前><suffix>` を全部読み、名前と中身を返す。読めないものは `None`。
    ///
    /// リンクなら先を読む。先の中身は、その持ち主が自由に決められる。報告に生のまま入れず、
    /// 形を確かめた値だけを残す
    pub fn read_named(
        &self,
        dir: &'static str,
        suffix: &'static str,
        limit: u64,
    ) -> Result<Vec<(String, Option<String>)>, HostError> {
        let files = self.list_files(dir)?;
        let named = files.iter().filter_map(|(path, _)| {
            let name = path.rsplit('/').next()?.strip_suffix(suffix)?;
            let text = read_limited(&self.resolve(path), limit).map_err(|error| {
                let path = path.clone();
                self.record(HostError::File { path, error })
            });
            Some((name.to_owned(), text.ok()))
        });
        Ok(named.collect())
    }

    /// `dir` の直下にある、フォルダでないもののパスと、リンクならその先。
    ///
    /// `dir` が無いか、それ自体がリンクなら空 (同じものを 2 回数えない)
    pub fn list_files(
        &self,
        dir: &'static str,
    ) -> Result<Vec<(String, Option<String>)>, HostError> {
        let root = self.resolve(dir);
        if !fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let failed = |e: std::io::Error| {
            self.record(HostError::File {
                path: dir.to_owned(),
                error: e.to_string(),
            })
        };
        let mut out = Vec::new();
        for entry in fs::read_dir(root).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            if entry.file_type().map_err(failed)?.is_dir() {
                continue;
            }
            let link = fs::read_link(entry.path()).ok();
            out.push((
                format!("{dir}/{}", entry.file_name().to_string_lossy()),
                link.map(|l| l.to_string_lossy().into_owned()),
            ));
        }
        out.sort();
        Ok(out)
    }

    /// ユーザーのホームにあるファイルを読む。無ければ `None`。
    ///
    /// 中身はそのユーザーが自由に決められ、ほかのファイルへのリンクのこともある。
    /// 報告に生のまま入れず、形を確かめた値だけを残す
    pub fn read_home(&self, home: &str, file: &'static str, limit: u64) -> Option<String> {
        if !home.starts_with('/') {
            return None;
        }
        let path = self.resolve(home).join(file);
        if absent(&path) {
            return None;
        }
        read_limited(&path, limit)
            .map_err(|error| {
                let path = format!("{}/{file}", home.trim_end_matches('/'));
                self.record(HostError::File { path, error })
            })
            .ok()
    }

    /// `dir/*/sub/*` に当たるもののうち、いちばん新しい時刻
    pub fn newest_modified(&self, dir: &'static str, sub: &'static str) -> Option<SystemTime> {
        fs::read_dir(self.resolve(dir))
            .ok()?
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_dir(entry.path().join(sub)).ok())
            .flatten()
            .filter_map(|file| file.ok()?.metadata().ok()?.modified().ok())
            .max()
    }

    /// プロセスの実行ファイルの場所 (`/proc/<pid>/exe` の指す先)。プロセスの名前 (comm) は誰でも
    /// 好きに付けられるが、こちらはカーネルが決めるので偽れない。消されたファイルなら終わりに
    /// ` (deleted)` が付く。読めなければ `None`
    pub fn process_exe(&self, pid: u32) -> Option<String> {
        let link = fs::read_link(self.resolve(&format!("/proc/{pid}/exe"))).ok()?;
        Some(clean(&link.to_string_lossy(), 200))
    }

    /// 終わったら消える作業用のフォルダ (自分だけが読める)
    pub fn temp_dir(&self) -> Result<tempfile::TempDir, HostError> {
        tempfile::Builder::new()
            .prefix("hell-audit-")
            .tempdir()
            .map_err(|e| {
                self.record(HostError::File {
                    path: "作業用のフォルダ".into(),
                    error: e.to_string(),
                })
            })
    }

    /// 作業用のフォルダにコマンドが書いたファイルを読む
    pub fn read_temp(
        &self,
        dir: &tempfile::TempDir,
        name: &'static str,
        limit: u64,
    ) -> Result<String, HostError> {
        read_limited(&dir.path().join(name), limit).map_err(|error| {
            self.record(HostError::File {
                path: name.to_owned(),
                error,
            })
        })
    }

    fn resolve(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn record(&self, error: HostError) -> HostError {
        let (what, text) = match &error {
            HostError::Command { program, error } => (program.clone(), error.to_string()),
            HostError::File { path, error } => (path.clone(), error.clone()),
        };
        self.errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(CollectionError {
                what: clean(&what, 200),
                error: clean(&text, 300),
            });
        error
    }

    pub(crate) fn take_errors(&self) -> Vec<CollectionError> {
        std::mem::take(&mut *self.errors.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// 名前付きパイプやデバイスを開いて止まらないように、ふつうのファイルだけを開く
/// UTF-8 ならそのまま (写さない)、違えば壊れた所を置き換える
fn to_text(data: Vec<u8>) -> String {
    String::from_utf8(data).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// ふつうのファイルだけを開く。名前付きパイプやデバイスで止まらない。監査サーバーも、
/// 報告や設定を読むのに使う
pub fn open_regular(path: &Path) -> Result<File, String> {
    let check = |meta: std::io::Result<fs::Metadata>| match meta {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err("ふつうのファイルでない".to_owned()),
        Err(e) => Err(e.to_string()),
    };
    check(fs::metadata(path))?;
    // 確かめてから開くまでの間に差し替えられても止まらないように、待たずに開いてもう一度確かめる
    let file = File::options()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(|e| e.to_string())?;
    check(file.metadata())?;
    Ok(file)
}

/// 無いと言い切れるか。途中のフォルダを見られないときなどは、言い切れない
fn absent(path: &Path) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    fs::metadata(path).is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_limited(path: &Path, limit: u64) -> Result<String, String> {
    let file = open_regular(path)?;
    let mut hash = Sha256::new();
    let mut reader = file.take(limit.saturating_add(1));
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        let Some(read) = buffer.get(..n).filter(|r| !r.is_empty()) else {
            break;
        };
        total += read.len() as u64;
        hash.update(read);
    }
    if total > limit {
        return Err(format!("大きさが上限 ({limit} バイト) を超えた"));
    }
    Ok(hex(&hash.finalize()))
}

fn read_limited(path: &Path, limit: u64) -> Result<String, String> {
    let file = open_regular(path)?;
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > limit {
        return Err(format!("大きさが上限 ({limit} バイト) を超えた"));
    }
    Ok(to_text(data))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::module::{Interval, Privilege};
    use crate::os::OsFamily;
    use crate::testing::{FakeHost, FakeRunner};

    static MANIFEST: Manifest = Manifest {
        id: "t",
        version: 1,
        title: "t",
        commands: &[],
        families: &[OsFamily::Debian],
        privilege: Privilege::Root,
        interval: Interval::Daily,
    };

    #[test]
    fn tail_drops_the_cut_line_and_keeps_bad_bytes_visible() {
        let host = FakeHost::new(&[("/log", "first line\nsecond\nthird\n")]).unwrap();
        let ctx = host.ctx(Arc::new(FakeRunner::new()), &MANIFEST);
        assert_eq!(
            ctx.read_tail("/log", 100).unwrap(),
            ("first line\nsecond\nthird\n".to_owned(), false)
        );
        // 終わりの 12 バイトは "cond\nthird\n" の前の 1 文字から。頭の欠けた行は捨てる
        assert_eq!(
            ctx.read_tail("/log", 12).unwrap(),
            ("third\n".to_owned(), true)
        );
        assert_eq!(to_text(vec![b'a', 0xff, b'b']), "a\u{fffd}b");
    }
}
