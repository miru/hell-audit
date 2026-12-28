//! モジュールの試験のための、作りもののサーバー。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::host::HostCtx;
use crate::module::Manifest;
use crate::os::OsInfo;
use crate::runner::{CommandOutput, CommandSpec, RunError, Runner};

pub mod contract;

/// 見本の時刻。いつ動かしても同じ結果になるように、試験では今の時刻の代わりに使う
pub fn sample_time() -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
}

type Hook = Box<dyn Fn(&CommandSpec) + Send + Sync>;

/// 決めた出力を返すだけの Runner。`プログラム 引数…` の前方一致で選ぶ
#[derive(Default)]
pub struct FakeRunner {
    outputs: Vec<(String, Result<CommandOutput, RunError>)>,
    hook: Option<Hook>,
    calls: Mutex<Vec<String>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on(self, command: &str, code: i32, stdout: &str) -> Self {
        self.on_result(
            command,
            Ok(CommandOutput {
                code,
                stdout: stdout.to_owned(),
                stderr: String::new(),
            }),
        )
    }

    pub fn on_result(mut self, command: &str, result: Result<CommandOutput, RunError>) -> Self {
        self.outputs.push((command.to_owned(), result));
        self
    }

    /// 呼ばれたときにすること (結果のファイルを書くなど)
    pub fn hook(mut self, hook: impl Fn(&CommandSpec) + Send + Sync + 'static) -> Self {
        self.hook = Some(Box::new(hook));
        self
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Runner for FakeRunner {
    fn find(&self, program: &str) -> bool {
        self.outputs
            .iter()
            .any(|(c, _)| c.split(' ').next() == Some(program))
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunError> {
        let mut line = spec.program.to_owned();
        for arg in &spec.args {
            line.push(' ');
            line.push_str(&arg.to_string_lossy());
        }
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line.clone());
        if let Some(hook) = &self.hook {
            hook(spec);
        }
        // 長く書いたものほど優先する
        let best = self
            .outputs
            .iter()
            .filter(|(c, _)| line.starts_with(c.as_str()))
            .max_by_key(|(c, _)| c.len());
        match best {
            None => Err(RunError::NotFound),
            Some((_, Ok(out))) if !spec.ok_codes.contains(&out.code) => Err(RunError::Failed {
                code: out.code,
                stderr: String::new(),
            }),
            Some((_, result)) => result.clone(),
        }
    }
}

/// 作りもののファイルを置いたサーバー。`/proc/<pid>/exe` は、中身を指すリンクにする
pub struct FakeHost {
    dir: tempfile::TempDir,
    files: BTreeMap<String, String>,
}

impl FakeHost {
    pub fn new(files: &[(&str, &str)]) -> std::io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let files: BTreeMap<_, _> = files
            .iter()
            .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
            .collect();
        for (path, text) in &files {
            let target = dir.path().join(path.trim_start_matches('/'));
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if path.starts_with("/proc/") && path.ends_with("/exe") {
                std::os::unix::fs::symlink(text, target)?;
            } else {
                std::fs::write(target, text)?;
            }
        }
        Ok(FakeHost { dir, files })
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().to_owned()
    }

    pub fn os(&self) -> OsInfo {
        OsInfo::parse(
            self.files
                .get("/etc/os-release")
                .map(String::as_str)
                .unwrap_or_default(),
        )
    }

    pub fn ctx(&self, runner: Arc<dyn Runner>, manifest: &Manifest) -> HostCtx {
        HostCtx::new(self.os(), self.root(), runner, manifest)
    }
}
