//! 外部コマンドの実行。
//!
//! agent は root で動くので、次のことをここで必ず守る。
//!
//! - シェルを通さない。プログラム名はコードに書かれた文字列だけ
//! - 探す場所は決まったフォルダだけ。呼び出し元の `PATH` や環境変数は、`env` に書いたもののほかは引き継がない
//! - 時間と出力の大きさに上限を置き、超えたら子孫のプロセスごと止める

use std::ffi::OsString;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

/// コマンドを探す場所。この順に見る
const SEARCH_DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// プロセスが終わったあと、出力の残りを待つ時間
const DRAIN: Duration = Duration::from_secs(2);
/// 子を始めるのは 1 つずつにする。macOS では、パイプを作ってから「子に引き継がない」印を付けるまでに間があり、
/// その間に別のスレッドが始めた子がパイプを開いたままにすると、出力が終わらない
static SPAWN: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct CommandSpec {
    /// プログラム名。外から来た値を入れられないように `&'static str` にしている
    pub program: &'static str,
    pub args: Vec<OsString>,
    /// 決まった環境変数のほかに渡すもの
    pub env: Vec<(&'static str, OsString)>,
    pub timeout: Duration,
    /// 標準出力の上限 (バイト)
    pub max_output: usize,
    /// 成功とみなす終了コード
    pub ok_codes: &'static [i32],
    /// 1 回の収集の中で、同じコマンドを動かすほかのモジュールと結果を分け合う ([`Shared`])。
    /// 何度動かしても同じ答えになる、読むだけのコマンドに付ける
    pub shared: bool,
}

impl CommandSpec {
    pub fn new(program: &'static str) -> Self {
        CommandSpec {
            program,
            args: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(120),
            max_output: 8 * 1024 * 1024,
            ok_codes: &[0],
            shared: false,
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I: IntoIterator<Item = S>, S: Into<OsString>>(mut self, args: I) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, name: &'static str, value: impl Into<OsString>) -> Self {
        self.env.push((name, value.into()));
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn max_output(mut self, bytes: usize) -> Self {
        self.max_output = bytes;
        self
    }

    pub fn ok_codes(mut self, codes: &'static [i32]) -> Self {
        self.ok_codes = codes;
        self
    }

    /// [`CommandSpec::shared`] にする
    pub fn shared(mut self) -> Self {
        self.shared = true;
        self
    }
}

/// `shared` のコマンドの結果を、1 回の収集の間だけ覚えておく。カーネルのログ (遮断の多い
/// サーバーでは大きい) や `nginx -T` を、2 つのモジュールが別々に動かさないため。
/// 覚えるのは `shared` のものだけで、ほかはそのまま渡す
pub struct Shared {
    inner: std::sync::Arc<dyn Runner>,
    seen: std::sync::Mutex<Vec<(SharedKey, Result<CommandOutput, RunError>)>>,
}

type SharedKey = (
    &'static str,
    Vec<OsString>,
    Vec<(&'static str, OsString)>,
    usize,
    &'static [i32],
);

impl Shared {
    pub fn new(inner: std::sync::Arc<dyn Runner>) -> Self {
        Shared {
            inner,
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Runner for Shared {
    fn find(&self, program: &str) -> bool {
        self.inner.find(program)
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunError> {
        if !spec.shared {
            return self.inner.run(spec);
        }
        let key = (
            spec.program,
            spec.args.clone(),
            spec.env.clone(),
            spec.max_output,
            spec.ok_codes,
        );
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, result)) = seen.iter().find(|(k, _)| *k == key) {
            return result.clone();
        }
        let result = self.inner.run(spec);
        seen.push((key, result.clone()));
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RunError {
    #[error("コマンドが無い")]
    NotFound,
    #[error("モジュールの宣言に無いコマンド")]
    NotDeclared,
    #[error("{0} 秒以内に終わらなかった")]
    Timeout(u64),
    #[error("出力が上限 ({0} バイト) を超えた")]
    TooMuchOutput(usize),
    #[error("終了コード {code}: {stderr}")]
    Failed { code: i32, stderr: String },
    #[error("シグナルで終わった")]
    Signaled,
    #[error("{0}")]
    Io(String),
}

pub trait Runner: Send + Sync {
    fn find(&self, program: &str) -> bool;
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunError>;
}

/// 実際にコマンドを動かす
#[derive(Debug, Default)]
pub struct SystemRunner;

impl SystemRunner {
    fn resolve(program: &str) -> Option<PathBuf> {
        if program.is_empty() || program.contains('/') {
            return None;
        }
        SEARCH_DIRS
            .iter()
            .map(|dir| PathBuf::from(dir).join(program))
            .find(|path| path.is_file())
    }
}

impl Runner for SystemRunner {
    fn find(&self, program: &str) -> bool {
        Self::resolve(program).is_some()
    }

    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunError> {
        let path = Self::resolve(spec.program).ok_or(RunError::NotFound)?;
        let io = |e: std::io::Error| RunError::Io(e.to_string());
        let mut command = Command::new(path);
        command
            .args(&spec.args)
            .env_clear()
            .env("PATH", SEARCH_DIRS.join(":"))
            .env("LC_ALL", "C.UTF-8")
            .env("LANG", "C.UTF-8")
            .env("HOME", "/")
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // 自分のプロセスグループに入れて、時間切れのときに子孫ごと止められるようにする
            .process_group(0);
        let started = {
            let _one_at_a_time = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
            command.spawn()
        };
        let mut child = started.map_err(io)?;

        let deadline = Instant::now() + spec.timeout;
        let stdout = child
            .stdout
            .take()
            .map(|s| read_limited(s, spec.max_output));
        let stderr = child.stderr.take().map(|s| read_limited(s, 64 * 1024));

        let Some(status) = wait_until(&mut child, deadline).map_err(io)? else {
            kill_group(&mut child);
            return Err(RunError::Timeout(spec.timeout.as_secs()));
        };
        let collected = (receive(stdout), receive(stderr));
        let (Some(stdout), Some(stderr)) = collected else {
            kill_group(&mut child);
            return Err(RunError::Io("出力を開いたままのプロセスが残った".into()));
        };
        let code = status.code().ok_or(RunError::Signaled)?;
        let stderr = String::from_utf8_lossy(&stderr.data).into_owned();
        if !spec.ok_codes.contains(&code) {
            return Err(RunError::Failed {
                code,
                stderr: crate::text::clean(&stderr, 200),
            });
        }
        // 途中で切れた一覧を全部と取り違えないように、超えたら失敗にする
        if stdout.truncated {
            return Err(RunError::TooMuchOutput(spec.max_output));
        }
        Ok(CommandOutput {
            code,
            stdout: String::from_utf8_lossy(&stdout.data).into_owned(),
            stderr,
        })
    }
}

struct Collected {
    data: Vec<u8>,
    truncated: bool,
}

/// 別のスレッドで読む。上限を超えた分は読み捨てる (パイプが詰まって相手が止まらないように)
fn read_limited(mut stream: impl Read + Send + 'static, limit: usize) -> Receiver<Collected> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut data = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = limit.saturating_sub(data.len());
            data.extend(buf.iter().take(n.min(room)));
            truncated |= n > room;
        }
        // 受け手が時間切れで去っていることもある
        let _ = tx.send(Collected { data, truncated });
    });
    rx
}

fn receive(rx: Option<Receiver<Collected>>) -> Option<Collected> {
    rx?.recv_timeout(DRAIN).ok()
}

fn wait_until(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    let mut pause = Duration::from_millis(2);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        thread::sleep(pause.min(left));
        pause = (pause * 2).min(Duration::from_millis(100));
    }
}

fn kill_group(child: &mut Child) {
    use rustix::process::{Pid, Signal, kill_process_group};
    if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_commands_run_once_per_collection() {
        use crate::testing::FakeRunner;
        let fake = std::sync::Arc::new(FakeRunner::new().on("journalctl", 0, "x"));
        let runner = Shared::new(fake.clone());
        let log = CommandSpec::new("journalctl").arg("_TRANSPORT=kernel");
        for _ in 0..2 {
            assert_eq!(runner.run(&log.clone().shared()).unwrap().stdout, "x");
        }
        // 引数が違えば別のもの、shared でなければ毎回動かす
        runner
            .run(&CommandSpec::new("journalctl").arg("-u").shared())
            .unwrap();
        runner.run(&log).unwrap();
        runner.run(&log).unwrap();
        assert_eq!(fake.calls().len(), 4);
    }

    fn sh(script: &str) -> CommandSpec {
        CommandSpec::new("sh").args(["-c", script])
    }

    #[test]
    fn returns_output_and_code() {
        let out = SystemRunner
            .run(&sh("echo hi; echo no >&2; exit 3").ok_codes(&[3]))
            .unwrap();
        assert_eq!(
            (out.code, out.stdout.as_str(), out.stderr.as_str()),
            (3, "hi\n", "no\n")
        );
        assert_eq!(
            SystemRunner.run(&sh("echo bad >&2; exit 1")),
            Err(RunError::Failed {
                code: 1,
                stderr: "bad".into()
            })
        );
    }

    #[test]
    fn does_not_pass_on_the_environment() {
        let out = SystemRunner.run(&CommandSpec::new("env")).unwrap();
        let mut names: Vec<_> = out
            .stdout
            .lines()
            .filter_map(|l| l.split('=').next())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["HOME", "LANG", "LC_ALL", "PATH"]);
    }

    #[test]
    fn only_looks_in_fixed_directories() {
        assert!(!SystemRunner.find("/bin/sh"));
        assert!(!SystemRunner.find("../bin/sh"));
        assert!(!SystemRunner.find(""));
        assert_eq!(
            SystemRunner.run(&CommandSpec::new("hell-audit-no-such-command")),
            Err(RunError::NotFound)
        );
    }

    #[test]
    fn stops_the_whole_group_on_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let script = format!("(sleep 2; echo late > '{}') & sleep 30", mark.display());
        let started = Instant::now();
        let result = SystemRunner.run(&sh(&script).timeout(Duration::from_millis(300)));
        assert_eq!(result, Err(RunError::Timeout(0)));
        assert!(started.elapsed() < Duration::from_secs(2));
        thread::sleep(Duration::from_millis(2500));
        assert!(!mark.exists(), "時間切れのあとも子のプロセスが動いていた");
    }

    #[test]
    fn refuses_truncated_output() {
        let result = SystemRunner.run(&sh("head -c 100000 /dev/zero").max_output(1000));
        assert_eq!(result, Err(RunError::TooMuchOutput(1000)));
    }

    #[test]
    fn does_not_hang_on_a_child_that_keeps_the_pipe() {
        let started = Instant::now();
        let result = SystemRunner.run(&sh("sleep 20 & exit 0"));
        assert!(matches!(result, Err(RunError::Io(_))));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// 別のスレッドで動かした子が、こちらのパイプを引き継いで開いたままにしないこと
    #[test]
    fn parallel_commands_do_not_share_pipes() {
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        let out = SystemRunner.run(&sh("echo hi"));
                        assert_eq!(out.map(|o| o.stdout), Ok("hi\n".into()));
                    }
                });
                // DRAIN より長く残る子。上のコマンドのパイプを引き継いでいれば、その出力が終わらない
                scope.spawn(|| SystemRunner.run(&sh("sleep 3")).unwrap());
            }
        });
    }
}
