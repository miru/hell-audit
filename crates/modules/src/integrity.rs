//! パッケージのファイルの改ざんと、どのパッケージのものでもないシステムのファイル。
//!
//! 比べる相手はサーバーの中のパッケージの記録なので、root を取った相手には書き換えられる。
//! 気付くきっかけとして使い、無いことの証明には使わない。

use std::collections::BTreeSet;
use std::time::Duration;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};

pub struct Integrity;

static MANIFEST: Manifest = Manifest {
    id: "integrity",
    version: 1,
    title: "パッケージのファイルの改ざん、持ち主の無いファイル",
    commands: &["dpkg", "dpkg-divert", "rpm"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

/// 全部のファイルの中身を読むので、時間がかかる
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
/// 報告に入れるパスの数の上限。数そのものは `counts` に残る
pub(crate) const MAX_PATHS: usize = 500;

/// 持ち主の無いファイルを探す場所。プログラムか、自動で動く設定が入る所
const UNOWNED_DIRS: [&str; 10] = [
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib/systemd/system",
    "/usr/lib/systemd/user",
    "/usr/lib/systemd/system-generators",
    "/usr/lib/x86_64-linux-gnu/security",
    "/usr/lib/aarch64-linux-gnu/security",
    "/usr/lib64/security",
    "/usr/lib/udev/rules.d",
    "/usr/share/polkit-1/rules.d",
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 持ち主が無くてよいと確かめたファイル。パスの全体が同じものだけを外す。
    /// フォルダごと外す書き方は無い (増えたファイルに気付けなくなるため)
    expected_unowned: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// 中身がパッケージと違う
    pub modified: Paths,
    pub missing: Paths,
    /// 中身が違う設定ファイル。ふだんの設定でも変わる
    pub config_modified: Paths,
    /// どのパッケージのものでもない
    pub unowned: Paths,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Paths {
    pub count: usize,
    /// 多いときは先頭だけ
    pub paths: BTreeSet<String>,
}

impl Paths {
    pub(crate) fn from_all(all: BTreeSet<String>) -> Self {
        Paths {
            count: all.len(),
            paths: all.into_iter().take(MAX_PATHS).collect(),
        }
    }

    fn without(mut self, expected: &BTreeSet<String>) -> Self {
        let before = self.paths.len();
        self.paths.retain(|path| !expected.contains(path));
        self.count = self.count.saturating_sub(before - self.paths.len());
        self
    }
}

impl Module for Integrity {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        let tool = match host.os().family {
            OsFamily::Rhel => "rpm",
            _ => "dpkg",
        };
        if host.has_command(tool) {
            Availability::Ready
        } else {
            Availability::Missing(format!("{tool} が入っていない"))
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let big = |spec: CommandSpec| spec.timeout(VERIFY_TIMEOUT).max_output(MAX_OUTPUT);
        let (verify, owned) = if host.os().family == OsFamily::Rhel {
            // パッケージに付いている確かめのスクリプトは動かさない
            let verify = CommandSpec::new("rpm")
                .args(["-Va", "--nodeps", "--noscripts"])
                .ok_codes(&[0, 1]);
            let owned = CommandSpec::new("rpm").args(["-qa", "--list"]);
            (host.run(big(verify))?.stdout, host.run(big(owned))?.stdout)
        } else {
            let verify = CommandSpec::new("dpkg").arg("--verify").ok_codes(&[0, 1]);
            let verify = host.run(big(verify))?.stdout;
            let lists = host.read_matching("/var/lib/dpkg/info", ".list", 16 * 1024 * 1024)?;
            // 空なら、全部のファイルに持ち主が無いことになってしまう
            if lists.is_empty() {
                return Err(ModuleError::Parse("dpkg のファイルの一覧が無い".into()));
            }
            let mut owned = lists.join("\n");
            let diverted = host
                .run(CommandSpec::new("dpkg-divert").arg("--list"))?
                .stdout;
            for line in diverted.lines() {
                // `diversion of 元 to 先 by パッケージ`
                let words: Vec<&str> = line.split(' ').collect();
                if let Some(at) = words.iter().position(|w| *w == "of")
                    && let (Some(from), Some(to)) = (words.get(at + 1), words.get(at + 3))
                {
                    owned.push_str(&format!("\n{from}\n{to}"));
                }
            }
            (verify, owned)
        };
        let mut found: Vec<(String, Option<String>)> = Vec::new();
        for dir in UNOWNED_DIRS {
            found.extend(host.list_files(dir)?);
        }
        Ok(RawOutput::new()
            .with("verify", verify)
            .with("owned", owned)
            .with("found", serde_json::to_string(&found)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let (mut modified, mut missing, mut config_modified) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for line in raw.require("verify")?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let (kind, config, path) = parse_verify(line)
                .ok_or_else(|| ModuleError::Parse(format!("確かめの行: {}", clean(line, 100))))?;
            let path = clean(path, 300);
            match kind {
                Kind::Missing if !config => missing.insert(path),
                Kind::Content if config => config_modified.insert(path),
                Kind::Content => modified.insert(path),
                // 権限と時刻だけの違いと、消した設定ファイル
                Kind::Missing | Kind::Other => false,
            };
        }

        let mut owned: BTreeSet<String> = BTreeSet::new();
        for path in raw.require("owned")?.lines() {
            owned.insert(path.to_owned());
            // /bin などは /usr の下へのリンクで、古い書き方のままのパッケージがある
            if ["/bin/", "/sbin/", "/lib/", "/lib64/"]
                .iter()
                .any(|p| path.starts_with(p))
            {
                owned.insert(format!("/usr{path}"));
            }
        }
        if !owned.iter().any(|p| p.starts_with("/usr/bin/")) {
            return Err(ModuleError::Parse("パッケージのファイルの一覧".into()));
        }
        let found: Vec<(String, Option<String>)> = serde_json::from_str(raw.require("found")?)?;
        let unowned: BTreeSet<String> = found
            .into_iter()
            .filter(|(path, link)| {
                let alternative = link
                    .as_deref()
                    .is_some_and(|l| l.starts_with("/etc/alternatives/"));
                !alternative && !owned.contains(path)
            })
            .map(|(path, _)| clean(&path, 300))
            .collect();

        let data = Data {
            modified: Paths::from_all(modified),
            missing: Paths::from_all(missing),
            config_modified: Paths::from_all(config_modified),
            unowned: Paths::from_all(unowned),
        };
        let count = |p: &Paths| u32::try_from(p.count).ok();
        Ok(Facts::new(&data)?
            .metric("modified_package_files", count(&data.modified))
            .metric("unowned_files", count(&data.unowned)))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let policy: Policy = input.policy()?;
        let expected = |data: Data| Data {
            unowned: data.unowned.without(&policy.expected_unowned),
            ..data
        };
        let data = expected(input.facts.typed()?);
        let before: Option<Data> = input.previous().map(expected);
        let mut out = Vec::new();
        for (code, what, now, old, new_severity) in [
            (
                "package_file_modified",
                "中身がパッケージと違うファイル",
                &data.modified,
                before.as_ref().map(|b| &b.modified),
                Severity::Warning,
            ),
            (
                "unowned_system_file",
                "どのパッケージのものでもないファイル",
                &data.unowned,
                before.as_ref().map(|b| &b.unowned),
                Severity::Warning,
            ),
            (
                "package_file_missing",
                "無くなったパッケージのファイル",
                &data.missing,
                before.as_ref().map(|b| &b.missing),
                Severity::Info,
            ),
            (
                "config_file_modified",
                "変わった設定ファイル",
                &data.config_modified,
                before.as_ref().map(|b| &b.config_modified),
                Severity::Info,
            ),
        ] {
            let new: Vec<&str> = match old {
                // 最初の報告は基準にするだけ
                None => Vec::new(),
                Some(old) => now
                    .paths
                    .difference(&old.paths)
                    .map(String::as_str)
                    .collect(),
            };
            if !new.is_empty() {
                let message = format!("{what}が増えた: {} 件 ({})", new.len(), sample(&new));
                out.push(Finding::new(new_severity, code, "", message));
            } else if now.count > 0 && new_severity == Severity::Warning {
                let all: Vec<&str> = now.paths.iter().map(String::as_str).collect();
                let message = format!("{what}: {} 件 ({})", now.count, sample(&all));
                out.push(Finding::new(Severity::Info, code, "", message));
            }
        }
        Ok(out)
    }
}

pub(crate) fn sample(paths: &[&str]) -> String {
    let shown: Vec<&str> = paths.iter().take(20).copied().collect();
    let more = if paths.len() > shown.len() {
        " …"
    } else {
        ""
    };
    format!("{}{more}", shown.join("、"))
}

#[derive(Clone, Copy)]
enum Kind {
    Content,
    Missing,
    Other,
}

/// `S.5....T.  c /etc/x` か `missing   c /etc/x`。dpkg と rpm で同じ形。
/// 3 文字目の `5` が、中身の違い
fn parse_verify(line: &str) -> Option<(Kind, bool, &str)> {
    let (status, rest) = line.split_once(' ')?;
    let rest = rest.trim_start();
    let (config, path) = match rest.split_once(' ') {
        // c は設定ファイル。ほかに d (文書)、g (作られるもの) などがある
        Some((mark, path)) if mark.len() == 1 => (mark == "c", path.trim_start()),
        _ => (false, rest),
    };
    if !path.starts_with('/') {
        return None;
    }
    let kind = match status {
        "missing" => Kind::Missing,
        _ if status.len() != 9 => return None,
        _ if status.as_bytes().get(2) == Some(&b'5') => Kind::Content,
        _ => Kind::Other,
    };
    Some((kind, config, path))
}
