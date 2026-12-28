//! AIDE で見る、パッケージに入っていないファイルの改ざん (設定、置いたプログラム、鍵など)。
//!
//! 設定と基準は role が置く。基準は人が理由を付けて作り直し、その記録を一緒に残す。
//! 基準も記録もサーバーの中にあるので、root を取った相手には書き換えられる。
//!
//! 別の道具が AIDE をもう使っているサーバーでは、role がその基準と記録へのリンクを置く。ここでは読むだけで、
//! 基準を作り直すのはその道具のまま。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::time::Duration;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::integrity::{MAX_PATHS, sample};

pub struct Aide;

static MANIFEST: Manifest = Manifest {
    id: "aide",
    version: 1,
    title: "基準から変わったファイル (AIDE)",
    commands: &["aide", "sha256sum"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

const CONFIG: &str = "/etc/hell-audit/aide-json.conf";
const BASELINE: &str = "/var/lib/hell-audit/aide/aide.db.gz";
const ACCEPTED: &str = "/var/lib/hell-audit/aide/accepted.log";
const TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
/// 種類ごとに載せるパスの長さの合計。長い名前で、報告を大きくさせない
const MAX_PATH_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub added: Changes,
    pub removed: Changes,
    pub changed: Changes,
    /// 基準と今で、比べられる属性が違うもの。中身を読めなかったときなどに出る。
    /// AIDE はこれだけでは差分の件数に入れず、終了コードも 0 になる
    pub uncompared: Changes,
    /// 読めなかったものがあると AIDE が言っている行 (標準エラー出力)
    pub warnings: Warnings,
    /// 基準のファイルの SHA-256
    pub baseline: String,
    /// その基準にしたときの記録。無ければ、決まった手順のほかで変わっている
    pub accepted: Option<Accepted>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Warnings {
    pub count: usize,
    pub first: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Accepted {
    pub time: String,
    pub user: String,
    pub reason: String,
}

/// 同じ種類の差分
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Changes {
    pub count: usize,
    /// 全部の差分の中身のハッシュ。載せきれなかったものの入れ替わりも、これで分かる
    pub digest: String,
    /// パスと、その差分の中身のハッシュ。多いときは先頭だけ。
    /// 読めない文字があって、同じかどうかを言えないものは、ハッシュを空にする
    pub paths: BTreeMap<String, String>,
}

/// AIDE の JSON。0.18 の AIDE は、ファイル名の `"` をそのまま書くので、細工した名前で続きを
/// 書き換えられる。本物の差分をほかの項目の中に逃がせないように、AIDE が書く項目を全部並べ、
/// 知らない項目、2 度出た項目、形の違う値があれば失敗にする
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    number_of_entries: Counts,
    #[serde(default)]
    added: Pairs<String>,
    #[serde(default)]
    removed: Pairs<String>,
    #[serde(default)]
    changed: Pairs<String>,
    #[serde(default)]
    details: Pairs<Pairs<Detail>>,
    #[serde(default, rename = "databases")]
    _databases: Pairs<Pairs<Value>>,
    #[serde(default)]
    different_attributes: Pairs<String>,
    #[serde(default, rename = "outline")]
    _outline: String,
    #[serde(default, rename = "start_time")]
    _start_time: String,
    #[serde(default, rename = "end_time")]
    _end_time: String,
    #[serde(default, rename = "aide_version")]
    _aide_version: String,
    #[serde(default, rename = "run_time_seconds")]
    _run_time_seconds: i64,
    #[serde(default, rename = "report_level")]
    _report_level: String,
    #[serde(default, rename = "config_version")]
    _config_version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    total: u64,
    #[serde(default)]
    added: usize,
    #[serde(default)]
    removed: usize,
    #[serde(default)]
    changed: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Detail {
    old: Option<Value>,
    new: Option<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Value {
    Number(i64),
    Text(String),
    List(Vec<String>),
}

/// JSON のオブジェクトを、書かれた順の組で持つ。読めない文字を置き換えて同じになった名前も、別に数える
#[derive(Serialize)]
struct Pairs<T>(Vec<(String, T)>);

impl<T> Default for Pairs<T> {
    fn default() -> Self {
        Pairs(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Pairs<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Read<T> {
            type Value = Pairs<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("オブジェクト")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs<T>, A::Error> {
                let mut out = Vec::new();
                while let Some(pair) = map.next_entry()? {
                    out.push(pair);
                }
                Ok(Pairs(out))
            }
        }
        deserializer.deserialize_map(Read(PhantomData))
    }
}

/// 読めない文字は実行した時点で 1 つの記号に置き換わっていて、違いが分からない。空を返す
fn digest(value: &impl Serialize) -> Option<String> {
    let text = serde_json::to_string(value).ok()?;
    if text.contains(char::REPLACEMENT_CHARACTER) {
        return Some(String::new());
    }
    let hash = Sha256::digest(text);
    Some(hash.iter().map(|b| format!("{b:02x}")).collect())
}

impl Changes {
    fn new(mut all: Vec<(&String, String)>) -> Option<Self> {
        all.sort();
        let count = all.len();
        let digest = digest(&all)?;
        let (mut paths, mut size) = (BTreeMap::new(), 0);
        for (path, mut hash) in all.into_iter().take(MAX_PATHS) {
            let path = clean(path, 300);
            size += path.len();
            if size > MAX_PATH_BYTES {
                break;
            }
            hash.truncate(16);
            paths.insert(path, hash);
        }
        Some(Changes {
            count,
            digest,
            paths,
        })
    }
}

impl Warnings {
    fn parse(text: &str) -> Self {
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("WARNING:") || l.starts_with("ERROR:"))
            // リンク先が無いだけで、リンクそのものは比べている
            .filter(|l| !l.starts_with("WARNING: Dead symlink detected at "))
            .collect();
        Warnings {
            count: lines.len(),
            first: lines.iter().take(3).map(|l| clean(l, 300)).collect(),
        }
    }
}

/// 件数と終了コード (1 増えた、2 消えた、4 変わった の和) が全部合うときだけ受け取る
fn parse(text: &str, code: &str) -> Option<[Changes; 4]> {
    // 0.18 は、名前の中の制御文字もそのまま書く。JSON としては読めないので、0.19 と同じ形に直す。
    // 改行は残す (文字列が行をまたぐ細工を、失敗にするため)
    let mut json = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && c != '\n' {
            json.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            json.push(c);
        }
    }
    let out: Output = serde_json::from_str(&json).ok()?;
    let counts = out.number_of_entries;
    if counts.total == 0 {
        return None;
    }
    let mut details: BTreeMap<&str, Vec<&Pairs<Detail>>> = BTreeMap::new();
    for (path, detail) in &out.details.0 {
        details.entry(path).or_default().push(detail);
    }
    let mut known = BTreeSet::new();
    let mut bits = 0;
    let mut lists = Vec::new();
    for (bit, entries, count) in [
        (1, &out.added.0, counts.added),
        (2, &out.removed.0, counts.removed),
        (4, &out.changed.0, counts.changed),
    ] {
        if entries.len() != count || !entries.iter().all(|(p, _)| p.starts_with('/')) {
            return None;
        }
        if count > 0 {
            bits |= bit;
        }
        let mut all = Vec::new();
        for (path, summary) in entries {
            known.insert(path.as_str());
            all.push((path, digest(&(summary, details.get(path.as_str())))?));
        }
        lists.push(Changes::new(all)?);
    }
    let mut all = Vec::new();
    for (path, attributes) in &out.different_attributes.0 {
        // ケーパビリティが付いたか消えたことは、拡張属性の違いとして changed にも出る
        if matches!(attributes.as_str(), "+caps" | "-caps") && known.contains(path.as_str()) {
            continue;
        }
        all.push((path, digest(attributes)?));
    }
    lists.push(Changes::new(all)?);
    let complete = details.keys().all(|path| known.contains(path));
    (complete && code == bits.to_string()).then_some(())?;
    lists.try_into().ok()
}

impl Module for Aide {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        // 設定があるのに aide や基準が無いときは、collect で失敗にする
        if host.exists(CONFIG) {
            Availability::Ready
        } else {
            Availability::Missing("AIDE を使う設定にしていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let hash = host
            .run(CommandSpec::new("sha256sum").arg(BASELINE))?
            .stdout;
        let check = CommandSpec::new("aide")
            .args(["--config", CONFIG, "--check"])
            .ok_codes(&[0, 1, 2, 3, 4, 5, 6, 7])
            .timeout(TIMEOUT)
            .max_output(MAX_OUTPUT);
        let check = host.run(check)?;
        let log = if host.exists(ACCEPTED) {
            host.read_tail(ACCEPTED, 64 * 1024)?.0
        } else {
            String::new()
        };
        Ok(RawOutput::new()
            .with("hash", hash)
            .with("code", check.code.to_string())
            .with("check", check.stdout)
            .with("warnings", check.stderr)
            .with("accepted", log))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let baseline = raw
            .require("hash")?
            .split_whitespace()
            .next()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| ModuleError::Parse("基準の SHA-256".into()))?
            .to_owned();
        let [added, removed, changed, uncompared] = parse(raw.require("check")?, raw.require("code")?)
            .ok_or_else(|| {
                ModuleError::Parse(
                    "aide の報告の件数か形が合わない。名前に \" や改行のあるファイルがあると、こうなる。\
                     基準を作り直すコマンド (role のものなら sudo /usr/local/sbin/hell-audit-aide-accept) の \
                     --check で探す"
                        .into(),
                )
            })?;
        // 時刻、ユーザー、SHA-256、理由をタブで区切った行
        let accepted = raw.require("accepted")?.lines().rev().find_map(|line| {
            let mut fields = line.splitn(4, '\t');
            let (time, user, hash) = (fields.next()?, fields.next()?, fields.next()?);
            (hash == baseline).then(|| Accepted {
                time: clean(time, 40),
                user: clean(user, 40),
                reason: clean(fields.next().unwrap_or_default(), 200),
            })
        });
        let total = u32::try_from(added.count + removed.count + changed.count).ok();
        let data = Data {
            added,
            removed,
            changed,
            uncompared,
            warnings: Warnings::parse(raw.require("warnings")?),
            baseline,
            accepted,
        };
        Ok(Facts::new(&data)?.metric("aide_differences", total))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let before: Option<Data> = input.previous();
        let mut out = Vec::new();
        match &data.accepted {
            None => out.push(Finding::new(
                Severity::Warning,
                "aide_baseline_unexplained",
                "",
                "AIDE の基準が、理由の記録が無いまま変わっている",
            )),
            Some(a) if before.as_ref().is_some_and(|b| b.baseline != data.baseline) => {
                let message = format!(
                    "AIDE の基準を作り直した: {} {} ({})",
                    a.time, a.user, a.reason
                );
                out.push(Finding::new(
                    Severity::Info,
                    "aide_baseline_updated",
                    "",
                    message,
                ));
            }
            Some(_) => {}
        }
        if data.uncompared.count > 0 {
            let all: Vec<&str> = data.uncompared.paths.keys().map(String::as_str).collect();
            let message = format!(
                "中身か権限を基準と比べられなかったファイル: {} 件 ({})。\
                 中身を読めなかったか、読んでいる間に変わった",
                data.uncompared.count,
                sample(&all)
            );
            out.push(Finding::new(
                Severity::Warning,
                "aide_not_compared",
                "attributes",
                message,
            ));
        }
        if data.warnings.count > 0 {
            let message = format!(
                "AIDE が読めなかったものがある: {} 件以上。{}",
                data.warnings.count,
                data.warnings.first.join(" / ")
            );
            out.push(Finding::new(
                Severity::Warning,
                "aide_not_compared",
                "files",
                message,
            ));
        }
        // 同じ基準での前の差分に無いものが、新しい変化
        let before = before.filter(|b| b.baseline == data.baseline);
        for (subject, what, now, old) in [
            (
                "added",
                "増えた",
                &data.added,
                before.as_ref().map(|b| &b.added),
            ),
            (
                "removed",
                "消えた",
                &data.removed,
                before.as_ref().map(|b| &b.removed),
            ),
            (
                "changed",
                "変わった",
                &data.changed,
                before.as_ref().map(|b| &b.changed),
            ),
        ] {
            if now.count == 0 {
                continue;
            }
            let new: Vec<&str> = now
                .paths
                .iter()
                .filter(|(path, hash)| {
                    hash.is_empty() || old.is_none_or(|o| o.paths.get(*path) != Some(*hash))
                })
                .map(|(path, _)| path.as_str())
                .collect();
            // 載せきれなかったものは、全体のハッシュでしか分からない
            let hidden = now.paths.len() < now.count
                && (now.digest.is_empty() || old.is_none_or(|o| o.digest != now.digest));
            out.push(if !new.is_empty() || hidden {
                let new = if new.is_empty() {
                    "載せきれなかったものの中に、前と違うものがある".to_owned()
                } else {
                    format!("前の報告に無いか、さらに変わったもの {}", sample(&new))
                };
                let message = format!("基準から{what}ファイル: {} 件。{new}", now.count);
                Finding::new(Severity::Warning, "aide_changed", subject, message)
            } else {
                let all: Vec<&str> = now.paths.keys().map(String::as_str).collect();
                let message = format!(
                    "基準から{what}ファイルを、まだ確かめていない: {} 件 ({})",
                    now.count,
                    sample(&all)
                );
                Finding::new(Severity::Info, "aide_unaccepted", subject, message)
            });
        }
        Ok(out)
    }
}
