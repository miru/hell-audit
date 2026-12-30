//! モジュールの決まりを守っているかの確かめ。決まりの説明は `docs/module-dev_ja.md`。
//!
//! [`check`] は、見本の出力が無くても分かることを、組み込んだモジュールの全部について見る。
//! [`Sample`] は、決めた出力で集めてから判定するまでを通し、守っていない決まりを全部挙げる。

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use serde_json::{Value, json};

use super::{FakeHost, FakeRunner, sample_time};
use crate::collect::Collector;
use crate::finding::Finding;
use crate::module::{EvalInput, Facts, Layer, Module, ModuleError, RawOutput, is_external_id};
use crate::report::{Outcome, Report, SCHEMA};
use crate::runner::{Runner, Shared};

/// 1 つのモジュールの事実の大きさの上限 (バイト)。報告の全体の上限は
/// [`crate::report::MAX_REPORT_BYTES`]
pub const MAX_FACTS_BYTES: usize = 128 * 1024;

const OS_RELEASE: &str = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\n";

/// 見本の出力が無くても分かる決まり。守っていないものの一覧を返す (空なら合格)
pub fn check(module: &dyn Module, layer: Layer) -> Vec<String> {
    let m = module.manifest();
    let mut out = Vec::new();
    let mut rule = |ok: bool, text: &str| {
        if !ok {
            out.push(format!("{}: {text}", m.id));
        }
    };
    let id_ok = m.id.len() <= 40
        && m.id.starts_with(|c: char| c.is_ascii_lowercase())
        && !m.id.ends_with('-')
        && m.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    rule(
        id_ok,
        "id は英小文字で始め、英小文字、数字、- だけで 40 字まで",
    );
    rule(
        is_external_id(m.id) == (layer == Layer::External),
        "外部モジュールの id は <作った人>-<名前>。コアと標準添付の id に - は使わない",
    );
    rule(m.version >= 1, "version は 1 から");
    rule(!m.title.trim().is_empty(), "title が空");
    rule(!m.families.is_empty(), "families が空");
    rule(
        m.commands
            .iter()
            .all(|c| !c.is_empty() && !c.contains(['/', ' '])),
        "commands はコマンドの名前だけ (パスと引数は書かない)",
    );
    let unique: BTreeSet<_> = m.commands.iter().collect();
    rule(unique.len() == m.commands.len(), "commands が重なっている");

    // 何も入っていないサーバー
    if layer != Layer::Core {
        let empty = FakeHost::new(&[("/etc/os-release", OS_RELEASE)]);
        match empty {
            Ok(host) => {
                let report = collect(module, &host, Arc::new(FakeRunner::new()));
                rule(
                    matches!(outcome(&report, m.id), Some(Outcome::Skipped { .. })),
                    "対象が入っていないサーバーでは、detect が Missing を返す",
                );
            }
            Err(e) => rule(false, &format!("試験のサーバーを作れない: {e}")),
        }
    }
    // 生の出力が欠けても、事実の形が違っても (乗っ取られたサーバーの報告)、panic しない
    rule(
        quiet(|| module.parse(&RawOutput::new())).is_some(),
        "生の出力が無いときに parse が panic する",
    );
    for data in [
        Value::Null,
        json!({}),
        json!([]),
        json!("x"),
        json!({"x": -1}),
    ] {
        let facts = Facts {
            data,
            metrics: BTreeMap::new(),
        };
        rule(
            quiet(|| evaluate(module, &facts, &[], &json!({}))).is_some(),
            "形の違う事実で evaluate が panic する",
        );
    }
    out
}

/// 決めた出力で動かす、1 回分の見本
pub struct Sample<'a> {
    pub host: &'a FakeHost,
    pub runner: FakeRunner,
    /// 見本の出力の中に入れておいた、報告に出てはいけない文 (トークン、ユーザー名、URL など)
    pub secrets: &'a [&'a str],
    /// 判定の方針 (`[modules.<id>]` の中身)
    pub policy: Value,
}

/// 見本を通した結果
#[derive(Debug)]
pub struct Checked {
    pub facts: Facts,
    /// `policy` で判定した所見。前の報告は無い
    pub findings: Vec<Finding>,
}

impl Sample<'_> {
    /// 集めてから判定するまでを通す。決まりを守っていなければ、その一覧を返す
    pub fn check(self, module: &dyn Module) -> Result<Checked, Vec<String>> {
        let id = module.manifest().id;
        let report = collect(module, self.host, Arc::new(self.runner));
        // 監査サーバーが読む道と同じく、JSON にしてから読み直す
        let read = serde_json::to_vec(&report)
            .map_err(|e| e.to_string())
            .and_then(|data| Report::parse(&data).map_err(|e| e.to_string()));
        let report = read.map_err(|e| vec![format!("{id}: 報告として読めない: {e}")])?;
        let mut out = Vec::new();
        let errors = report.modules.get(id).map(|m| m.errors.as_slice());
        for e in errors.unwrap_or_default() {
            out.push(format!("{id}: 集めるときの失敗: {}: {}", e.what, e.error));
        }
        let facts = match outcome(&report, id) {
            Some(Outcome::Ok { facts }) => facts.clone(),
            other => {
                out.push(format!("{id}: 結果が ok でない: {other:?}"));
                return Err(out);
            }
        };
        let text = serde_json::to_string(&facts).unwrap_or_default();
        if text.len() > MAX_FACTS_BYTES {
            out.push(format!("{id}: 事実が大きすぎる ({} バイト)", text.len()));
        }
        let typo = json!({"no_such_setting": 1});
        if matches!(quiet(|| evaluate(module, &facts, &[], &typo)), Some(Ok(_))) {
            out.push(format!(
                "{id}: 知らない方針の項目を断らない (deny_unknown_fields を付け、方針が無くても空の型で読む)"
            ));
        }
        let judge = |past: &[&Facts]| match quiet(|| evaluate(module, &facts, past, &self.policy)) {
            Some(result) => result.map_err(|e| format!("{id}: 判定できない: {e}")),
            None => Err(format!("{id}: evaluate が panic する")),
        };
        let findings = match (judge(&[]), judge(&[])) {
            (Ok(a), Ok(b)) => {
                if a != b {
                    out.push(format!("{id}: 同じ入力なのに所見が変わる"));
                }
                a
            }
            (Err(e), _) | (_, Err(e)) => {
                out.push(e);
                Vec::new()
            }
        };
        let mut all = findings.clone();
        match judge(&[&facts]) {
            Ok(list) => all.extend(list),
            Err(e) => out.push(format!("{e} (前の報告があるとき)")),
        }
        out.extend(check_huge_numbers(module, &facts, &self.policy));
        let mut seen = BTreeSet::new();
        for f in &findings {
            if !seen.insert((&f.code, &f.subject)) {
                let what = format!("{} {}", f.code, f.subject);
                out.push(format!(
                    "{id}: 同じ code と subject の所見が 2 つある: {what}"
                ));
            }
        }
        for f in &all {
            let code_ok = !f.code.is_empty()
                && f.code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !code_ok {
                out.push(format!("{id}: code は英小文字、数字、_ だけ: {}", f.code));
            }
            if f.message.trim().is_empty() {
                out.push(format!("{id}: {} の message が空", f.code));
            }
        }
        let shown = serde_json::to_string(&all).unwrap_or_default();
        for secret in self.secrets {
            // JSON にすると `"` や `\` の書き方が変わるので、同じ書き方にしてから探す
            let quoted = Value::from(*secret).to_string();
            let secret_json = quoted.trim_matches('"');
            if text.contains(secret_json) || shown.contains(secret_json) {
                out.push(format!(
                    "{id}: 報告に出てはいけない文が入っている: {secret}"
                ));
            }
        }
        if out.is_empty() {
            Ok(Checked { facts, findings })
        } else {
            Err(out)
        }
    }
}

fn evaluate(
    module: &dyn Module,
    facts: &Facts,
    history: &[&Facts],
    policy: &Value,
) -> Result<Vec<Finding>, ModuleError> {
    module.evaluate(&EvalInput {
        facts,
        history,
        policy,
        now: sample_time(),
    })
}

/// 数は、乗っ取られたサーバーが好きに書ける。事実の中の整数をどれも大きくしても panic しないか
pub fn check_huge_numbers(module: &dyn Module, facts: &Facts, policy: &Value) -> Option<String> {
    let judge = |f: &Facts| quiet(|| evaluate(module, f, &[f], policy)).map(|r| r.is_ok());
    let id = module.manifest().id;
    enlarged(facts, judge)
        .is_none()
        .then(|| format!("{id}: 大きすぎる数で evaluate が panic する"))
}

/// 事実の中の整数を、`judge` が受け取る範囲でいちばん大きくしたもの。
/// `judge` は、読めたか (型に入らない数なら false) を返し、panic したら無し
fn enlarged(facts: &Facts, judge: impl Fn(&Facts) -> Option<bool>) -> Option<Facts> {
    fn integers(value: &Value, at: &str, out: &mut Vec<String>) {
        match value {
            Value::Number(n) if n.is_u64() => out.push(at.to_owned()),
            Value::Array(all) => {
                for (i, v) in all.iter().enumerate() {
                    integers(v, &format!("{at}/{i}"), out);
                }
            }
            Value::Object(all) => {
                for (key, v) in all {
                    let key = key.replace('~', "~0").replace('/', "~1");
                    integers(v, &format!("{at}/{key}"), out);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    integers(&facts.data, "", &mut found);
    let mut facts = facts.clone();
    for at in found {
        let before = facts.data.pointer(&at)?.clone();
        let sizes = [
            u64::MAX,
            i64::MAX.unsigned_abs(),
            u32::MAX.into(),
            u16::MAX.into(),
            u8::MAX.into(),
        ];
        let mut fits = false;
        for size in sizes {
            *facts.data.pointer_mut(&at)? = size.into();
            fits = judge(&facts)?;
            if fits {
                break;
            }
        }
        if !fits {
            *facts.data.pointer_mut(&at)? = before;
        }
    }
    Some(facts)
}

fn quiet<T>(run: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(run)).ok()
}

fn collect(module: &dyn Module, host: &FakeHost, runner: Arc<dyn Runner>) -> Report {
    let collector = Collector {
        os: host.os(),
        hostname: "sample".into(),
        agent_version: "0".into(),
        root: host.root(),
        runner: runner.clone(),
        is_root: true,
        disabled: BTreeSet::new(),
    };
    let runner: Arc<dyn Runner> = Arc::new(Shared::new(runner));
    let result = collector.run_module(module, &runner);
    Report {
        schema: SCHEMA,
        agent_version: "0".into(),
        hostname: "sample".into(),
        os: host.os(),
        generated_at: sample_time(),
        modules: BTreeMap::from([(module.manifest().id.to_owned(), result)]),
        disabled: BTreeSet::new(),
        partial: false,
    }
}

fn outcome<'a>(report: &'a Report, id: &str) -> Option<&'a Outcome> {
    report.modules.get(id).map(|m| &m.outcome)
}
