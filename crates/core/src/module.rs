//! OSS や OS の情報を扱うモジュールの trait。
//!
//! 1 つのモジュールは 4 つの仕事に分かれる。`detect` と `collect` だけがサーバーに触り、
//! `parse` と `evaluate` は入力だけで結果が決まる純粋な変換にする。新しい OSS に対応するときは、
//! この trait を実装して [`ModuleSet`] に足す。本体は変えない。

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use crate::finding::Finding;
use crate::host::{HostCtx, HostError};
use crate::os::OsFamily;
use crate::report::{Outcome, Report};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Interval {
    Hourly,
    Daily,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Privilege {
    /// ふつうのユーザーで集められる
    User,
    /// root でないと正しい結果にならない
    Root,
}

/// モジュールの宣言。一覧の表示、動かすかどうかの判断、動かせるコマンドの制限に使う。
#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    pub id: &'static str,
    /// `Facts::data` の形が変わったら上げる
    pub version: u32,
    pub title: &'static str,
    /// 動かすコマンドの全部。ここに無いものは [`HostCtx::run`] が断る
    pub commands: &'static [&'static str],
    pub families: &'static [OsFamily],
    pub privilege: Privilege,
    pub interval: Interval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    Ready,
    /// 使えない。理由は報告に残る
    Missing(String),
}

#[derive(Debug, Error)]
pub enum ModuleError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error("読めない出力: {0}")]
    Parse(String),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// `collect` が集めた、まだ解釈していないテキスト。名前はモジュールが決める。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawOutput(BTreeMap<&'static str, String>);

impl RawOutput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, name: &'static str, text: impl Into<String>) -> Self {
        self.0.insert(name, text.into());
        self
    }

    /// 取れたときだけ入れる。取れなかったことは [`HostCtx`] が記録している
    pub fn with_ok<E>(self, name: &'static str, text: Result<String, E>) -> Self {
        match text {
            Ok(text) => self.with(name, text),
            Err(_) => self,
        }
    }

    pub fn with_some(self, name: &'static str, text: Option<String>) -> Self {
        match text {
            Some(text) => self.with(name, text),
            None => self,
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// 無ければそのモジュールの失敗にする
    pub fn require(&self, name: &str) -> Result<&str, ModuleError> {
        self.get(name)
            .ok_or_else(|| ModuleError::Parse(format!("{name} が無い")))
    }
}

/// 解釈した事実。監査サーバーに送るのはこれだけで、生の出力は送らない。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    pub data: Value,
    /// 推移を見る数値
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metrics: BTreeMap<String, f64>,
}

impl Facts {
    pub fn new(data: &impl Serialize) -> Result<Self, ModuleError> {
        Ok(Facts {
            data: serde_json::to_value(data)?,
            metrics: BTreeMap::new(),
        })
    }

    pub fn metric(mut self, name: &str, value: Option<impl Into<f64>>) -> Self {
        if let Some(value) = value.map(Into::into).filter(|v: &f64| v.is_finite()) {
            self.metrics.insert(name.to_owned(), value);
        }
        self
    }

    pub fn typed<T: DeserializeOwned>(&self) -> Result<T, ModuleError> {
        Ok(T::deserialize(&self.data)?)
    }
}

/// 判定の入力。
pub struct EvalInput<'a> {
    pub facts: &'a Facts,
    /// 同じホストの前の事実。新しい順。モジュールの版が違うものは入っていない
    pub history: &'a [&'a Facts],
    /// 方針のファイルの `[modules.<id>]`。書かれていなければ空
    pub policy: &'a Value,
    /// 判定する時刻
    pub now: OffsetDateTime,
}

impl EvalInput<'_> {
    pub fn policy<T: DeserializeOwned>(&self) -> Result<T, ModuleError> {
        Ok(T::deserialize(self.policy)?)
    }

    pub fn previous<T: DeserializeOwned>(&self) -> Option<T> {
        self.history.first().and_then(|f| f.typed().ok())
    }
}

pub trait Module: Send + Sync {
    fn manifest(&self) -> &'static Manifest;
    /// サーバーで動く。OSS が入っているかなどを見る
    fn detect(&self, host: &HostCtx) -> Availability;
    /// サーバーで動く。集めるだけで、サーバーの設定は変えない
    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError>;
    /// 純粋な変換。生の出力を事実にする
    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError>;
    /// 監査サーバーで動く純粋な変換。事実から所見を出す
    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError>;
}

/// 複数のモジュールの事実を突き合わせる判定 (設定が変わったのに監査の記録が無い、など)。
/// 監査サーバーだけで動き、サーバーには触らない。方針は `[modules.correlate]`、所見のモジュール名は
/// `correlate` になる
pub trait Correlation: Send + Sync {
    fn evaluate(&self, input: &CorrelateInput<'_>) -> Result<Vec<Finding>, ModuleError>;
}

/// 突き合わせの入力
pub struct CorrelateInput<'a> {
    pub report: &'a Report,
    /// 同じホストの前の報告。新しい順
    pub history: &'a [&'a Report],
    /// 方針のファイルの `[modules.correlate]`。書かれていなければ空
    pub policy: &'a Value,
    pub now: OffsetDateTime,
    pub(crate) modules: &'a ModuleSet,
}

impl CorrelateInput<'_> {
    pub fn policy<T: DeserializeOwned>(&self) -> Result<T, ModuleError> {
        Ok(T::deserialize(self.policy)?)
    }

    /// `id` のモジュールの今の事実。結果が ok で、版が監査サーバーと同じときだけ
    pub fn facts<T: DeserializeOwned>(&self, id: &str) -> Option<T> {
        self.facts_in(self.report, id)
    }

    /// `id` のモジュールの事実がある、いちばん新しい前の報告の時刻と事実
    pub fn previous<T: DeserializeOwned>(&self, id: &str) -> Option<(OffsetDateTime, T)> {
        self.history
            .iter()
            .find_map(|r| Some((r.generated_at, self.facts_in(r, id)?)))
    }

    fn facts_in<T: DeserializeOwned>(&self, report: &Report, id: &str) -> Option<T> {
        let version = self.modules.get(id)?.manifest().version;
        let module = report.modules.get(id).filter(|m| m.version == version)?;
        match &module.outcome {
            Outcome::Ok { facts } => facts.typed().ok(),
            _ => None,
        }
    }
}

/// モジュールの層。モジュールが名乗るのではなく、登録のしかたで決まる
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    /// OS の標準の機能だけを見る。いつも動き、設定で切れない
    Core,
    /// OSS やサービスを見る。標準添付で、設定で切れる
    Bundled,
    /// 第三者が作った。組み込むときに登録し、設定で切れる
    External,
}

struct Entry {
    layer: Layer,
    module: Box<dyn Module>,
}

/// 登録されたモジュールと突き合わせの集まり。
#[derive(Default)]
pub struct ModuleSet {
    entries: Vec<Entry>,
    correlations: Vec<Box<dyn Correlation>>,
    rejected: Vec<&'static str>,
}

/// 外部モジュールの id か (`<作った人>-<名前>`)。コアと標準添付のモジュールの id には `-` を使わないので、重ならない
pub fn is_external_id(id: &str) -> bool {
    id.contains('-')
}

impl ModuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// コアのモジュールを足す。同じ id があれば、先に登録したものを残す
    pub fn with(self, module: impl Module + 'static) -> Self {
        self.add(Layer::Core, module)
    }

    /// 標準添付のモジュールを足す。設定で切れる
    pub fn bundled(self, module: impl Module + 'static) -> Self {
        self.add(Layer::Bundled, module)
    }

    /// 第三者が作ったモジュールを足す
    pub fn external(self, module: impl Module + 'static) -> Self {
        self.add(Layer::External, module)
    }

    fn add(mut self, layer: Layer, module: impl Module + 'static) -> Self {
        let id = module.manifest().id;
        if self.get(id).is_some() || is_external_id(id) != (layer == Layer::External) {
            self.rejected.push(id);
        } else {
            let module = Box::new(module);
            self.entries.push(Entry { layer, module });
        }
        self
    }

    /// id が重なるか、層に合わないために登録しなかったもの。空であることを試験で確かめる
    pub fn rejected(&self) -> &[&'static str] {
        &self.rejected
    }

    /// 突き合わせを足す
    pub fn correlate(mut self, correlation: impl Correlation + 'static) -> Self {
        self.correlations.push(Box::new(correlation));
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Module> {
        self.entries.iter().map(|e| e.module.as_ref())
    }

    pub fn correlations(&self) -> impl Iterator<Item = &dyn Correlation> {
        self.correlations.iter().map(Box::as_ref)
    }

    pub fn get(&self, id: &str) -> Option<&dyn Module> {
        self.iter().find(|m| m.manifest().id == id)
    }

    /// `id` のモジュールの層。登録していなければ `None`
    pub fn layer(&self, id: &str) -> Option<Layer> {
        let entry = self.entries.iter().find(|e| e.module.manifest().id == id)?;
        Some(entry.layer)
    }

    /// 設定で切れるモジュールか
    pub fn can_turn_off(&self, id: &str) -> bool {
        self.layer(id).is_some_and(|l| l != Layer::Core)
    }

    /// 報告で、設定で切ったことになっているモジュール。報告は乗っ取られたサーバーが書いたものかも
    /// しれないので、切れないもの、知らないもの、結果もあるものは除く
    pub fn turned_off<'a>(&self, report: &'a Report) -> impl Iterator<Item = &'a str> {
        report
            .disabled
            .iter()
            .map(String::as_str)
            .filter(|id| self.can_turn_off(id) && !report.modules.contains_key(*id))
    }
}
