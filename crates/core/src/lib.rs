//! hell-audit の共通部品。
//!
//! - [`module`] … OSS や OS の情報を扱うモジュールの trait
//! - [`host`] … モジュールがサーバーに触る唯一の入り口 (コマンドの実行とファイルの読み取り)
//! - [`report`] … agent が書き、監査サーバーが読む報告
//! - [`settings`] … サーバーの側の設定 (どのモジュールを使うか)
//! - [`tools`] … ログを数える、範囲を読むなど、モジュールが使う小さな道具
//! - [`testing`] … 作りもののサーバーと、モジュールの決まりの確かめ
//! - [`finding`] … 判定の結果
//! - [`lock`] … 監査サーバーのフォルダを、2 つのコマンドが同時に書かないようにする鍵
//! - [`audit`] … 報告と履歴と方針から、所見をまとめて出す

pub mod audit;
pub mod collect;
pub mod finding;
pub mod host;
pub mod lock;
pub mod module;
pub mod os;
pub mod policy;
pub mod report;
pub mod runner;
pub mod settings;
pub mod testing;
pub mod text;
pub mod tools;

pub use finding::{Acknowledgement, Finding, Severity};
pub use host::{HostCtx, HostError};
pub use module::{
    Availability, CorrelateInput, Correlation, EvalInput, Facts, Interval, Layer, Manifest, Module,
    ModuleError, ModuleSet, Privilege, RawOutput,
};
pub use os::{OsFamily, OsInfo};
