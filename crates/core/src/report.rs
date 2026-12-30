//! agent が書き、監査サーバーが読む報告。
//!
//! 監査サーバーから見ると、報告は乗っ取られているかもしれないサーバーが書いたもの。
//! 大きさと版を確かめてから使い、中の文字列は指示として扱わない。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

use crate::module::Facts;
use crate::os::OsInfo;

/// 報告の形の版。読めなくなる変え方をしたら上げる
pub const SCHEMA: u32 = 1;
/// 読み込む報告の大きさの上限 (バイト)。全部のモジュールが動いた CI の報告で 100 KB ほど
pub const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;
/// 報告の中の値の数の上限。小さな値を並べた報告は、読み込むと元の何十倍もの
/// メモリを使うので、大きさとは別に止める
pub const MAX_REPORT_VALUES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub agent_version: String,
    /// サーバーが名乗った名前。どのホストの報告かは、これではなく受け取り方で決める
    pub hostname: String,
    pub os: OsInfo,
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    pub modules: BTreeMap<String, ModuleReport>,
    /// サーバーの設定 ([`crate::settings`]) で切ったモジュール。名前はサーバーが書いたものなので、
    /// 監査サーバーが知っていて、切ってよいものだけを使う
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled: BTreeSet<String>,
    /// 一部のモジュールだけを動かした報告 (`collect --packages-only` と `--module`)。毎日の判定と推移には
    /// 使わない。1 日の全体の報告と取り違えると、ほかのモジュールが消えたように見える
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleReport {
    pub version: u32,
    pub duration_ms: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
    /// 集めるときに失敗したこと。`ok` のときも、一部が欠けていれば入る
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<CollectionError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Outcome {
    Ok {
        facts: Facts,
    },
    /// このサーバーでは使わない (OSS が入っていない、対応していない OS など)
    Skipped {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionError {
    pub what: String,
    pub error: String,
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("報告が大きすぎる ({0} バイト)")]
    TooLarge(usize),
    #[error("報告の中の値が多すぎる ({0} 個)")]
    TooManyValues(usize),
    #[error("報告の版 {0} は読めない")]
    Schema(u32),
    #[error("報告を読めない: {0}")]
    Json(#[from] serde_json::Error),
}

/// 値は、開き括弧かコンマの後にしか無い。文字列の中のものは数えない
/// (ファイル名などにコンマを並べて、報告を読めなくできないようにする)
fn count_values(data: &[u8]) -> usize {
    let (mut count, mut text, mut escaped) = (0, false, false);
    for byte in data {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = text,
            b'"' => text = !text,
            b'{' | b'[' | b',' if !text => count += 1,
            _ => {}
        }
    }
    count
}

impl Report {
    pub fn parse(data: &[u8]) -> Result<Self, ReportError> {
        #[derive(Deserialize)]
        struct Head {
            schema: u32,
        }
        if data.len() > MAX_REPORT_BYTES {
            return Err(ReportError::TooLarge(data.len()));
        }
        let values = count_values(data);
        if values > MAX_REPORT_VALUES {
            return Err(ReportError::TooManyValues(values));
        }
        // 先に版だけを見て、違う版の報告を「形が壊れている」と言わないようにする
        let head: Head = serde_json::from_slice(data)?;
        if head.schema != SCHEMA {
            return Err(ReportError::Schema(head.schema));
        }
        Ok(serde_json::from_slice(data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_values_outside_text() {
        let text = br#"{"a,[{\",": [1, 2], "\\": 0}"#;
        assert_eq!(count_values(text), 4);
    }
}
