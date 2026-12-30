//! 判定の結果 (所見)。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::text::clean;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// 知らせるだけ。問題とは数えない
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// 同じ問題なら毎回同じになる ID。ホスト、モジュール、コード、対象から作る
    pub id: String,
    pub host: String,
    pub module: String,
    /// 機械が見分けるための名前 (`disk_full` など)。意味を変えない
    pub code: String,
    pub severity: Severity,
    /// 何についての所見か (`/var`、パッケージ名など)。無ければ空
    pub subject: String,
    pub message: String,
    /// critical の CVE の所見で、critical にしている CVE の番号の全部。`message` は 10 件で切り、`id` は
    /// 部品ごとに同じなので、通知はこれで、増えた CVE を見分ける
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// 方針で承認した問題。`severity` は info に下げてある
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<Acknowledgement>,
}

/// 分かっていて受け入れた問題の、元の重さと理由と期限
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledgement {
    pub severity: Severity,
    pub reason: String,
    /// この日 (UTC) まで。`2027-03-01`
    pub until: String,
}

impl Finding {
    /// モジュールが出す所見。ホスト、モジュール、ID は [`Finding::assigned`] で埋める
    pub fn new(
        severity: Severity,
        code: &str,
        subject: impl AsRef<str>,
        message: impl AsRef<str>,
    ) -> Self {
        Finding {
            id: String::new(),
            host: String::new(),
            module: String::new(),
            code: code.to_owned(),
            severity,
            subject: clean(subject.as_ref(), 200),
            message: clean(message.as_ref(), 1000),
            cves: Vec::new(),
            acknowledged: None,
        }
    }

    /// どのホストの、どのモジュールの所見かを決め、ID を付ける
    pub fn assigned(mut self, host: &str, module: &str) -> Self {
        self.host = host.to_owned();
        self.module = module.to_owned();
        let mut hash = Sha256::new();
        for part in [host, module, &self.code, &self.subject] {
            // 長さを先に入れて、区切りの違う組み合わせが同じ ID にならないようにする
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        self.id = hash
            .finalize()
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_depends_on_what_it_is_about_and_not_on_the_message() {
        let f = |subject, message| {
            Finding::new(Severity::Warning, "disk_high", subject, message).assigned("web1", "host")
        };
        assert_eq!(f("/", "81%").id, f("/", "85%").id);
        assert_ne!(f("/", "81%").id, f("/var", "81%").id);
        assert_eq!(f("/", "").id.len(), 16);
    }
}
