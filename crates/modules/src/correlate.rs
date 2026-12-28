//! 複数のモジュールの事実の突き合わせ。1 つのモジュールだけでは気付けない食い違いを知らせる。
//!
//! - 設定のファイルが変わったのに、そのファイルを見張る監査の規則に記録が無い
//! - sudo を使った記録が journal にあるのに、監査の記録に root のコマンドが無い
//! - 監査の記録にあるログインが、sshd と tailscaled の journal に無い
//!
//! どれも、比べる両方が揃っていて、取りこぼしで食い違ったとは言えないときだけ出す。

use std::collections::BTreeSet;

use hell_audit_core::{CorrelateInput, Correlation, Finding, ModuleError, Severity};
use serde::Deserialize;
use time::Duration;

use crate::{auditd, configs, logins};

pub struct Correlate;

/// 前の configs の報告がこれより古ければ、設定の変化が監査のログの 24 時間より前かもしれない。
/// 1 日 1 回の収集がずれる分を見込む (前身と同じ)
const MAX_GAP: Duration = Duration::hours(30);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    /// 出さない所見 (`sudo_without_audit` など)
    skip: BTreeSet<String>,
}

impl Correlation for Correlate {
    fn evaluate(&self, input: &CorrelateInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let policy: Policy = input.policy()?;
        let Some(audit) = input
            .facts::<auditd::Data>("auditd")
            .filter(|a| a.installed)
        else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        out.extend(config_change_without_audit(input, &audit));
        if let Some(logins) = input.facts::<logins::Data>("logins") {
            out.extend(sudo_without_audit(&logins, &audit));
            out.extend(login_without_ssh_log(&logins, &audit));
        }
        out.retain(|f| !policy.skip.contains(&f.code));
        Ok(out)
    }
}

fn config_change_without_audit(input: &CorrelateInput<'_>, audit: &auditd::Data) -> Vec<Finding> {
    let (Some(now), Some((at, before))) = (
        input.facts::<configs::Data>("configs"),
        input.previous::<configs::Data>("configs"),
    ) else {
        return Vec::new();
    };
    if input.report.generated_at - at > MAX_GAP {
        return Vec::new();
    }
    let watches = watches(&audit.rules);
    configs::changes(&before, &now)
        .into_iter()
        .filter_map(|(path, what)| {
            let key = watches
                .iter()
                .find(|(dir, _)| path == *dir || path.starts_with(&format!("{dir}/")))
                .map(|(_, key)| key)?;
            if audit.keys.get(key).is_some_and(|e| e.count > 0) {
                return None;
            }
            let message = format!(
                "{path} が{what}のに、それを見張る監査の規則 {key} に記録が無い (規則を外されたか、監査を止めて変えたかもしれない)"
            );
            Some(Finding::new(
                Severity::Warning,
                "config_change_without_audit",
                &path,
                message,
            ))
        })
        .collect()
}

/// 書き込みを見張る規則 (`-w /etc/ssh -p wa -k sshd`) のパスと名前。
/// `auditctl -l` は、`-F dir=… -F perm=wa` の規則もこの形で出す
fn watches(rules: &BTreeSet<String>) -> Vec<(String, String)> {
    rules
        .iter()
        .filter_map(|rule| {
            let words: Vec<&str> = rule.split_whitespace().collect();
            let ["-w", path, rest @ ..] = words.as_slice() else {
                return None;
            };
            let mut perms = None;
            let mut key = None;
            for pair in rest.chunks(2) {
                match pair {
                    ["-p", p] => perms = Some(*p),
                    ["-k", k] => key = Some(*k),
                    _ => {}
                }
            }
            perms?.contains('w').then_some(())?;
            Some((path.trim_end_matches('/').to_owned(), key?.to_owned()))
        })
        .collect()
}

fn sudo_without_audit(logins: &logins::Data, audit: &auditd::Data) -> Vec<Finding> {
    // ログインした人の root のコマンドを記録する規則があり、24 時間分を読めて、一覧が切れていないときだけ
    let recorded = audit
        .rules
        .iter()
        .any(|r| r.contains("execve") && r.contains("euid=0"));
    if !recorded || !audit.complete || audit.commands_truncated {
        return Vec::new();
    }
    let as_root: BTreeSet<&str> = audit
        .commands
        .iter()
        .filter(|c| c.as_root)
        .map(|c| c.user.as_str())
        .collect();
    logins
        .sudo
        .iter()
        .filter(|(user, n)| **n > 0 && user.as_str() != "root" && !as_root.contains(user.as_str()))
        .map(|(user, n)| {
            let message = format!(
                "{user} の sudo が journal に {n} 回あるのに、監査の記録に root のコマンドが無い"
            );
            Finding::new(Severity::Warning, "sudo_without_audit", user, message)
        })
        .collect()
}

fn login_without_ssh_log(logins: &logins::Data, audit: &auditd::Data) -> Vec<Finding> {
    let logged: BTreeSet<(&str, std::net::IpAddr)> = logins
        .accepted
        .iter()
        .map(|l| (l.user.as_str(), l.source))
        .collect();
    audit
        .logins
        .iter()
        .filter(|l| !logged.contains(&(l.user.as_str(), l.source)))
        .map(|l| {
            let message = format!(
                "監査の記録に {} の {} からのログインが {} 回あるのに、sshd と tailscaled の journal に無い",
                l.user, l.source, l.count
            );
            let subject = format!("{} {}", l.user, l.source);
            Finding::new(Severity::Warning, "login_without_ssh_log", &subject, message)
        })
        .collect()
}
