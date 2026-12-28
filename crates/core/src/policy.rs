//! 判定の方針 (しきい値など)。監査サーバーに置く TOML のファイル。
//!
//! ```toml
//! max_age_hours = 36
//!
//! [modules.host]
//! disk_warning_pct = 80
//!
//! [hosts.web1.modules.host]      # ホストごとの上書き。書いた項目だけが変わる
//! disk_warning_pct = 90
//!
//! [modules.docker]
//! enabled = false                # 標準添付と外部のモジュールを切る。true なら、サーバーの側で切ると警告になる
//!
//! [[hosts.web1.acknowledged]]    # 分かっていて受け入れる所見。期限までは info にする
//! module = "host"
//! code = "disk_high"
//! subject = "/backup"
//! reason = "古い世代を残すために、わざと埋めている"
//! until = "2027-03-01"
//! ```

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};
use time::macros::format_description;
use time::{Date, OffsetDateTime};

use crate::finding::{Acknowledgement, Finding, Severity};
use crate::module::ModuleSet;
use crate::report::Report;
use crate::text::clean;

/// モジュールを使うかどうかの項目。モジュールの方針には渡さない
const ENABLED: &str = "enabled";

type Modules = BTreeMap<String, Map<String, Value>>;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    /// 報告がこの時間より古ければ、収集が止まっているとみなす
    pub max_age_hours: u32,
    pub modules: Modules,
    /// どのサーバーでも受け入れる所見
    pub acknowledged: Vec<Acknowledged>,
    pub hosts: BTreeMap<String, HostPolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HostPolicy {
    pub max_age_hours: Option<u32>,
    pub modules: Modules,
    /// このサーバーで受け入れる所見
    pub acknowledged: Vec<Acknowledged>,
}

/// 分かっていて受け入れる所見。モジュール、code、対象がどれも同じものだけに効く
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(try_from = "RawAcknowledged")]
pub struct Acknowledged {
    pub module: String,
    code: String,
    subject: String,
    /// 受け入れる重さ。これより重くなったら、期限の前でも知らせる
    severity: Severity,
    reason: String,
    until: Date,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcknowledged {
    module: String,
    code: String,
    /// 書かなければ、対象の無い所見だけに効く。どの対象にも効く書き方は無い
    #[serde(default)]
    subject: String,
    severity: Option<Severity>,
    reason: String,
    until: String,
}

impl TryFrom<RawAcknowledged> for Acknowledged {
    type Error = String;

    fn try_from(raw: RawAcknowledged) -> Result<Self, String> {
        let what = format!("acknowledged の {}/{}", raw.module, raw.code);
        if raw.reason.trim().is_empty() {
            return Err(format!("{what}: reason が空"));
        }
        let severity = raw.severity.unwrap_or(Severity::Warning);
        if severity < Severity::Warning {
            return Err(format!("{what}: severity は warning か critical"));
        }
        let until = Date::parse(&raw.until, format_description!("[year]-[month]-[day]"))
            .map_err(|_| format!("{what}: until は 2027-03-01 の形で書く: {}", raw.until))?;
        Ok(Acknowledged {
            module: raw.module,
            code: raw.code,
            subject: raw.subject,
            severity,
            reason: clean(raw.reason.trim(), 200),
            until,
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_age_hours: 36,
            modules: Modules::new(),
            acknowledged: Vec::new(),
            hosts: BTreeMap::new(),
        }
    }
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    pub fn max_age_hours(&self, host: &str) -> u32 {
        self.hosts
            .get(host)
            .and_then(|h| h.max_age_hours)
            .unwrap_or(self.max_age_hours)
    }

    /// 全体の設定に、ホストごとの設定を重ねたもの。`enabled` は入らない
    pub fn module(&self, host: &str, module: &str) -> Value {
        let mut merged = self.modules.get(module).cloned().unwrap_or_default();
        if let Some(over) = self.hosts.get(host).and_then(|h| h.modules.get(module)) {
            merged.extend(over.clone());
        }
        merged.remove(ENABLED);
        Value::Object(merged)
    }

    /// `enabled` に書いた値。ホストごとの設定が先。書いていなければ `None`
    pub fn enabled(&self, host: &str, module: &str) -> Option<bool> {
        let of = |modules: &Modules| modules.get(module)?.get(ENABLED)?.as_bool();
        self.hosts
            .get(host)
            .and_then(|h| of(&h.modules))
            .or_else(|| of(&self.modules))
    }

    /// 方針で切ったモジュールの結果を、報告から除く。判定、推移、CVE の照合のどれにも使わないように
    pub fn turn_off(&self, host: &str, modules: &ModuleSet, report: &mut Report) {
        report
            .modules
            .retain(|id, _| !(modules.can_turn_off(id) && self.enabled(host, id) == Some(false)));
        for module in modules.iter() {
            let id = module.manifest().id;
            if modules.can_turn_off(id) && self.enabled(host, id) == Some(false) {
                report.disabled.insert(id.to_owned());
            }
        }
    }

    /// `enabled` の書き間違い。切れないモジュールに書いたものと、true か false でないもの。
    /// 黙って無視すると、切ったつもり、必須にしたつもりになる
    pub fn switch_error(&self, modules: &ModuleSet) -> Option<String> {
        self.hosts
            .values()
            .map(|h| &h.modules)
            .chain([&self.modules])
            .flatten()
            .find_map(|(id, settings)| {
                let value = settings.get(ENABLED)?;
                if !modules.can_turn_off(id) {
                    Some(format!("{id} は切れない (enabled を書けない)"))
                } else if !value.is_boolean() {
                    Some(format!("{id} の enabled は true か false"))
                } else {
                    None
                }
            })
    }

    /// 承認した所見を info に下げ、理由と期限を付ける。期限を過ぎたものと、承認したより重くなった
    /// ものは下げず、承認が効いていないことを文の頭に書く。同じ所見に 2 度使わない
    pub fn acknowledge(&self, host: &str, findings: &mut [Finding], now: OffsetDateTime) {
        let list: Vec<&Acknowledged> = self
            .hosts
            .get(host)
            .into_iter()
            .flat_map(|h| &h.acknowledged)
            .chain(&self.acknowledged)
            .collect();
        if list.is_empty() {
            return;
        }
        let today = now.to_offset(time::UtcOffset::UTC).date();
        for f in findings
            .iter_mut()
            .filter(|f| f.severity >= Severity::Warning)
        {
            let same = |a: &&&Acknowledged| {
                a.module == f.module && a.code == f.code && a.subject == f.subject
            };
            // 何度も書いてあれば、効いているもの、期限の遅いものを選ぶ
            let best = list
                .iter()
                .filter(same)
                .max_by_key(|a| (today <= a.until && f.severity <= a.severity, a.until));
            let Some(a) = best else { continue };
            if today > a.until {
                f.message = format!(
                    "承認の期限 {} を過ぎた ({})。{}",
                    a.until, a.reason, f.message
                );
            } else if f.severity > a.severity {
                f.message = format!(
                    "{} として承認した問題が重くなった。{}",
                    a.severity.as_str(),
                    f.message
                );
            } else {
                f.acknowledged = Some(Acknowledgement {
                    severity: f.severity,
                    reason: a.reason.clone(),
                    until: a.until.to_string(),
                });
                f.severity = Severity::Info;
            }
        }
    }

    /// 承認に出てくるモジュールの名前。綴りの間違いを見つけるために使う
    pub fn acknowledged_modules(&self) -> impl Iterator<Item = &str> {
        self.acknowledged
            .iter()
            .chain(self.hosts.values().flat_map(|h| &h.acknowledged))
            .map(|a| a.module.as_str())
    }

    /// 方針に出てくるモジュールの名前。綴りの間違いを見つけるために使う
    pub fn module_names(&self) -> impl Iterator<Item = &str> {
        self.modules
            .keys()
            .chain(self.hosts.values().flat_map(|h| h.modules.keys()))
            .map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn host_settings_override_only_what_they_name() {
        let p = Policy::parse(
            "[modules.host]\na = 1\nb = 2\n[hosts.web1]\nmax_age_hours = 4\n[hosts.web1.modules.host]\nb = 3\n",
        )
        .unwrap();
        assert_eq!(p.module("web1", "host"), json!({"a": 1, "b": 3}));
        assert_eq!(p.module("db1", "host"), json!({"a": 1, "b": 2}));
        assert_eq!(p.module("db1", "lynis"), json!({}));
        assert_eq!((p.max_age_hours("web1"), p.max_age_hours("db1")), (4, 36));
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Policy::parse("max_age_hour = 1\n").is_err());
    }

    const ACK: &str = "[[hosts.web1.acknowledged]]\nmodule = \"host\"\ncode = \"disk_high\"\nsubject = \"/backup\"\nreason = \"わざと\"\nuntil = \"2027-03-01\"\n";

    fn disk(host: &str, severity: Severity, subject: &str) -> Finding {
        Finding::new(severity, "disk_high", subject, "85%").assigned(host, "host")
    }

    #[test]
    fn acknowledged_findings_drop_to_info_until_the_date() {
        let p = Policy::parse(ACK).unwrap();
        let judge = |f: Finding, now| {
            let mut list = [f];
            p.acknowledge(&list[0].host.clone(), &mut list, now);
            let [f] = list;
            f
        };
        let last = time::macros::datetime!(2027-03-01 23:59 UTC);
        let after = time::macros::datetime!(2027-03-02 00:00 UTC);
        let warning = || disk("web1", Severity::Warning, "/backup");

        let f = judge(warning(), last);
        assert_eq!((f.severity, &*f.message), (Severity::Info, "85%"));
        assert_eq!(f.id, warning().id);
        let a = f.acknowledged.unwrap();
        assert_eq!(
            (a.severity, &*a.reason, &*a.until),
            (Severity::Warning, "わざと", "2027-03-01")
        );

        // 期限の次の日に、警告に戻る
        let f = judge(warning(), after);
        assert_eq!((f.severity, f.acknowledged), (Severity::Warning, None));
        assert_eq!(f.message, "承認の期限 2027-03-01 を過ぎた (わざと)。85%");

        // 重くなったもの、対象やホストの違うものには効かない
        let f = judge(disk("web1", Severity::Critical, "/backup"), last);
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.message, "warning として承認した問題が重くなった。85%");
        for other in [
            disk("web1", Severity::Warning, "/"),
            disk("web1", Severity::Warning, ""),
            disk("db1", Severity::Warning, "/backup"),
        ] {
            assert_eq!(judge(other.clone(), last), other);
        }
    }

    #[test]
    fn the_longest_valid_acknowledgement_wins() {
        let text = format!(
            "{}severity = \"critical\"\n{}",
            ACK.replace("hosts.web1.", ""),
            ACK.replace("2027-03-01", "2028-01-01")
        );
        let p = Policy::parse(&text).unwrap();
        let now = time::macros::datetime!(2027-01-01 00:00 UTC);
        let mut list = [
            disk("web1", Severity::Warning, "/backup"),
            disk("web1", Severity::Critical, "/backup"),
            disk("db1", Severity::Critical, "/backup"),
        ];
        for f in &mut list {
            let host = f.host.clone();
            p.acknowledge(&host, std::slice::from_mut(f), now);
        }
        let until: Vec<_> = list
            .iter()
            .map(|f| f.acknowledged.as_ref().unwrap().until.as_str())
            .collect();
        assert_eq!(until, ["2028-01-01", "2027-03-01", "2027-03-01"]);
    }

    #[test]
    fn acknowledgement_needs_a_reason_and_a_real_date() {
        for (from, to) in [
            ("わざと", " "),
            ("2027-03-01", "2027-02-30"),
            ("2027-03-01", "いつか"),
            ("reason = \"わざと\"\n", ""),
            ("until = \"2027-03-01\"\n", ""),
            ("code = \"disk_high\"\n", ""),
            ("subject", "subjekt"),
            ("until", "severity = \"info\"\nuntil"),
        ] {
            let text = ACK.replace(from, to);
            assert_ne!(text, ACK);
            assert!(Policy::parse(&text).is_err(), "{text}");
        }
    }
}
