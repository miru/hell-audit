//! 当たっている脆弱性の、重大度の決め方。

use std::cmp::Ordering;
use std::collections::BTreeMap;

use hell_audit_core::{Finding, Severity};
use serde::Deserialize;
use serde_json::Value;
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

use crate::ghsa::Source;
use crate::{Author, Error, Item, State};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    /// 外から届くソースパッケージと、自分でビルドしたプログラム。カーネルは `kernel` と書く
    internet: Vec<String>,
    /// カーネルの中で、外からの通信が通る所
    kernel_subsystems: Vec<String>,
    /// 直った版が出てから、この時間を過ぎても入っていなければ warning にする
    update_warning_hours: f64,
    /// EPSS がこの値以上なら、攻撃に使われる見込みが高いとみなす
    epss_critical: f64,
    /// 影響がないと確かめたもの
    acknowledged: Vec<Acknowledged>,
    /// OSV.dev で照らせない部品 (ソースパッケージか snap の名前) → CISA KEV の作った所と製品の名前から探す語 (小文字)
    pub(crate) kev_names: BTreeMap<String, Vec<String>>,
    /// ディストリビューションが作っていないパッケージ (ソースパッケージの名前) → Go のモジュール
    pub(crate) go_modules: BTreeMap<String, String>,
    /// 部品 (ソースパッケージか snap の名前) → 作者が勧告を出す GitHub のリポジトリ
    pub(crate) ghsa: BTreeMap<String, Source>,
    /// 最後の照合がこれより古ければ、止まっているとみなす
    #[serde(deserialize_with = "hours")]
    check_max_age_hours: Duration,
    /// 短い間隔の流れの、最後の照合がこれより古ければ知らせる。書かなければ見ない
    #[serde(deserialize_with = "some_hours")]
    watch_max_age_hours: Option<Duration>,
    /// 照らしたパッケージの一覧がこれより古ければ知らせる。書かなければ見ない
    #[serde(deserialize_with = "some_hours")]
    pub(crate) packages_max_age_hours: Option<Duration>,
}

/// 照合の結果が古いとみなすまでの時間
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ages {
    pub check: Duration,
    pub watch: Option<Duration>,
}

/// 1 時間から 1 年まで。0 や負の数は、いつも古いことになる
fn hours<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Duration, D::Error> {
    let hours = f64::deserialize(value)?;
    if !(1.0..=8760.0).contains(&hours) {
        return Err(serde::de::Error::custom("時間は 1 から 8760"));
    }
    Ok(Duration::seconds_f64(hours * 3600.0))
}

fn some_hours<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<Duration>, D::Error> {
    hours(value).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledged {
    package: String,
    cve: String,
    reason: String,
    /// この日 (UTC) まで info に下げる。`2027-03-01`
    until: String,
}

impl Default for Policy {
    fn default() -> Self {
        let list = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
        Policy {
            internet: list(&[
                "kernel", "glibc", "openssl", "openssh", "zlib", "nginx", "apache2", "httpd",
            ]),
            kernel_subsystems: list(&[
                "net",
                "tcp",
                "udp",
                "ipv4",
                "ipv6",
                "inet",
                "inet6",
                "icmp",
                "icmpv6",
                "ip",
                "ip6",
                "netfilter",
                "nf_tables",
                "nft",
                "nf_conntrack",
                "ipvs",
                "bridge",
                "veth",
                "virtio_net",
                "virtio-net",
                "wireguard",
                "tun",
                "af_packet",
                "packet",
                "bpf",
                "skbuff",
                "gro",
                "gso",
                "ethtool",
                "vxlan",
                "geneve",
            ]),
            update_warning_hours: 24.0,
            epss_critical: 0.1,
            acknowledged: Vec::new(),
            kev_names: BTreeMap::new(),
            go_modules: BTreeMap::new(),
            ghsa: BTreeMap::new(),
            check_max_age_hours: Duration::hours(36),
            watch_max_age_hours: None,
            packages_max_age_hours: None,
        }
    }
}

impl Policy {
    pub(crate) fn read(value: &Value) -> Result<Self, Error> {
        let mut policy = Policy::deserialize(value).map_err(|e| Error::Policy(e.to_string()))?;
        for a in &policy.acknowledged {
            // 書き間違えた日付を黙って飛ばさない
            a.until()?;
            if a.reason.trim().is_empty() {
                return Err(Error::Policy(format!("{} の reason が空", a.cve)));
            }
        }
        for (component, words) in &mut policy.kev_names {
            // 空の語は、KEV の全部に当たってしまう
            if words.is_empty() || words.iter().any(|w| w.trim().is_empty()) {
                return Err(Error::Policy(format!(
                    "kev_names の {component} に、空の語があるか、語が無い"
                )));
            }
            for word in words {
                *word = word.trim().to_lowercase();
            }
        }
        for (package, module) in &policy.go_modules {
            if !go_module(module) {
                return Err(Error::Policy(format!(
                    "go_modules の {package} の、Go のモジュールの名前が読めない: {module}"
                )));
            }
        }
        for (component, source) in &mut policy.ghsa {
            source
                .normalize()
                .map_err(|e| Error::Policy(format!("ghsa の {component}: {e}")))?;
        }
        Ok(policy)
    }

    /// レポートで使う期限。方針が読めなければ既定 (そのときは照合のほうが失敗して知らせる)
    pub fn ages(value: &Value) -> Ages {
        let policy = Policy::read(value).unwrap_or_default();
        Ages {
            check: policy.check_max_age_hours,
            watch: policy.watch_max_age_hours,
        }
    }

    /// 影響がないと確かめた組で、その日を過ぎていないか
    pub(crate) fn acknowledges(&self, component: &str, cve: &str, now: OffsetDateTime) -> bool {
        self.acknowledged.iter().any(|a| {
            a.package == component
                && a.cve == cve
                && a.until().is_ok_and(|until| now.date() <= until)
        })
    }
}

/// `github.com/docker/docker` の形。OSV.dev に送るので、ほかの文字を入れさせない
fn go_module(text: &str) -> bool {
    text.len() <= 200
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~/".contains(c))
        && text.split('/').all(|e| !matches!(e, "" | "." | ".."))
}

impl Acknowledged {
    fn until(&self) -> Result<Date, Error> {
        Date::parse(&self.until, format_description!("[year]-[month]-[day]"))
            .map_err(|_| Error::Policy(format!("until は 2027-03-01 の形で書く: {}", self.until)))
    }
}

/// 何と言って知らせるか
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Exploited,
    Update,
    NoFix,
    /// ディストリビューションのパッケージに、上流の版では当たる作者の勧告
    Author,
    Acknowledged,
    /// Go のモジュールとして照らした、参考の結果
    Go,
}

fn classify(item: &Item, state: &State, policy: &Policy, now: OffsetDateTime) -> (Kind, Severity) {
    if policy.acknowledges(&item.component, &item.cve, now) {
        return (Kind::Acknowledged, Severity::Info);
    }
    let reachable = reachable(item, policy);
    if item.exploited || (reachable && item.epss.is_some_and(|e| e >= policy.epss_critical)) {
        return (Kind::Exploited, Severity::Critical);
    }
    let since = |at: OffsetDateTime| (now - at).as_seconds_f64() / 3600.0;
    let repackaged = item.author == Some(Author::Repackaged);
    // 上流に直った版があっても、ディストリビューションのパッケージとしては出ていない
    if item.fixed.is_some() && !repackaged {
        let waited = item.fixable_since.map_or(0.0, since);
        let severity = if reachable && item.high {
            Severity::Critical
        } else if waited >= policy.update_warning_hours {
            Severity::Warning
        } else {
            Severity::Info
        };
        return (Kind::Update, severity);
    }
    // 直った版が無いものは手を打てないので、重いものと、新しく出たものだけを目立たせる
    let new = state.baseline.is_some_and(|b| item.first_seen > b)
        && now - item.first_seen < Duration::hours(24);
    let severity = if reachable && (item.high || new) {
        Severity::Warning
    } else {
        Severity::Info
    };
    let kind = if repackaged {
        Kind::Author
    } else {
        Kind::NoFix
    };
    (kind, severity)
}

/// 外から届く所の問題か。手元に入らないとできない攻撃は含めない
fn reachable(item: &Item, policy: &Policy) -> bool {
    let name = if item.kernel {
        "kernel"
    } else {
        item.program()
    };
    if !policy.internet.iter().any(|n| n == name) || matches!(item.vector, Some('L' | 'P' | 'A')) {
        return false;
    }
    // カーネルの問題の多くは、使っていないドライバーとファイルシステムのもの
    !item.kernel
        || (item.vector == Some('N')
            && item
                .subsystem
                .as_ref()
                .is_some_and(|s| policy.kernel_subsystems.contains(s)))
}

pub(crate) fn judge(state: &State, policy: &Policy, now: OffsetDateTime) -> Vec<Finding> {
    let mut groups: BTreeMap<(Kind, &str), Vec<(Severity, &Item)>> = BTreeMap::new();
    for item in &state.items {
        let (kind, severity) = match classify(item, state, policy, now) {
            // パッケージの中の版は、そのモジュールの版と違うことがある (docker-ce は github.com/docker/docker ではない)。
            // 前身と同じく参考にとどめ、critical のときだけ知らせる
            (kind, severity)
                if item.go && kind != Kind::Acknowledged && severity != Severity::Critical =>
            {
                (Kind::Go, Severity::Info)
            }
            other => other,
        };
        // 急がないものは、部品ごとに分けずに 1 つにまとめる
        let subject = match severity {
            Severity::Info => "",
            _ => item.component.as_str(),
        };
        groups
            .entry((kind, subject))
            .or_default()
            .push((severity, item));
    }
    let mut out = Vec::new();
    for ((kind, subject), mut items) in groups {
        items.sort_by(|(a, x), (b, y)| (b, y.high, &x.cve).cmp(&(a, x.high, &y.cve)));
        let Some((severity, first)) = items.first() else {
            continue;
        };
        let count = items.len();
        if subject.is_empty() {
            let mut parts: BTreeMap<&str, usize> = BTreeMap::new();
            for (_, item) in &items {
                *parts.entry(&item.component).or_default() += 1;
            }
            let mut parts: Vec<_> = parts.into_iter().collect();
            parts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            let parts: Vec<String> = parts.iter().map(|(c, n)| format!("{c} {n} 件")).collect();
            let parts = list(parts.iter().map(String::as_str));
            let (code, what) = match kind {
                Kind::Update => ("cve_update_available", "更新すると直る CVE"),
                Kind::Acknowledged => ("cve_acknowledged", "影響がないと確かめた CVE"),
                Kind::Go => (
                    "cve_go_module",
                    "Go のモジュールとして照らした、参考の CVE (パッケージの中の版とは違うことがある)",
                ),
                Kind::Author => (
                    "cve_upstream_advisory",
                    "作者が GitHub で知らせた脆弱性のうち、上流の版では当たるもの (ディストリビューションが直したかは分からない)",
                ),
                Kind::NoFix | Kind::Exploited => ("cve_no_fix", "直った版がまだ無い CVE"),
            };
            let message = format!("{what} {count} 件: {parts}");
            out.push(Finding::new(*severity, code, "", message));
            continue;
        }
        let cves: Vec<String> = items.iter().map(|(_, i)| describe(i)).collect();
        let cves = list(cves.iter().map(String::as_str));
        let installed = &first.installed;
        // 全部が直る版を示す
        let fixed = items.iter().filter_map(|(_, i)| i.fixed.as_deref());
        let fixed = fixed.max_by(|a, b| first.scheme.map_or(Ordering::Equal, |s| s.compare(a, b)));
        let fixed = fixed.map_or("直った版はまだ無い".to_owned(), |f| {
            format!("{f} で直る")
        });
        let installed = if first.go {
            format!("{installed} (Go のモジュールとして照らした上流の版)")
        } else {
            installed.clone()
        };
        let (code, message) = match kind {
            Kind::Exploited => (
                "cve_exploited",
                format!(
                    "{subject} {installed} に、攻撃に使われているか、その見込みが高い CVE が {count} 件 ({fixed}): {cves}"
                ),
            ),
            Kind::Update => (
                "cve_update_pending",
                format!(
                    "{subject} {installed} に、更新で直る CVE が {count} 件残っている ({fixed}): {cves}"
                ),
            ),
            Kind::Author => (
                "cve_upstream_advisory",
                format!(
                    "{subject} {installed} に、作者が GitHub で知らせた脆弱性が、上流の版では {count} 件当たる。ディストリビューションが直したかは分からない (上流では、{fixed}): {cves}"
                ),
            ),
            Kind::NoFix | Kind::Acknowledged | Kind::Go => (
                "cve_no_fix",
                format!("{subject} {installed} に、直った版の無い CVE が {count} 件: {cves}"),
            ),
        };
        let mut finding = Finding::new(*severity, code, subject, message);
        let critical = items.iter().filter(|(s, _)| *s == Severity::Critical);
        finding.cves = critical.map(|(_, i)| i.cve.clone()).collect();
        out.push(finding);
    }
    out
}

fn describe(item: &Item) -> String {
    let mut notes = Vec::new();
    if item.exploited {
        notes.push("KEV".to_owned());
    }
    if let Some(epss) = item.epss.filter(|e| *e >= 0.01) {
        notes.push(format!("EPSS {:.0}%", epss * 100.0));
    }
    if item.high {
        notes.push("重い".to_owned());
    }
    if notes.is_empty() {
        item.cve.clone()
    } else {
        format!("{} ({})", item.cve, notes.join("、"))
    }
}

pub(crate) fn list<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    let shown: Vec<&str> = names.iter().take(10).copied().collect();
    let more = names.len() - shown.len();
    let shown = shown.join("、");
    if more == 0 {
        shown
    } else {
        format!("{shown} ほか {more} 件")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// 方針のサンプルの「既定」は、コードの既定値と同じ。サーバーごとの例も読める
    #[test]
    fn the_sample_policy_shows_the_defaults() {
        let text: String = include_str!("../../../examples/policy.toml")
            .lines()
            .map(|line| match line.strip_prefix('#') {
                Some(rest) if !rest.starts_with(' ') || rest.starts_with("  ") => rest,
                _ => line,
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        let sample = hell_audit_core::policy::Policy::parse(&text).unwrap();
        let read = |host| Policy::read(&sample.module(host, "cve")).unwrap();
        assert_eq!(
            format!("{:?}", read("db1")),
            format!("{:?}", Policy::default())
        );
        assert_eq!(read("web1").acknowledged.len(), 1);
    }
}
