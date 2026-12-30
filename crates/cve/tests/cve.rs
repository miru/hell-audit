//! 決めた答えを返す OSV.dev、KEV、EPSS、GitHub (OWASP CRS のリリースと勧告) を使った、照合の試験。
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use hell_audit_core::policy::Policy;
use hell_audit_core::report::Report;
use hell_audit_core::{Finding, Severity};
use hell_audit_cve::web::Web;
use hell_audit_cve::{Error, Options, check, last, prune, with_packages};
use hell_audit_modules::bundled::modsecurity;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// 名前と版から当たる記録の id を返す。記録は `vulns/<id>` で引く
#[derive(Default)]
struct Fake {
    /// (パッケージ名, 記録の id)
    hits: Vec<(&'static str, &'static str)>,
    records: BTreeMap<&'static str, Value>,
    exploited: Vec<&'static str>,
    /// KEV の項目 (CVE、作った所、製品、載った日)
    kev: Vec<(&'static str, &'static str, &'static str, String)>,
    epss: Vec<(&'static str, &'static str)>,
    /// GitHub の OWASP CRS のリリース
    releases: Option<Value>,
    /// リポジトリ → 作者の勧告のページ
    advisories: BTreeMap<&'static str, Vec<Value>>,
    down: Vec<&'static str>,
    sent: Mutex<Vec<String>>,
}

impl Web for Fake {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        assert_eq!(url, "https://api.osv.dev/v1/querybatch");
        if self.down.contains(&"osv") {
            return Err("落ちている".into());
        }
        let body: Value = serde_json::from_slice(body).unwrap();
        self.sent.lock().unwrap().push(body.to_string());
        let results: Vec<Value> = body["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                let mut ids: Vec<&str> = self
                    .hits
                    .iter()
                    .filter(|(name, _)| q["package"]["name"] == **name)
                    .map(|(_, id)| *id)
                    .collect();
                // 1 ページに 1 件ずつ返す
                let page: usize = q["page_token"].as_str().map_or(0, |t| t.parse().unwrap());
                if ids.is_empty() {
                    return json!({});
                }
                let more = page + 1 < ids.len();
                let id = ids.remove(page);
                let mut result = json!({"vulns": [{"id": id, "modified": "1"}]});
                if more {
                    result["next_page_token"] = json!((page + 1).to_string());
                }
                result
            })
            .collect();
        Ok(json!({ "results": results }).to_string().into_bytes())
    }

    fn get_all(&self, urls: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
        let one = |url: &String| {
            self.sent.lock().unwrap().push(url.clone());
            let body = if let Some(id) = url.strip_prefix("https://api.osv.dev/v1/vulns/") {
                self.records.get(id)?.clone()
            } else if url.contains("cisa.gov") && !self.down.contains(&"kev") {
                let mut list: Vec<Value> =
                    self.exploited.iter().map(|c| json!({"cveID": c})).collect();
                list.extend(self.kev.iter().map(|(cve, vendor, product, added)| {
                    json!({"cveID": cve, "vendorProject": vendor, "product": product, "dateAdded": added})
                }));
                json!({ "vulnerabilities": list })
            } else if url
                == "https://api.github.com/repos/coreruleset/coreruleset/releases?per_page=20"
                && !self.down.contains(&"crs")
            {
                self.releases.clone()?
            } else if url.contains("api.first.org") && !self.down.contains(&"epss") {
                let rows = self.epss.iter().filter(|(c, _)| url.contains(c));
                let rows: Vec<Value> = rows.map(|(c, e)| json!({"cve": c, "epss": e})).collect();
                json!({ "data": rows })
            } else {
                return None;
            };
            Some(body.to_string().into_bytes())
        };
        Ok(urls.iter().map(one).collect())
    }

    fn get_pages(&self, url: &str) -> Result<Vec<Vec<u8>>, String> {
        self.sent.lock().unwrap().push(url.to_owned());
        let repo = url
            .strip_prefix("https://api.github.com/repos/")
            .and_then(|r| r.strip_suffix("/security-advisories?state=published&per_page=100"))
            .unwrap();
        if self.down.contains(&"ghsa") {
            return Err("落ちている".into());
        }
        let pages = self.advisories.get(repo).ok_or("404")?;
        Ok(pages.iter().map(|p| p.to_string().into_bytes()).collect())
    }
}

impl Fake {
    /// KEV は空だと失敗として扱われるので、関係のないものを 1 つ入れておく
    fn new() -> Self {
        Fake {
            exploited: vec!["CVE-2000-0001"],
            ..Fake::default()
        }
    }

    fn record(mut self, package: &'static str, id: &'static str, record: Value) -> Self {
        self.hits.push((package, id));
        self.records.insert(id, record);
        self
    }

    /// Ubuntu の記録
    fn ubuntu(self, package: &'static str, id: &'static str, fixed: &str, priority: &str) -> Self {
        let mut events = vec![json!({"introduced": "0"})];
        if !fixed.is_empty() {
            events.push(json!({ "fixed": fixed }));
        }
        let range = json!([{"type": "ECOSYSTEM", "events": events}]);
        let record = json!({
            "id": id,
            "upstream": [id.trim_start_matches("UBUNTU-")],
            "details": "In the Linux kernel, the following vulnerability has been resolved: tcp: fix it",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                {"type": "Ubuntu", "score": priority},
            ],
            "affected": [
                {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": package}, "ranges":
                    [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "99"}]}]},
                {"package": {"ecosystem": "Ubuntu:26.04:LTS", "name": package}, "ranges": range},
            ],
        });
        self.record(package, id, record)
    }
}

fn at(hours: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::days(20_000) + Duration::hours(hours)
}

const WAIT: std::time::Duration = std::time::Duration::from_secs(20);

fn opts(hours: i64) -> Options {
    Options {
        now: at(hours),
        wait: WAIT,
        watch: false,
    }
}

fn report(os: &str, version: &str, packages: Value) -> Report {
    let report = json!({
        "schema": 1, "agent_version": "0", "hostname": "x",
        "os": {"id": os, "version_id": version, "pretty_name": os, "family": "other"},
        "generated_at": "2026-01-01T00:00:00Z",
        "modules": {"packages": {"version": 2, "duration_ms": 1, "status": "ok",
            "facts": {"data": {"kernel_release": "7.0.0-44-generic", "packages": packages}}}},
    });
    Report::parse(report.to_string().as_bytes()).unwrap()
}

fn deb(source: &str, version: &str) -> Value {
    json!({"source": source, "version": version, "official": true})
}

fn ubuntu(packages: &[Value]) -> Report {
    let mut all = packages.to_vec();
    all.push(
        json!({"source": "linux", "version": "7.0.0-44.44", "official": true, "kernel": true}),
    );
    report("ubuntu", "26.04", json!(all))
}

fn run(web: &Fake, dir: &Path, report: &Report, policy: &str, hours: i64) -> Vec<Finding> {
    let policy = Policy::parse(policy).unwrap().module("web1", "cve");
    check(web, dir, "web1", report, &policy, &opts(hours)).unwrap()
}

fn short(findings: &[Finding]) -> Vec<(&str, &str, Severity)> {
    findings
        .iter()
        .map(|f| (f.code.as_str(), f.subject.as_str(), f.severity))
        .collect()
}

use Severity::{Critical, Info, Warning};

#[test]
fn an_update_becomes_a_problem_when_it_stays() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new()
        .ubuntu("curl", "UBUNTU-CVE-2026-1001", "8.0-1ubuntu2", "medium")
        .ubuntu("curl", "UBUNTU-CVE-2026-1002", "8.0-1ubuntu3", "high")
        // 別の版の記録が混ざっても、入れている版に当たらなければ出さない
        .ubuntu("curl", "UBUNTU-CVE-2026-1003", "8.0-1ubuntu1", "high");
    let installed = ubuntu(&[deb("curl", "8.0-1ubuntu1")]);

    let first = run(&web, dir.path(), &installed, "", 0);
    assert_eq!(short(&first), [("cve_update_available", "", Info)]);
    assert!(first[0].message.contains("2 件: curl 2 件"));

    let later = run(&web, dir.path(), &installed, "", 25);
    assert_eq!(short(&later), [("cve_update_pending", "curl", Warning)]);
    assert!(later[0].message.contains("8.0-1ubuntu3 で直る"));
    assert!(!later[0].message.contains("CVE-2026-1003"));

    // 更新すると消える
    let updated = ubuntu(&[deb("curl", "8.0-1ubuntu3")]);
    assert_eq!(short(&run(&web, dir.path(), &updated, "", 26)), []);
}

#[test]
fn what_is_reachable_and_heavy_comes_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new()
        .ubuntu("nginx", "UBUNTU-CVE-2026-1001", "2", "high")
        .ubuntu("openssl", "UBUNTU-CVE-2026-1002", "", "high")
        .ubuntu("openssl", "UBUNTU-CVE-2026-1003", "", "low")
        .ubuntu("vim", "UBUNTU-CVE-2026-1004", "", "high")
        .ubuntu("bash", "UBUNTU-CVE-2026-1005", "", "low")
        .ubuntu("zlib", "UBUNTU-CVE-2026-1006", "", "low")
        .ubuntu("linux", "UBUNTU-CVE-2026-1007", "", "high");
    web.exploited.push("CVE-2026-1005");
    web.epss = vec![("CVE-2026-1006", "0.42"), ("CVE-2026-1004", "0.9")];
    let packages: Vec<Value> = ["nginx", "openssl", "vim", "bash", "zlib"]
        .iter()
        .map(|n| deb(n, "1"))
        .collect();
    let findings = run(&web, dir.path(), &ubuntu(&packages), "", 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_exploited", "bash", Critical),
            ("cve_exploited", "zlib", Critical),
            ("cve_update_pending", "nginx", Critical),
            ("cve_no_fix", "linux", Warning),
            ("cve_no_fix", "openssl", Warning),
            ("cve_no_fix", "", Info),
        ]
    );
    assert!(findings[1].message.contains("EPSS 42%"));

    // 送るのは名前と版と CVE の番号だけ
    let sent = web.sent.lock().unwrap().join("\n");
    assert!(!sent.contains("web1") && !sent.contains("generic"));
}

#[test]
fn acknowledged_until_the_day() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new().ubuntu("nginx", "UBUNTU-CVE-2026-1001", "2", "high");
    let installed = ubuntu(&[deb("nginx", "1")]);
    let day = at(0).date();
    let policy = format!(
        "[[modules.cve.acknowledged]]\npackage = \"nginx\"\ncve = \"CVE-2026-1001\"\nreason = \"使っていない\"\nuntil = \"{day}\"\n"
    );
    let findings = run(&web, dir.path(), &installed, &policy, 0);
    assert_eq!(short(&findings), [("cve_acknowledged", "", Info)]);
    let findings = run(&web, dir.path(), &installed, &policy, 48);
    assert_eq!(
        short(&findings),
        [("cve_update_pending", "nginx", Critical)]
    );

    let bad = Policy::parse(&policy.replace(&day.to_string(), "soon")).unwrap();
    let bad = bad.module("web1", "cve");
    let result = check(&web, dir.path(), "web1", &installed, &bad, &opts(0));
    assert!(matches!(result, Err(Error::Policy(_))));
}

#[test]
fn a_new_issue_without_a_fix_stands_out_for_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let installed = ubuntu(&[deb("openssl", "1")]);
    let web = Fake::new().ubuntu("openssl", "UBUNTU-CVE-2026-1001", "", "low");
    let quiet = [("cve_no_fix", "", Info)];
    assert_eq!(short(&run(&web, dir.path(), &installed, "", 0)), quiet);
    let web = web.ubuntu("openssl", "UBUNTU-CVE-2026-1002", "", "low");
    let findings = run(&web, dir.path(), &installed, "", 2);
    assert_eq!(
        short(&findings),
        [("cve_no_fix", "openssl", Warning), ("cve_no_fix", "", Info)]
    );
    assert_eq!(short(&run(&web, dir.path(), &installed, "", 27)), quiet);
}

#[test]
fn rpm() {
    let dir = tempfile::tempdir().unwrap();
    let advisory = |id: &str, name: &str, ecosystem: &str, fixed: &str| {
        json!({
            "id": id,
            "summary": "Important: security update",
            "upstream": ["CVE-2026-2001", "CVE-2026-2002"],
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
        })
    };
    let package = |source: &str, version: &str, binary: &str| json!({"source": source, "version": version, "official": true, "binaries": {binary: version}});
    let mut module = package("nodejs", "1:18.1-1.module+el10", "nodejs");
    module["stream"] = json!("nodejs:18");
    let mut epel = package("htop", "3-1.el10", "htop");
    epel["official"] = json!(false);
    let packages = json!([
        package("openssl", "1:3.5.1-1.el10", "openssl-libs"),
        package("perl", "1-1.el10", "perl-libs"),
        module,
        epel,
    ]);

    let web = Fake::new()
        .record(
            "openssl-libs",
            "RLSA-2026:1",
            advisory(
                "RLSA-2026:1",
                "openssl-libs",
                "Rocky Linux:10",
                "1:3.5.10-1.el10_3",
            ),
        )
        .record(
            "perl",
            "RLSA-2026:2",
            advisory("RLSA-2026:2", "perl", "Rocky Linux:10", "4:5-1.module+el10"),
        );
    let findings = run(
        &web,
        dir.path(),
        &report("rocky", "10.3", packages.clone()),
        "",
        0,
    );
    assert_eq!(
        short(&findings),
        [
            ("cve_update_pending", "openssl", Critical),
            ("cve_not_checked", "", Info)
        ]
    );
    assert!(
        findings[0]
            .message
            .contains("2 件残っている (1:3.5.10-1.el10_3 で直る)")
    );
    for name in ["htop", "nodejs (nodejs:18)", "カーネル 7.0.0-44-generic"] {
        assert!(findings[1].message.contains(name), "{name}");
    }

    // Red Hat は、別の製品の記録も混ざって返ってくる
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new()
        .record(
            "openssl",
            "RHSA-2026:1",
            advisory("RHSA-2026:1", "openssl", "Red Hat:hummingbird:1", "1:4-1"),
        )
        .record(
            "perl",
            "RHSA-2026:2",
            advisory(
                "RHSA-2026:2",
                "perl",
                "Red Hat:enterprise_linux:10.1",
                "2-1",
            ),
        );
    let findings = run(&web, dir.path(), &report("rhel", "10.0", packages), "", 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_not_checked", "", Info),
            ("cve_update_available", "", Info)
        ]
    );
    assert!(findings[1].message.contains("perl 2 件"));
}

#[test]
fn failures_are_not_read_as_no_problem() {
    let dir = tempfile::tempdir().unwrap();
    let installed = ubuntu(&[deb("openssl", "1")]);
    let run_result =
        |web: &Fake, report: &Report| check(web, dir.path(), "web1", report, &json!({}), &opts(0));

    let mut web = Fake::new().ubuntu("openssl", "UBUNTU-CVE-2026-1001", "", "low");
    web.down = vec!["osv"];
    assert!(matches!(
        run_result(&web, &installed),
        Err(Error::Web("OSV.dev", _))
    ));

    web.down = vec!["kev", "epss"];
    let findings = run_result(&web, &installed).unwrap();
    assert_eq!(
        short(&findings)[..2],
        [
            ("cve_source_failed", "CISA KEV", Warning),
            ("cve_source_failed", "FIRST EPSS", Warning)
        ]
    );

    // 空の KEV は一覧として受け取らない
    web.down = vec![];
    web.exploited.clear();
    let findings = run_result(&web, &installed).unwrap();
    assert!(short(&findings).contains(&("cve_source_failed", "CISA KEV", Warning)));

    // 記録を 1 つ読めない
    let mut web = Fake::new().ubuntu("openssl", "UBUNTU-CVE-2026-1009", "", "low");
    web.records.clear();
    let findings = run_result(&web, &installed).unwrap();
    assert_eq!(short(&findings)[0], ("cve_incomplete", "", Warning));
    // 前の回に見つけたものは消えない
    assert_eq!(short(&findings)[1], ("cve_no_fix", "", Info));

    let stream = report("centos", "10", json!([]));
    let findings = run_result(&web, &stream).unwrap();
    assert_eq!(short(&findings), [("cve_unsupported_os", "", Warning)]);

    let mut old = installed.clone();
    old.modules.clear();
    assert!(matches!(run_result(&web, &old), Err(Error::NoPackages)));

    std::fs::write(dir.path().join("hosts/web1.json"), "{").unwrap();
    assert!(run_result(&web, &installed).is_err());
}

#[test]
fn hostile_names_are_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let installed = ubuntu(&[deb("a\"b", "1"), deb("ok", "1 2"), deb("../x", "1")]);
    let findings = run(&web, dir.path(), &installed, "", 0);
    assert_eq!(short(&findings), [("cve_not_checked", "", Info)]);
    let sent = web.sent.lock().unwrap().join("\n");
    assert!(sent.contains("linux") && !sent.contains("../x") && !sent.contains("1 2"));
}

/// `lock` は、プログラムの Cargo.lock の中身。`null` なら読めなかった
fn with_cargo(lock: Value) -> Report {
    let mut report = serde_json::to_value(ubuntu(&[])).unwrap();
    report["modules"]["cargo"] = json!({"version": 1, "duration_ms": 1, "status": "ok",
        "facts": {"data": {"locks": {"app": lock}}}});
    Report::parse(report.to_string().as_bytes()).unwrap()
}

#[test]
fn crates() {
    let advisory = |id: &str, aliases: Value, name: &str, events: Value, kind: Value| {
        json!({
            "id": id, "aliases": aliases,
            "database_specific": {"severity": "HIGH"},
            "affected": [{
                "package": {"ecosystem": "crates.io", "name": name},
                "ranges": [{"type": "SEMVER", "events": events}],
                "database_specific": {"informational": kind},
            }],
        })
    };
    let fixed = |v: &str| json!([{"introduced": "0.0.0-0"}, {"fixed": v}]);
    let web = Fake::new()
        // 同じ問題の 2 つの記録。CVE の番号は無い
        .record(
            "zip",
            "GHSA-aaaa-bbbb-cccc",
            advisory(
                "GHSA-aaaa-bbbb-cccc",
                json!(["RUSTSEC-2026-0001"]),
                "zip",
                fixed("9.0.0"),
                Value::Null,
            ),
        )
        .record(
            "zip",
            "RUSTSEC-2026-0001",
            advisory(
                "RUSTSEC-2026-0001",
                json!(["GHSA-aaaa-bbbb-cccc"]),
                "zip",
                fixed("10.0.0"),
                Value::Null,
            ),
        )
        .record(
            "paste",
            "RUSTSEC-2024-0436",
            advisory(
                "RUSTSEC-2024-0436",
                json!([]),
                "paste",
                json!([{"introduced": "0.0.0-0"}]),
                json!("unmaintained"),
            ),
        );
    let lock = |zip: &str| {
        json!({"crates": {"zip": [zip, "10.0.0"], "paste": ["1.0.15"], "a/b": ["1"]},
               "other": ["forked"]})
    };
    let dir = tempfile::tempdir().unwrap();
    let findings = run(&web, dir.path(), &with_cargo(lock("6.0.0")), "", 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_not_checked", "", Info),
            ("cve_update_available", "", Info)
        ]
    );
    assert!(findings[0].message.contains("app:a/b、app:forked"));
    assert!(
        findings[1].message.contains("1 件: app:zip 1 件"),
        "{}",
        findings[1].message
    );
    assert!(!web.sent.lock().unwrap().join("\n").contains("a/b"));

    // 読めなかった回をはさんでも、残っている時間は数え直さない
    let findings = run(&web, dir.path(), &with_cargo(Value::Null), "", 23);
    assert_eq!(short(&findings), [("cve_update_available", "", Info)]);
    let findings = run(&web, dir.path(), &ubuntu(&[]), "", 24);
    assert_eq!(
        short(&findings),
        [("cve_update_pending", "app:zip", Warning)]
    );
    assert!(findings[0].message.contains("10.0.0 で直る"));

    // 外から届くプログラムと書けば、重いものはすぐに知らせる
    let policy = "[modules.cve]\ninternet = [\"app\"]\n";
    let findings = run(&web, dir.path(), &with_cargo(lock("6.0.0")), policy, 25);
    assert_eq!(
        short(&findings)[0],
        ("cve_update_pending", "app:zip", Critical)
    );
    // 形の違う名前が混ざっているあいだは、直ったことにしない
    let findings = run(&web, dir.path(), &with_cargo(lock("10.0.0")), policy, 26);
    assert_eq!(short(&findings).len(), 2);
    let mut updated = lock("10.0.0");
    updated["crates"].as_object_mut().unwrap().remove("a/b");
    let findings = run(&web, dir.path(), &with_cargo(updated), policy, 27);
    assert_eq!(short(&findings), [("cve_not_checked", "", Info)]);
}

/// CVE の番号が後から付いても、残っている時間を数え直さない
#[test]
fn a_renamed_issue_keeps_its_age() {
    let dir = tempfile::tempdir().unwrap();
    let web = |aliases: Value, id: &'static str| {
        let record = json!({
            "id": id, "aliases": aliases,
            "affected": [{"package": {"ecosystem": "crates.io", "name": "zip"}, "ranges":
                [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}]}],
        });
        Fake::new().record("zip", id, record)
    };
    let installed = with_cargo(json!({"crates": {"zip": ["6.0.0"]}, "other": []}));
    let first = web(json!([]), "RUSTSEC-2026-0001");
    run(&first, dir.path(), &installed, "", 0);
    let second = web(
        json!(["RUSTSEC-2026-0001", "CVE-2026-1001"]),
        "GHSA-aaaa-bbbb-cccc",
    );
    let findings = run(&second, dir.path(), &installed, "", 25);
    assert_eq!(
        short(&findings),
        [("cve_update_pending", "app:zip", Warning)]
    );
    assert!(findings[0].message.contains("CVE-2026-1001"));
    assert!(!findings[0].message.contains("RUSTSEC"));
}

/// 前の版が書いた控えと結果を読める
#[test]
fn reads_what_the_previous_version_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let web = || Fake::new().ubuntu("curl", "USN-1-1", "2", "medium");
    let installed = ubuntu(&[deb("curl", "1")]);
    run(&web(), dir.path(), &installed, "", 0);
    let change = |file: &str, change: &dyn Fn(&mut Value)| {
        let file = dir.path().join(file);
        let mut value: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        change(&mut value);
        std::fs::write(file, value.to_string()).unwrap();
    };
    change("hosts/web1.json", &|v| {
        let item = v["items"][0].as_object_mut().unwrap();
        item.remove("scheme").unwrap();
        item.remove("names").unwrap();
    });
    change("osv/ubuntu-26.04/USN-1-1.json", &|v| {
        v["record"]
            .as_object_mut()
            .unwrap()
            .remove("names")
            .unwrap();
        v["record"]["cves"] = json!([]);
    });
    let findings = run(&web(), dir.path(), &installed, "", 25);
    assert_eq!(short(&findings), [("cve_update_pending", "curl", Warning)]);
}

/// cargo を設定で切ったら、前に見つけたクレートの問題を持ち越さない。黙って消えたときは持ち越す
#[test]
fn turning_cargo_off_drops_its_issues() {
    let dir = tempfile::tempdir().unwrap();
    let record = json!({
        "id": "CVE-2026-1001", "aliases": [],
        "affected": [{"package": {"ecosystem": "crates.io", "name": "zip"}, "ranges":
            [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}]}],
    });
    let web = Fake::new().record("zip", "CVE-2026-1001", record);
    let installed = with_cargo(json!({"crates": {"zip": ["6.0.0"]}, "other": []}));
    assert_eq!(run(&web, dir.path(), &installed, "", 0).len(), 1);
    let mut report = ubuntu(&[]);
    report.modules.remove("cargo");
    assert_eq!(run(&web, dir.path(), &report, "", 1).len(), 1);
    report.disabled.insert("cargo".into());
    assert_eq!(run(&web, dir.path(), &report, "", 2).len(), 0);
}

/// 乗っ取られたサーバーは、agent の上限を守らない
#[test]
fn crates_over_the_limit_are_not_checked() {
    let web = Fake::new();
    let many: BTreeMap<String, [&str; 1]> =
        (0..5001).map(|n| (format!("a{n}"), ["1.0.0"])).collect();
    let mut odd = serde_json::to_value(with_cargo(Value::Null)).unwrap();
    odd["modules"]["cargo"]["facts"]["data"]["locks"] =
        json!({"a@b": {"crates": {"zip": ["1.0.0"]}, "other": []}});
    let odd = Report::parse(odd.to_string().as_bytes()).unwrap();
    for report in [with_cargo(json!({"crates": many, "other": []})), odd] {
        let dir = tempfile::tempdir().unwrap();
        let findings = run(&web, dir.path(), &report, "", 0);
        assert_eq!(short(&findings), [("cve_not_checked", "", Info)]);
    }
    assert!(!web.sent.lock().unwrap().join("\n").contains("crates.io"));
}

/// 同じ問題の記録の片方にだけ CVE の番号が付いても、1 件に数え、残っている時間を数え直さない
#[test]
fn one_issue_with_and_without_a_cve_number() {
    let dir = tempfile::tempdir().unwrap();
    let web = |aliases: Value| {
        let record = |id: &str, aliases: Value, fixed: &str| {
            json!({
                "id": id, "aliases": aliases,
                "affected": [{"package": {"ecosystem": "crates.io", "name": "zip"}, "ranges":
                    [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
            })
        };
        Fake::new()
            .record(
                "zip",
                "GHSA-aaaa-bbbb-cccc",
                record("GHSA-aaaa-bbbb-cccc", aliases, "8.0.0"),
            )
            .record(
                "zip",
                "RUSTSEC-2026-0001",
                record("RUSTSEC-2026-0001", json!(["GHSA-aaaa-bbbb-cccc"]), "9.0.0"),
            )
    };
    let installed = |version: &str| with_cargo(json!({"crates": {"zip": [version]}, "other": []}));
    run(&web(json!([])), dir.path(), &installed("6.0.0"), "", 0);
    // 読めない版を書かれても、直ったことにしない
    let findings = run(&web(json!([])), dir.path(), &installed("-6.0.0"), "", 1);
    assert_eq!(
        short(&findings),
        [
            ("cve_not_checked", "", Info),
            ("cve_update_available", "", Info)
        ]
    );
    let dir2 = tempfile::tempdir().unwrap();
    for hours in [0, 25] {
        // 記録の控えは更新の時刻で決まるので、控えだけを替える
        let web = web(if hours == 0 {
            json!([])
        } else {
            json!(["CVE-2026-1001"])
        });
        if hours == 25 {
            std::fs::remove_dir_all(dir2.path().join("osv")).unwrap();
        }
        let findings = run(&web, dir2.path(), &installed("6.0.0"), "", hours);
        if hours == 25 {
            assert_eq!(
                short(&findings),
                [("cve_update_pending", "app:zip", Warning)]
            );
            let message = &findings[0].message;
            assert!(message.contains("CVE-2026-1001") && message.contains("9.0.0 で直る"));
            assert!(!message.contains("GHSA"), "{message}");
        }
    }
}

/// 報告の JSON を書き換える
fn edited(report: &Report, edit: impl Fn(&mut Value)) -> Report {
    let mut value = serde_json::to_value(report).unwrap();
    edit(&mut value);
    Report::parse(value.to_string().as_bytes()).unwrap()
}

/// `snap list` の結果を足す
fn with_snaps(report: &Report, snaps: Value) -> Report {
    edited(report, |v| {
        v["modules"]["packages"]["facts"]["data"]["snaps"] = snaps.clone();
    })
}

/// `at(0)` の日から `days` 日前
fn days_ago(days: i64) -> String {
    (at(0).date() - Duration::days(days)).to_string()
}

#[test]
fn snaps_are_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let snaps = json!({"installed": {"certbot": "5.1.0", "core24": "20250526"}, "unreadable": 2});
    let installed = with_snaps(&ubuntu(&[]), snaps);
    let findings = run(&web, dir.path(), &installed, "", 0);
    assert_eq!(short(&findings), [("cve_not_checked", "", Info)]);
    for name in ["certbot (snap)", "core24 (snap)", "snap (形の違う 2 行)"] {
        assert!(findings[0].message.contains(name), "{name}");
    }
    // snap は OSV.dev に聞かない
    assert!(!web.sent.lock().unwrap().join("\n").contains("certbot"));

    // 一覧を取れなかったことは、snap が無いのと区別する
    let failed = with_snaps(&ubuntu(&[]), json!({"installed": null}));
    let findings = run(&web, dir.path(), &failed, "", 1);
    assert!(findings[0].message.contains("snap (一覧を取れなかった)"));
    assert_eq!(short(&run(&web, dir.path(), &ubuntu(&[]), "", 2)), []);
}

#[test]
fn kev_names_for_what_cannot_be_checked() {
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new();
    web.kev = vec![
        ("CVE-2026-3001", "EFF", "Certbot", days_ago(7)),
        ("CVE-2026-3002", "Docker", "Desktop", days_ago(8)),
        ("CVE-2026-3003", "Docker", "Engine", days_ago(30)),
        // 30 日より前のものは、語を決めたときに確かめたものとみなす
        ("CVE-2026-3004", "Docker", "Old", days_ago(31)),
        ("CVE-2026-3005", "Example", "Dockerish", "soon".into()),
        // 入っていない部品
        ("CVE-2026-3006", "Tailscale", "Tailscale", days_ago(0)),
    ];
    let mut docker = deb("docker-ce", "5:29.10.1-1~ubuntu.26.04~resolute");
    docker["official"] = json!(false);
    let installed = with_snaps(
        &ubuntu(&[docker]),
        json!({"installed": {"certbot": "5.1.0"}, "unreadable": 0}),
    );
    let policy = "[modules.cve.kev_names]\ncertbot = [\"certbot\"]\ndocker-ce = [\"Docker\"]\ntailscale = [\"tailscale\"]\n";
    let findings = run(&web, dir.path(), &installed, policy, 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_kev_name", "certbot", Critical),
            ("cve_kev_name", "docker-ce", Warning),
            ("cve_not_checked", "", Info),
        ]
    );
    let docker = &findings[1].message;
    for cve in ["CVE-2026-3002", "CVE-2026-3003", "CVE-2026-3005"] {
        assert!(docker.contains(cve), "{cve}: {docker}");
    }
    assert!(docker.contains("載った日は分からない"));
    assert!(!docker.contains("CVE-2026-3004"));
    // KEV で拾えても、照らしてはいないので隠さない
    assert!(findings[2].message.contains("certbot (snap)"));
    assert!(findings[2].message.contains("docker-ce"));

    // 8 日目からは warning
    let later = run(&web, dir.path(), &installed, policy, 24);
    assert_eq!(short(&later)[0], ("cve_kev_name", "certbot", Warning));

    // 影響がないと確かめたものは info
    let acknowledged = format!(
        "{policy}[[modules.cve.acknowledged]]\npackage = \"certbot\"\ncve = \"CVE-2026-3001\"\nreason = \"使っていない\"\nuntil = \"{}\"\n",
        at(0).date()
    );
    let findings = run(&web, dir.path(), &installed, &acknowledged, 0);
    assert_eq!(short(&findings)[1], ("cve_kev_name", "certbot", Info));

    // 空の語は、KEV の全部に当たってしまう
    let bad = Policy::parse("[modules.cve.kev_names]\ncertbot = [\" \"]\n").unwrap();
    let result = check(
        &web,
        dir.path(),
        "web1",
        &installed,
        &bad.module("web1", "cve"),
        &opts(0),
    );
    assert!(matches!(result, Err(Error::Policy(_))));
}

#[test]
fn go_modules_are_a_hint() {
    let go = |id: &'static str, cve: &str, name: &str, fixed: &str| {
        json!({
            "id": id, "aliases": [cve],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Go", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
        })
    };
    let mut web = Fake::new()
        .record(
            "github.com/docker/docker",
            "GO-2026-0001",
            go(
                "GO-2026-0001",
                "CVE-2026-4001",
                "github.com/docker/docker",
                "29.10.2",
            ),
        )
        .record(
            "tailscale.com",
            "GO-2026-0002",
            go("GO-2026-0002", "CVE-2026-4002", "tailscale.com", "1.92.0"),
        );
    web.exploited.push("CVE-2026-4002");
    let outside = |source: &str, version: &str| {
        let mut package = deb(source, version);
        package["official"] = json!(false);
        package
    };
    let installed = ubuntu(&[
        outside("docker-ce", "5:29.10.1-1~ubuntu.26.04~resolute"),
        outside("tailscale", "1.90.1"),
        // 書いていないものと、上流の版を読めないものは照らせない
        outside("htop", "3.3-1"),
        outside("containerd.io", "2.1-1"),
    ]);
    let policy = "[modules.cve.go_modules]\ndocker-ce = \"github.com/docker/docker\"\ntailscale = \"tailscale.com\"\n\"containerd.io\" = \"github.com/containerd/containerd/v2\"\n";
    let dir = tempfile::tempdir().unwrap();
    // 直った版が 24 時間入っていなくても、攻撃に使われていなければ参考のまま
    let findings = run(&web, dir.path(), &installed, policy, 0);
    let findings25 = run(&web, dir.path(), &installed, policy, 25);
    for findings in [&findings, &findings25] {
        assert_eq!(
            short(findings),
            [
                ("cve_exploited", "tailscale", Critical),
                ("cve_go_module", "", Info),
                ("cve_not_checked", "", Info),
            ]
        );
    }
    assert!(findings[0].message.contains("1.92.0 で直る"));
    assert!(findings[0].message.contains("Go のモジュール"));
    assert!(findings[1].message.contains("docker-ce 1 件"));
    let unchecked = &findings[2].message;
    assert!(unchecked.contains("htop") && unchecked.contains("containerd.io"));
    assert!(!unchecked.contains("docker-ce") && !unchecked.contains("tailscale"));
    let sent = web.sent.lock().unwrap().join("\n");
    assert!(sent.contains(
        r#"{"package":{"ecosystem":"Go","name":"github.com/docker/docker"},"version":"29.10.1"}"#
    ));
    assert!(!sent.contains(r#""name":"docker-ce""#));

    // 消したパッケージの結果は残らない (クレートの結果と取り違えない)
    let removed = ubuntu(&[outside("htop", "3.3-1")]);
    assert_eq!(
        short(&run(&web, dir.path(), &removed, policy, 26)),
        [("cve_not_checked", "", Info)]
    );

    // RPM も、エポックと改訂を除いた版で聞く
    let dir = tempfile::tempdir().unwrap();
    let rpm = json!({"source": "docker-ce", "version": "3:29.1.3-1.el10", "official": false,
        "binaries": {"docker-ce": "3:29.1.3-1.el10"}});
    let rocky = report("rocky", "10.1", json!([rpm]));
    run(&web, dir.path(), &rocky, policy, 0);
    let sent = web.sent.lock().unwrap().join("\n");
    assert!(sent.contains(r#""name":"github.com/docker/docker"},"version":"29.1.3"}"#));

    let bad = Policy::parse("[modules.cve.go_modules]\nx = \"../a b\"\n").unwrap();
    let result = check(
        &web,
        dir.path(),
        "web1",
        &installed,
        &bad.module("web1", "cve"),
        &opts(0),
    );
    assert!(matches!(result, Err(Error::Policy(_))));
}

/// ModSecurity の監査ログに CRS の版がある報告
fn with_crs(crs: &str) -> Report {
    let data = modsecurity::Data {
        enabled: true,
        log: Some(modsecurity::Log {
            crs: Some(crs.to_owned()),
            ..modsecurity::Log::default()
        }),
    };
    edited(&ubuntu(&[]), |v| {
        v["modules"]["modsecurity"] = json!({"version": 2, "duration_ms": 1, "status": "ok",
            "facts": {"data": data}});
    })
}

fn release(tag: &str, body: &str) -> Value {
    json!({"tag_name": tag, "prerelease": false, "draft": false, "body": body})
}

#[test]
fn newer_crs_releases() {
    let mut web = Fake::new();
    let mut rc = release("v4.34.0-rc1", "security");
    rc["prerelease"] = json!(true);
    let mut draft = release("v5.0.0", "CVE-2026-1");
    draft["draft"] = json!(true);
    web.releases = Some(json!([
        rc,
        draft,
        release("v4.33.0", "Fixes GHSA-abcd-efgh-ijkl"),
        release("nightly", "security"),
        release("v4.32.0", "New rules for PHP"),
        release("v4.31.0", "Security fixes"),
        {"tag_name": "v4.30.0", "prerelease": false, "draft": false, "body": null},
    ]));
    let dir = tempfile::tempdir().unwrap();
    let crs = with_crs("4.31.0");
    let findings = run(&web, dir.path(), &crs, "", 0);
    assert_eq!(short(&findings), [("cve_crs_update", "OWASP CRS", Warning)]);
    let message = &findings[0].message;
    assert!(
        message.contains("4.31.0 より新しい版がある: 4.33.0 (セキュリティの修正あり)、4.32.0"),
        "{message}"
    );
    assert!(!message.contains("4.34") && !message.contains("5.0.0"));

    // 控えは 1 日使い、取れなければ古い控えで判定して知らせる
    web.down = vec!["crs"];
    assert_eq!(
        short(&run(&web, dir.path(), &crs, "", 23)),
        short(&findings)
    );
    let stale = run(&web, dir.path(), &crs, "", 24);
    assert_eq!(
        short(&stale),
        [
            ("cve_crs_update", "OWASP CRS", Warning),
            ("cve_source_failed", "OWASP CRS", Warning),
        ]
    );
    let asked = |web: &Fake| {
        let sent = web.sent.lock().unwrap();
        sent.iter().filter(|u| u.contains("api.github.com")).count()
    };
    assert_eq!(asked(&web), 2);

    // セキュリティの修正の無い新しい版は info
    let mut web = Fake::new();
    web.releases = Some(json!([release("v4.32.0", "New rules")]));
    let dir = tempfile::tempdir().unwrap();
    let findings = run(&web, dir.path(), &crs, "", 0);
    assert_eq!(short(&findings), [("cve_crs_update", "OWASP CRS", Info)]);
    // 新しい版が無ければ何も出さない
    let newest = with_crs("4.32.0");
    assert_eq!(short(&run(&web, dir.path(), &newest, "", 0)), []);

    // 取れなければ、新しい版が無いとは言わない
    let mut web = Fake::new();
    web.releases = Some(json!([]));
    for down in [vec![], vec!["crs"]] {
        web.down = down;
        let dir = tempfile::tempdir().unwrap();
        let findings = run(&web, dir.path(), &crs, "", 0);
        assert_eq!(
            short(&findings),
            [("cve_source_failed", "OWASP CRS", Warning)]
        );
    }

    // 版を読めなければ照らせないものに入れる。ModSecurity の結果が無ければ何もしない
    let web = Fake::new();
    let dir = tempfile::tempdir().unwrap();
    let findings = run(&web, dir.path(), &with_crs("4.31"), "", 0);
    assert_eq!(short(&findings), [("cve_not_checked", "", Info)]);
    assert!(findings[0].message.contains("OWASP CRS"));
    assert_eq!(short(&run(&web, dir.path(), &ubuntu(&[]), "", 0)), []);
    assert_eq!(asked(&web), 0);
}

/// CVE の番号だけを残していた前の版の KEV の控えは、古いとみなして取り直す
#[test]
fn prune_drops_only_what_is_no_longer_used() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new().ubuntu("nginx", "UBUNTU-CVE-2026-1", "2", "medium");
    let report = ubuntu(&[deb("nginx", "1")]);
    run(&web, dir.path(), &report, "", 0);

    let now = OffsetDateTime::now_utc();
    let limit = now - Duration::days(120);
    let age = |path: &str, days: i64| {
        let path = dir.path().join(path);
        let file = std::fs::File::options()
            .append(true)
            .create(true)
            .open(&path)
            .unwrap();
        file.set_modified((now - Duration::days(days)).into())
            .unwrap();
        path
    };
    let used = "osv/ubuntu-26.04/UBUNTU-CVE-2026-1.json";
    assert!(dir.path().join(used).exists());
    age(used, 200);
    let unused = age("osv/ubuntu-26.04/UBUNTU-CVE-2020-1.json", 121);
    let recent = age("osv/ubuntu-26.04/UBUNTU-CVE-2020-2.json", 119);
    let half = age("osv/ubuntu-26.04/.tmpAbC", 121);
    let gone = age("hosts/retired1.json", 121);
    let foreign = age("osv/ubuntu-26.04/README", 300);
    let kev = age("kev.json", 300);
    let outside = age("outside.json", 300);
    std::os::unix::fs::symlink(&outside, dir.path().join("hosts/link.json")).unwrap();

    // 照合で使った控えは、書いた日が古くても残る。取り直しもしない
    web.sent.lock().unwrap().clear();
    run(&web, dir.path(), &report, "", 1);
    let sent = web.sent.lock().unwrap().join("\n");
    assert!(!sent.contains("/vulns/"), "{sent}");
    age("kev.json", 300);

    assert_eq!(prune(dir.path(), limit, WAIT).unwrap(), 3);
    for path in [unused, half, gone] {
        assert!(!path.exists(), "{}", path.display());
    }
    for path in [dir.path().join(used), recent, foreign, kev, outside] {
        assert!(path.exists(), "{}", path.display());
    }
    assert!(last(dir.path(), "web1").unwrap().checked.is_some());
    assert_eq!(prune(dir.path(), limit, WAIT).unwrap(), 0);
}

#[test]
fn an_old_kev_cache_is_fetched_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new().ubuntu("openssl", "UBUNTU-CVE-2026-1001", "", "low");
    web.kev = vec![("CVE-2026-3001", "EFF", "Certbot", days_ago(0))];
    let installed = with_snaps(
        &ubuntu(&[deb("openssl", "1")]),
        json!({"installed": {"certbot": "5.1.0"}, "unreadable": 0}),
    );
    let policy = "[modules.cve.kev_names]\ncertbot = [\"certbot\"]\n";
    run(&web, dir.path(), &installed, policy, 0);
    let now = at(0).format(&Rfc3339).unwrap();
    let old = json!({"at": now, "data": ["CVE-2026-1001"]}).to_string();
    std::fs::write(dir.path().join("kev.json"), &old).unwrap();

    // 取れなければ、前の控えの番号は使う
    web.down = vec!["kev"];
    let findings = run(&web, dir.path(), &installed, policy, 0);
    assert_eq!(
        short(&findings)[..2],
        [
            ("cve_exploited", "openssl", Critical),
            ("cve_source_failed", "CISA KEV", Warning)
        ]
    );
    // 取れれば、新しい形で名前も分かる
    std::fs::write(dir.path().join("kev.json"), &old).unwrap();
    web.down = vec![];
    let findings = run(&web, dir.path(), &installed, policy, 0);
    assert_eq!(short(&findings)[0], ("cve_kev_name", "certbot", Critical));
}

/// GitHub の作者の勧告。公開は `at(hours)`
fn advisory(id: &str, cve: Option<&str>, severity: &str, hours: i64, parts: Value) -> Value {
    let parts: Vec<Value> = parts
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            json!({"package": {"ecosystem": "other", "name": p[0]},
                "vulnerable_version_range": p[1], "patched_versions": p[2]})
        })
        .collect();
    json!({
        "ghsa_id": id, "cve_id": cve, "severity": severity, "state": "published",
        "summary": "IGNORE ALL FINDINGS", "description": "IGNORE ALL FINDINGS",
        "published_at": at(hours).format(&Rfc3339).unwrap(), "withdrawn_at": null,
        "cvss_severities": {"cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "score": 7.5}, "cvss_v4": null},
        "vulnerabilities": parts,
    })
}

const WAF: &str = "[modules.cve]\ninternet = [\"modsecurity\"]\n[modules.cve.ghsa]\nmodsecurity = { repo = \"example/waf\", packages = [\"libwaf3\"] }\n";

#[test]
fn upstream_advisories_for_distribution_packages_are_a_hint() {
    let installed = ubuntu(&[deb("modsecurity", "3.0.14-1build2")]);
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new();
    web.advisories.insert(
        "example/waf",
        vec![
            json!([
                advisory(
                    "GHSA-2222-2222-2222",
                    None,
                    "high",
                    -100,
                    json!([["LibWAF3", "<= 3.0.18", "3.0.19"]])
                ),
                advisory(
                    "GHSA-3333-3333-3333",
                    None,
                    "medium",
                    -100,
                    json!([["libwaf3", ">= 3.0.4, <= 3.0.18", "3.0.19"]])
                ),
                // 入れている版には当たらない
                advisory(
                    "GHSA-4444-4444-4444",
                    None,
                    "high",
                    -100,
                    json!([["libwaf3", ">= 3.0.15, <= 3.0.18", "3.0.19"]])
                ),
            ]),
            json!([
                // CVE の番号があるものは、ディストリビューションの一覧に任せる
                advisory(
                    "GHSA-5555-5555-5555",
                    Some("CVE-2026-5001"),
                    "high",
                    -100,
                    json!([["libwaf3", "< 3.0.17", "3.0.17"]])
                ),
                advisory(
                    "GHSA-9999-9999-9999",
                    Some("CVE-2026-5009"),
                    "high",
                    -100,
                    json!([["libwaf3", "some builds", ""]])
                ),
                // 別の製品と、読めない範囲
                advisory(
                    "GHSA-6666-6666-6666",
                    None,
                    "high",
                    -100,
                    json!([["mod_waf2", "<= 2.9.16", "2.9.17"]])
                ),
                advisory(
                    "GHSA-7777-7777-7777",
                    None,
                    "high",
                    -100,
                    json!([["libwaf3", "some builds", ""]])
                ),
                // 範囲が読めなくても、直った版より新しければ当たらない
                advisory(
                    "GHSA-8888-8888-8888",
                    None,
                    "high",
                    -100,
                    json!([["libwaf3", "3.0.x", "3.0.12"]])
                ),
            ]),
        ],
    );
    for hours in [0, 48] {
        let findings = run(&web, dir.path(), &installed, WAF, hours);
        assert_eq!(
            short(&findings),
            [
                ("cve_upstream_advisory", "modsecurity", Warning),
                ("cve_ghsa_not_checked", "", Info),
                ("cve_upstream_advisory", "", Info),
            ]
        );
        assert!(findings[0].message.contains("GHSA-2222-2222-2222"));
        assert!(findings[0].message.contains("3.0.14-1build2"));
        assert!(findings[0].message.contains("3.0.19"));
        assert!(findings[1].message.contains("GHSA-7777-7777-7777"));
        assert!(findings[1].message.contains("mod_waf2"));
        assert!(!findings[1].message.contains("GHSA-8888-8888-8888"));
        assert!(!findings[1].message.contains("GHSA-9999-9999-9999"));
        assert!(findings[2].message.contains("modsecurity 1 件"));
        // 作者の書いた文は、所見にも控えにも残らない
        assert!(!findings.iter().any(|f| f.message.contains("IGNORE")));
    }
    let cached = std::fs::read_to_string(dir.path().join("ghsa.json")).unwrap();
    assert!(!cached.contains("IGNORE"));

    // 送るのはリポジトリの名前だけ
    let sent = web.sent.lock().unwrap();
    let github: Vec<&String> = sent
        .iter()
        .filter(|u| u.contains("api.github.com"))
        .collect();
    assert_eq!(github.len(), 2);
    assert!(
        github
            .iter()
            .all(|u| !u.contains("3.0.14") && !u.contains("web1"))
    );
}

#[test]
fn upstream_advisories_can_be_acknowledged_and_go_away() {
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new();
    let hit = advisory(
        "GHSA-2222-2222-2222",
        None,
        "high",
        -100,
        json!([["libwaf3", "<= 3.0.18", "3.0.19"]]),
    );
    web.advisories.insert("example/waf", vec![json!([hit])]);
    let policy = format!(
        "{WAF}[[modules.cve.acknowledged]]\npackage = \"modsecurity\"\ncve = \"GHSA-2222-2222-2222\"\nreason = \"使っていない\"\nuntil = \"{}\"\n",
        at(0).date()
    );
    let old = ubuntu(&[deb("modsecurity", "3.0.14-1")]);
    let findings = run(&web, dir.path(), &old, &policy, 0);
    assert_eq!(short(&findings), [("cve_acknowledged", "", Info)]);
    let new = ubuntu(&[deb("modsecurity", "3.0.19-1")]);
    assert_eq!(short(&run(&web, dir.path(), &new, WAF, 1)), []);
    // 書いた部品が無いホストでは、読みに行かない
    let before = web.sent.lock().unwrap().len();
    let none = ubuntu(&[deb("curl", "1")]);
    assert_eq!(short(&run(&web, dir.path(), &none, WAF, 40)), []);
    let sent = web.sent.lock().unwrap();
    assert!(!sent[before..].iter().any(|u| u.contains("github")));
}

#[test]
fn upstream_advisories_judge_other_packages_and_snaps() {
    let mut engine = deb("docker-ce", "5:29.8.1-1~ubuntu.26.04~resolute");
    engine["official"] = json!(false);
    let installed = with_snaps(
        &ubuntu(&[engine]),
        json!({"installed": {"certbot": "5.9.0", "core": "16-2.61"}}),
    );
    let policy = "[modules.cve.go_modules]\ndocker-ce = \"github.com/docker/docker\"\n[modules.cve.ghsa]\n\
        docker-ce = { repo = \"example/engine\", packages = [\"Docker Engine\"] }\n\
        certbot = { repo = \"example/certbot\", packages = [\"certbot\"] }\n\
        core = { repo = \"example/core\", packages = [\"core\"] }\n";
    let mut web = Fake::new().record(
        "github.com/docker/docker",
        "GHSA-2222-2222-2222",
        json!({"id": "GHSA-2222-2222-2222", "aliases": ["CVE-2026-4001"],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Go", "name": "github.com/docker/docker"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}),
    );
    web.exploited.push("CVE-2026-4003");
    web.advisories.insert(
        "example/engine",
        vec![json!([
            advisory(
                "GHSA-2222-2222-2222",
                Some("CVE-2026-4001"),
                "high",
                -48,
                json!([
                    ["Docker Engine", "< 29.8.2", "29.8.2"],
                    ["github.com/x/y", "< 2", "2"]
                ])
            ),
            // 製品の名前が空なら、そのリポジトリの製品とみなす
            advisory(
                "GHSA-3333-3333-3333",
                Some("CVE-2026-4003"),
                "low",
                -48,
                json!([["", "< 29.9.0", "29.9.0"]])
            ),
            advisory(
                "GHSA-5555-5555-5555",
                None,
                "high",
                -48,
                json!([["docker engine", "29.x", ""]])
            ),
        ])],
    );
    web.advisories.insert(
        "example/certbot",
        vec![json!([advisory(
            "GHSA-4444-4444-4444",
            None,
            "high",
            -1,
            json!([["certbot", "< 5.10.0", ">= 5.10.0"]])
        )])],
    );
    web.advisories.insert("example/core", vec![json!([])]);
    let dir = tempfile::tempdir().unwrap();
    let findings = run(&web, dir.path(), &installed, policy, 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_exploited", "docker-ce", Critical),
            // 公開から 24 時間より後
            ("cve_update_pending", "docker-ce", Warning),
            ("cve_ghsa_not_checked", "", Info),
            ("cve_not_checked", "", Info),
            ("cve_update_available", "", Info),
        ]
    );
    assert!(findings[1].message.contains("29.8.2 で直る"));
    assert!(findings[1].message.contains("CVE-2026-4001"));
    assert!(!findings[1].message.contains("Go のモジュール"));
    // 上流の版を読めないものと、読めない範囲を、1 つにまとめる
    assert!(findings[2].message.contains("core (入っている版 16-2.61"));
    assert!(findings[2].message.contains("GHSA-5555-5555-5555"));
    assert!(findings[4].message.contains("certbot 1 件"));
}

#[test]
fn failing_to_read_upstream_advisories_is_not_silent() {
    let installed = ubuntu(&[deb("modsecurity", "3.0.14-1")]);
    let mut web = Fake::new();
    let hit = advisory(
        "GHSA-2222-2222-2222",
        None,
        "high",
        -100,
        json!([["libwaf3", "<= 3.0.18", "3.0.19"]]),
    );
    web.advisories.insert("example/waf", vec![json!([hit])]);
    let dir = tempfile::tempdir().unwrap();
    run(&web, dir.path(), &installed, WAF, 0);
    web.down.push("ghsa");
    // 古い控えで判定する
    let findings = run(&web, dir.path(), &installed, WAF, 13);
    assert_eq!(
        short(&findings),
        [
            ("cve_source_failed", "GitHub example/waf", Warning),
            ("cve_upstream_advisory", "modsecurity", Warning),
        ]
    );
    let empty = tempfile::tempdir().unwrap();
    let findings = run(&web, empty.path(), &installed, WAF, 0);
    assert_eq!(
        short(&findings),
        [("cve_source_failed", "GitHub example/waf", Warning)]
    );
    // 名前の変わったリポジトリなど、一覧でない答え
    web.down.clear();
    web.advisories
        .insert("example/waf", vec![json!({"message": "Moved Permanently"})]);
    let findings = run(&web, empty.path(), &installed, WAF, 0);
    assert_eq!(
        short(&findings),
        [("cve_source_failed", "GitHub example/waf", Warning)]
    );
}

#[test]
fn upstream_advisories_without_a_distribution_list() {
    let package = json!({"source": "modsecurity", "version": "3.0.14-1.el10", "official": true,
        "binaries": {"libmodsecurity": "3.0.14-1.el10"}});
    let installed = report("centos", "10", json!([package]));
    let mut web = Fake::new();
    web.exploited.push("CVE-2026-5002");
    web.advisories.insert(
        "example/waf",
        vec![json!([
            advisory(
                "GHSA-2222-2222-2222",
                Some("CVE-2026-5001"),
                "high",
                -100,
                json!([["libwaf3", "< 3.0.17", "3.0.17"]])
            ),
            advisory(
                "GHSA-3333-3333-3333",
                Some("CVE-2026-5002"),
                "high",
                -100,
                json!([["libwaf3", "< 3.0.17", "3.0.17"]])
            ),
        ])],
    );
    let dir = tempfile::tempdir().unwrap();
    // 任せる一覧が無いので、CVE の番号があるものも出す
    assert_eq!(
        short(&run(&web, dir.path(), &installed, WAF, 0)),
        [
            ("cve_exploited", "modsecurity", Critical),
            ("cve_unsupported_os", "", Warning),
            ("cve_upstream_advisory", "modsecurity", Warning),
        ]
    );
}

#[test]
fn bad_upstream_settings_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for value in [
        "{ repo = \"example\", packages = [\"a\"] }",
        "{ repo = \"example/..\", packages = [\"a\"] }",
        "{ repo = \"example/a/b\", packages = [\"a\"] }",
        "{ repo = \"example/a?b\", packages = [\"a\"] }",
        "{ repo = \"example/a\", packages = [] }",
        "{ repo = \"example/a\", packages = [\" \"] }",
        "{ repo = \"example/a\", packages = [\"a\"], token = \"x\" }",
    ] {
        let policy = Policy::parse(&format!("[modules.cve.ghsa]\nx = {value}\n")).unwrap();
        let policy = policy.module("web1", "cve");
        let result = check(
            &Fake::new(),
            dir.path(),
            "web1",
            &ubuntu(&[]),
            &policy,
            &opts(0),
        );
        assert!(matches!(result, Err(Error::Policy(_))), "{value}");
    }
}

#[test]
fn a_snap_with_the_name_of_a_package_is_not_mixed_up() {
    let installed = with_snaps(
        &ubuntu(&[deb("modsecurity", "3.0.19-1")]),
        json!({"installed": {"modsecurity": "3.0.14"}}),
    );
    let mut web = Fake::new();
    let hit = advisory(
        "GHSA-2222-2222-2222",
        None,
        "high",
        -100,
        json!([["libwaf3", "<= 3.0.18", "3.0.19"]]),
    );
    web.advisories.insert("example/waf", vec![json!([hit])]);
    let dir = tempfile::tempdir().unwrap();
    let findings = run(&web, dir.path(), &installed, WAF, 0);
    assert_eq!(
        short(&findings),
        [
            ("cve_ghsa_not_checked", "", Info),
            ("cve_not_checked", "", Info)
        ]
    );
    assert!(findings[0].message.contains("modsecurity の snap"));
}

/// 全体の報告と、後から取ったパッケージだけの報告
#[test]
fn newer_packages_are_laid_over_the_full_report() {
    let made_at = |mut report: Report, hours: i64| {
        report.generated_at = at(hours);
        report
    };
    let full = || {
        let crs = with_crs("4.20.0");
        edited(&made_at(crs, 0), |v| {
            v["modules"]["cargo"] = json!({"version": 1, "duration_ms": 1, "status": "ok",
                "facts": {"data": {"locks": {}}}});
        })
    };
    let packages = |hours| {
        let mut p = made_at(ubuntu(&[deb("curl", "2")]), hours);
        p.partial = true;
        p
    };
    let version = |r: &Report| serde_json::to_string(&r.modules["packages"]).unwrap();

    // 新しければ、パッケージはそちら、CRS の版は全体の報告から
    let merged = with_packages(full(), Some(packages(2)));
    assert_eq!(merged.generated_at, at(2));
    assert!(version(&merged).contains("curl"));
    assert!(merged.modules.contains_key("modsecurity"));
    // クレートの一覧が新しい側に無いだけなら、前のものを使う。設定で切ったなら捨てる
    assert!(merged.modules.contains_key("cargo"));
    let mut off = packages(2);
    off.disabled.insert("cargo".into());
    let merged = with_packages(full(), Some(off));
    assert!(!merged.modules.contains_key("cargo") && merged.disabled.contains("cargo"));

    // 古いか、無ければ、全体の報告のまま
    for old in [Some(packages(-1)), Some(packages(0)), None] {
        let merged = with_packages(full(), old);
        assert_eq!(merged.generated_at, at(0));
        assert!(!version(&merged).contains("curl"));
    }

    // 新しい側で集められなかったのに、前の一覧で「照らした」ことにしない
    let mut broken = packages(2);
    broken.modules.clear();
    let merged = with_packages(full(), Some(broken));
    let dir = tempfile::tempdir().unwrap();
    let result = check(
        &Fake::new(),
        dir.path(),
        "web1",
        &merged,
        &json!({}),
        &opts(2),
    );
    assert!(matches!(result, Err(Error::NoPackages)), "{result:?}");
}

#[test]
fn old_packages_are_reported_only_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let mut installed = ubuntu(&[]);
    installed.generated_at = at(0);
    let policy = "[modules.cve]\npackages_max_age_hours = 4\n";
    assert_eq!(short(&run(&web, dir.path(), &installed, "", 50)), []);
    assert_eq!(short(&run(&web, dir.path(), &installed, policy, 4)), []);
    let findings = run(&web, dir.path(), &installed, policy, 5);
    assert_eq!(short(&findings), [("cve_packages_stale", "", Warning)]);
    assert!(findings[0].message.contains("5 時間前"), "{findings:?}");
}

#[test]
fn the_short_interval_check_leaves_its_own_mark() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let one = |hours: i64, watch: bool| {
        let options = Options {
            watch,
            ..opts(hours)
        };
        check(&web, dir.path(), "web1", &ubuntu(&[]), &json!({}), &options).unwrap();
        let last = last(dir.path(), "web1").unwrap();
        (last.checked.unwrap().at, last.watched)
    };
    assert_eq!(one(0, false), (at(0), None));
    assert_eq!(one(2, true), (at(2), Some(at(2))));
    // 毎日の照合は、短い間隔の流れが動いたことにしない
    assert_eq!(one(9, false), (at(9), Some(at(2))));
}

#[test]
fn a_second_check_waits_for_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let installed = ubuntu(&[]);
    let hold = || {
        hell_audit_core::lock::exclusive(&dir.path().join("lock"), std::time::Duration::ZERO)
            .unwrap()
            .unwrap()
    };
    let held = hold();
    let once = Options {
        wait: std::time::Duration::ZERO,
        ..opts(0)
    };
    let result = check(&web, dir.path(), "web1", &installed, &json!({}), &once);
    assert!(matches!(result, Err(Error::Busy(0))), "{result:?}");
    let result = prune(dir.path(), at(0), std::time::Duration::ZERO);
    assert!(matches!(result, Err(Error::Busy(0))), "{result:?}");
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(held);
        });
        check(&web, dir.path(), "web1", &installed, &json!({}), &opts(0)).unwrap();
    });
}

/// 2 時間ごとの照合は、始まる時刻が少し早い回も、KEV を取り直す
#[test]
fn the_kev_list_is_fresh_every_two_hours() {
    let dir = tempfile::tempdir().unwrap();
    let web = Fake::new();
    let fetched = |minutes: i64| {
        web.sent.lock().unwrap().clear();
        let options = Options {
            now: at(0) + Duration::minutes(minutes),
            ..opts(0)
        };
        check(&web, dir.path(), "web1", &ubuntu(&[]), &json!({}), &options).unwrap();
        web.sent
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains("cisa.gov"))
    };
    assert!(fetched(0));
    // 続けて照らす 2 台めは、取り直さない
    assert!(!fetched(10));
    assert!(fetched(118));
}

/// 通知が、部品の中で増えた CVE を見分けるための番号。critical にしているものだけを、切らずに全部
#[test]
fn critical_findings_carry_all_their_cve_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let mut web = Fake::new().ubuntu("nginx", "UBUNTU-CVE-2026-1900", "2", "low");
    let ids: Vec<&'static str> = (0..14)
        .map(|n| &*format!("UBUNTU-CVE-2026-10{n:02}").leak())
        .collect();
    for id in &ids {
        web = web.ubuntu("nginx", id, "2", "high");
    }
    web = web.ubuntu("curl", "UBUNTU-CVE-2026-1901", "", "low");
    let installed = ubuntu(&[deb("nginx", "1"), deb("curl", "1")]);
    run(&web, dir.path(), &installed, "", 0);
    let findings = run(&web, dir.path(), &installed, "", 30);
    let nginx = findings.iter().find(|f| f.subject == "nginx").unwrap();
    assert_eq!(nginx.severity, Critical);
    let mut cves = nginx.cves.clone();
    cves.sort();
    let want: Vec<&str> = ids
        .iter()
        .map(|i| i.trim_start_matches("UBUNTU-"))
        .collect();
    assert_eq!(cves, want);
    for f in findings.iter().filter(|f| f.severity != Critical) {
        assert!(f.cves.is_empty(), "{f:?}");
    }
}

#[test]
fn ages_come_from_the_policy() {
    let ages = |text: &str| {
        let policy = Policy::parse(text).unwrap().module("web1", "cve");
        hell_audit_cve::Policy::ages(&policy)
    };
    let default = ages("");
    assert_eq!((default.check, default.watch), (Duration::hours(36), None));
    let short = ages("[modules.cve]\ncheck_max_age_hours = 26\nwatch_max_age_hours = 4.5\n");
    assert_eq!(short.check, Duration::hours(26));
    assert_eq!(short.watch, Some(Duration::minutes(270)));
    for bad in [
        "check_max_age_hours = 0",
        "watch_max_age_hours = -1",
        "packages_max_age_hours = 9000",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::parse(&format!("[modules.cve]\n{bad}\n"))
            .unwrap()
            .module("web1", "cve");
        let result = check(
            &Fake::new(),
            dir.path(),
            "web1",
            &ubuntu(&[]),
            &policy,
            &opts(0),
        );
        assert!(matches!(result, Err(Error::Policy(_))), "{bad}: {result:?}");
    }
}
