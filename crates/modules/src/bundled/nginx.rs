//! nginx の、実際に効いている設定と、この 24 時間のアクセスログ。
//!
//! 設定の全文と、ログの中の URL や User-Agent には秘密や攻撃者の文が入るので、報告に残さない。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity, runner::CommandSpec,
};
use serde::{Deserialize, Serialize};
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Duration, OffsetDateTime};

use hell_audit_core::tools::{list, top};

pub struct Nginx;

static MANIFEST: Manifest = Manifest {
    id: "nginx",
    version: 1,
    title: "nginx の設定とアクセス (24 時間)",
    commands: &["nginx"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Hourly,
};

const ACCESS_LOG: &str = "/var/log/nginx/access.log";
/// 前の日の分。圧縮される前のもの
const OLD_ACCESS_LOG: &str = "/var/log/nginx/access.log.1";
/// 大きいログは、終わりのこの大きさだけを読む
const MAX_LOG: u64 = 64 * 1024 * 1024;
const TIME: &[BorrowedFormatItem<'_>] = format_description!(
    "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
);
/// 公開することの無い、秘密の入るファイル。成功の応答を返していたら知らせる
const SECRET_PATHS: [&str; 7] = [
    "/.env",
    "/.git/",
    "/.svn/",
    "/.aws/",
    "/.ssh/",
    "/.htpasswd",
    "/.docker/",
];
/// 上のほかに、弱い所を探すときによく叩かれるもの
const PROBE_PATHS: [&str; 10] = [
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/cgi-bin/",
    "/vendor/phpunit",
    "/actuator",
    "/boaform",
    "/server-status",
    "/hnap1",
];

/// 特定の機器やアプリだけが持つ名前。本当に使っているサーバーもあるので、エラーを返したときだけ
/// 探すリクエストに数える。`wp-content`、`wp-json`、`cdn-cgi`、`autodiscover` は、探していない
/// 相手もエラーになる所を開くので、入れない
const APP_NAMES: [&str; 25] = [
    "boaform",
    "hnap1",
    "gponform",
    "goform",
    "setup.cgi",
    "cgi-bin",
    "wp-admin",
    "wp-login",
    "wp-includes",
    "xmlrpc",
    "phpmyadmin",
    "pma",
    "myadmin",
    "mysqladmin",
    "adminer",
    "vendor/phpunit",
    "actuator",
    "solr",
    "owa",
    "manager/html",
    "geoserver",
    "_ignition",
    "developmentserver",
    "server-status",
    "id_rsa",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub servers: Vec<Server>,
    pub tls_protocols: BTreeSet<String>,
    /// ログが無ければ無し
    pub access: Option<Access>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub name: String,
    pub listen: Vec<String>,
    pub tls: bool,
    pub hides_version: bool,
    pub hsts: bool,
    pub redirects_to_https: bool,
    pub autoindex: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Access {
    /// ログが大きく、24 時間の全部は読めていない
    pub partial: bool,
    pub requests: u32,
    /// 形が違って読めなかった行
    pub unreadable: u32,
    pub status: BTreeMap<String, u32>,
    pub top_clients: BTreeMap<String, u32>,
    /// 401、403、429、444 の多い送信元
    pub denied_clients: BTreeMap<String, u32>,
    /// 弱い所を探すリクエストの数と送信元
    pub probes: u32,
    pub probe_clients: BTreeMap<String, u32>,
    /// 秘密のファイルの種類 (`/.env` など) と、成功の応答を返した数
    pub secrets_served: BTreeMap<String, u32>,
}

impl Module for Nginx {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.has_command("nginx") {
            Availability::Ready
        } else {
            Availability::Missing("nginx が入っていない".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        // modsecurity も同じものを読む
        let config = CommandSpec::new("nginx").args(["-T", "-q"]).shared();
        let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let mut raw = RawOutput::new()
            .with("config", host.run(config)?.stdout)
            .with("now", now);
        let mut log = String::new();
        let mut partial = false;
        for path in [OLD_ACCESS_LOG, ACCESS_LOG] {
            if host.exists(path) {
                let (text, cut) = host.read_tail(path, MAX_LOG)?;
                log.push_str(&text);
                partial |= cut;
            }
        }
        if host.exists(ACCESS_LOG) {
            raw = raw.with("access", log).with("partial", partial.to_string());
        }
        Ok(raw)
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let (servers, tls_protocols) = parse_config(raw.require("config")?);
        let now = raw
            .require("now")?
            .parse()
            .ok()
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
            .ok_or_else(|| ModuleError::Parse("時刻".into()))?;
        let access = raw.get("access").map(|log| Access {
            partial: raw.get("partial") == Some("true"),
            ..parse_access(log, now)
        });
        // 1 行も読めないなら、ログの形が既定と違う
        if let Some(a) = &access
            && a.requests == 0
            && a.unreadable > 0
        {
            return Err(ModuleError::Parse(
                "アクセスログの形が combined でない".into(),
            ));
        }
        let requests = access.as_ref().map(|a| a.requests);
        let probes = access.as_ref().map(|a| a.probes);
        Ok(Facts::new(&Data {
            servers,
            tls_protocols,
            access,
        })?
        .metric("requests", requests)
        .metric("probe_requests", probes))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let mut out = Vec::new();
        let old: Vec<&str> = data
            .tls_protocols
            .iter()
            .map(String::as_str)
            .filter(|p| matches!(*p, "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1"))
            .collect();
        if !old.is_empty() {
            let message = format!("nginx が古い TLS を許している: {}", old.join("、"));
            out.push(Finding::new(
                Severity::Warning,
                "nginx_weak_tls",
                "",
                message,
            ));
        }
        let mut servers = |severity, code, what: &str, test: &dyn Fn(&Server) -> bool| {
            let names: BTreeSet<&str> = data
                .servers
                .iter()
                .filter(|s| test(s))
                .map(|s| s.name.as_str())
                .collect();
            if !names.is_empty() {
                let names: Vec<&str> = names.into_iter().take(20).collect();
                let message = format!("{what}: {}", names.join("、"));
                out.push(Finding::new(severity, code, "", message));
            }
        };
        servers(
            Severity::Warning,
            "nginx_autoindex",
            "フォルダの一覧を見せるサイト",
            &|s| s.autoindex,
        );
        servers(
            Severity::Info,
            "nginx_shows_version",
            "nginx の版を見せるサイト (server_tokens)",
            &|s| !s.hides_version,
        );
        servers(
            Severity::Info,
            "nginx_no_hsts",
            "HTTPS だが Strict-Transport-Security を返さないサイト",
            &|s| s.tls && !s.hsts,
        );
        servers(
            Severity::Info,
            "nginx_plain_http",
            "HTTPS に移さない HTTP のサイト",
            &|s| !s.tls && !s.redirects_to_https,
        );
        if let Some(a) = &data.access {
            for (path, count) in &a.secrets_served {
                let message = format!(
                    "秘密の入るファイルへのリクエストに成功の応答を返した: {path} {count} 回。中身を確かめること"
                );
                out.push(Finding::new(
                    Severity::Warning,
                    "secret_path_served",
                    path,
                    message,
                ));
            }
            if a.probes > 0 {
                let message = format!(
                    "弱い所を探すリクエスト {} 回 (全部で {} 回)。多い送信元は {}",
                    a.probes,
                    a.requests,
                    list(&a.probe_clients, 5)
                );
                out.push(Finding::new(Severity::Info, "web_probes", "", message));
            }
            // 既定の形なら、どの行も読める。読めない行は、形の違うログが混ざったか、ログが
            // 書き換えられたかで、その行の探査は上の数に入っていない
            if a.unreadable > 0 {
                let message = format!(
                    "アクセスログに combined の形でない行が {} 行ある (読めた行は {} 行)。その行の探査は数えていない",
                    a.unreadable, a.requests
                );
                out.push(Finding::new(
                    Severity::Warning,
                    "access_log_unreadable",
                    "",
                    message,
                ));
            }
            if a.partial {
                let message = "アクセスログが大きく、24 時間の全部は読めていない";
                out.push(Finding::new(
                    Severity::Info,
                    "access_log_partial",
                    "",
                    message,
                ));
            }
        }
        Ok(out)
    }
}

struct Request<'a> {
    client: IpAddr,
    time: OffsetDateTime,
    /// `?` より前を、nginx と同じように戻して (`%xx`、`//`、`.`、`..`) 小文字にしたもの
    path: String,
    status: &'a str,
}

/// 既定の combined の形。`192.0.2.1 - - [14/Dec/2026:00:20:01 +0900] "GET / HTTP/1.1" 200 …`
fn parse_request(line: &str) -> Option<Request<'_>> {
    let client = line.split(' ').next()?.parse().ok()?;
    // `$remote_user` (Basic 認証の名前) は相手が好きに書け、` [` も入る。nginx は変数の中の `"` を
    // `\x22` と書くので、最初の `"` がリクエストの始まり。時刻はその直前の ` [` から
    let (head, rest) = line.split_once('"')?;
    let (_, time) = head.strip_suffix("] ")?.rsplit_once(" [")?;
    // リクエストの中の `"` も `\x22` になるので、次の `" ` が終わり
    let (request, rest) = rest.split_once("\" ")?;
    let status = rest.split(' ').next()?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let path = request.split(' ').nth(1).unwrap_or_default();
    Some(Request {
        client,
        time: OffsetDateTime::parse(time, TIME).ok()?,
        path: normalize(path.split('?').next()?),
        status,
    })
}

/// nginx が場所を選ぶ前にするのと同じく、`%xx` を戻し、`//` をまとめ、`.` と `..` を消す。
/// `/.%65nv` や `/static/../.git/config` も、`/.env` や `/.git/config` として数えるため
fn normalize(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let hex = bytes
            .get(at + 1..at + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b, hex) {
            (b'%', Some(value)) => {
                decoded.push(value);
                at += 3;
            }
            _ => {
                decoded.push(b);
                at += 1;
            }
        }
    }
    let text = String::from_utf8_lossy(&decoded).to_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = String::with_capacity(text.len());
    for part in &parts {
        out.push('/');
        out.push_str(part);
    }
    // 終わりの `/` は `/.git/` のような照らし方に要る
    if out.is_empty() || text.ends_with('/') || text.ends_with("/.") || text.ends_with("/..") {
        out.push('/');
    }
    out
}

fn parse_access(log: &str, now: OffsetDateTime) -> Access {
    let since = now - Duration::hours(24);
    let mut out = Access::default();
    let (mut clients, mut denied, mut probes) = (HashMap::new(), HashMap::new(), HashMap::new());
    for line in log.lines().filter(|l| !l.is_empty()) {
        let Some(r) = parse_request(line) else {
            out.unreadable += 1;
            continue;
        };
        if r.time < since {
            continue;
        }
        let client = r.client.to_string();
        out.requests += 1;
        *out.status.entry(r.status.to_owned()).or_default() += 1;
        if matches!(r.status, "401" | "403" | "429" | "444") {
            *denied.entry(client.clone()).or_default() += 1;
        }
        let secret = SECRET_PATHS.iter().find(|p| r.path.contains(*p));
        let refused = r.status.starts_with(['4', '5']);
        if secret.is_some()
            || PROBE_PATHS.iter().any(|p| r.path.starts_with(p))
            || refused && APP_NAMES.iter().any(|name| has_name(&r.path, name))
        {
            out.probes += 1;
            *probes.entry(client.clone()).or_default() += 1;
        }
        if let Some(path) = secret
            && matches!(r.status, "200" | "206")
        {
            *out.secrets_served.entry((*path).to_owned()).or_default() += 1;
        }
        *clients.entry(client).or_default() += 1;
    }
    out.top_clients = top(clients, 10);
    out.denied_clients = top(denied, 10);
    out.probe_clients = top(probes, 10);
    out
}

/// `name` が `/` の後ろにあり、その後ろが終わり、`/`、`.` のどれかか。`/pma2` などには当たらない
fn has_name(path: &str, name: &str) -> bool {
    path.match_indices(name).any(|(at, _)| {
        let (before, rest) = path.split_at(at);
        let after = rest.strip_prefix(name).unwrap_or_default();
        before.ends_with('/') && (after.is_empty() || after.starts_with(['/', '.']))
    })
}

/// 設定を `;`、`{`、`}` と語に分ける。引用符の中とコメントを考える
pub(crate) fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => word.extend(chars.next()),
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => word.push(c),
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') if word.is_empty() => {
                chars.by_ref().find(|c| *c == '\n');
            }
            // `${name}` は 1 つの語
            (None, '{') if word.ends_with('$') => {
                word.push(c);
                word.extend(chars.by_ref().take_while(|c| *c != '}'));
            }
            (None, ';' | '{' | '}') => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                out.push(c.to_string());
            }
            (None, _) if c.is_whitespace() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            (None, _) => word.push(c),
        }
    }
    out
}

#[derive(Default)]
struct Draft {
    names: Vec<String>,
    hides_version: Option<bool>,
    server: Server,
}

/// `nginx -T` は読み込んだファイルを順に出すので、`conf.d` の `server` は `http` の外に見える。
/// そのため、`http` の中と外を同じに扱う
fn parse_config(text: &str) -> (Vec<Server>, BTreeSet<String>) {
    let mut protocols = BTreeSet::new();
    let (mut http_hides, mut http_hsts, mut http_autoindex) = (false, false, false);
    let mut servers: Vec<Draft> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    for token in tokens(text) {
        match token.as_str() {
            "{" => {
                let name = words.first().cloned().unwrap_or_default();
                if name == "server" && stack.iter().all(|b| b == "http") {
                    servers.push(Draft::default());
                }
                stack.push(name);
                words.clear();
                continue;
            }
            "}" => {
                stack.pop();
                words.clear();
                continue;
            }
            ";" => {}
            _ => {
                words.push(token);
                continue;
            }
        }
        let line = std::mem::take(&mut words);
        let Some((name, args)) = line.split_first() else {
            continue;
        };
        let first = args.first().map(String::as_str).unwrap_or_default();
        let is_hsts =
            name == "add_header" && first.eq_ignore_ascii_case("strict-transport-security");
        if name == "ssl_protocols" {
            protocols.extend(args.iter().map(|p| clean(p, 20)));
        }
        let inside = stack.iter().any(|b| b == "server");
        match servers.last_mut().filter(|_| inside) {
            Some(d) => match name.as_str() {
                "server_name" => d.names.extend(args.iter().cloned()),
                "listen" => {
                    d.server.tls |= args.iter().any(|a| a == "ssl" || a == "quic");
                    d.server.listen.push(clean(&args.join(" "), 80));
                }
                "server_tokens" => d.hides_version = Some(first == "off"),
                "autoindex" => d.server.autoindex |= first == "on",
                "return" => {
                    let to = args.get(1).is_some_and(|a| a.starts_with("https://"));
                    d.server.redirects_to_https |= to && first.starts_with('3');
                }
                _ => d.server.hsts |= is_hsts,
            },
            None if stack.iter().all(|b| b == "http") => match name.as_str() {
                "server_tokens" => http_hides = first == "off",
                "autoindex" => http_autoindex = first == "on",
                _ => http_hsts |= is_hsts,
            },
            None => {}
        }
    }
    let servers = servers
        .into_iter()
        .take(100)
        .map(|d| Server {
            name: match clean(&d.names.join(" "), 200) {
                name if name.is_empty() => "(名前なし)".into(),
                name => name,
            },
            hides_version: d.hides_version.unwrap_or(http_hides),
            hsts: d.server.hsts || http_hsts,
            autoindex: d.server.autoindex || http_autoindex,
            ..d.server
        })
        .collect();
    (servers, protocols)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_name_cannot_hide_the_time() {
        // `Authorization: Basic eCBb` は名前 `x [`。最初の ` [` で切ると時刻が読めなくなる
        let line =
            r#"192.0.2.9 - x [ [14/Dec/2026:00:20:01 +0900] "GET /.env HTTP/1.1" 200 5 "-" "-""#;
        let r = parse_request(line).expect("読める");
        assert_eq!(r.path, "/.env");
        assert_eq!(r.status, "200");
        let line =
            r#"192.0.2.9 - a] [b [14/Dec/2026:00:20:01 +0900] "GET / HTTP/1.1" 404 5 "-" "-""#;
        assert_eq!(parse_request(line).expect("読める").status, "404");
    }

    #[test]
    fn paths_are_matched_as_nginx_sees_them() {
        assert_eq!(normalize("/.%65nv"), "/.env");
        assert_eq!(normalize("/.%45NV"), "/.env");
        assert_eq!(normalize("//static/../.git/config"), "/.git/config");
        assert_eq!(normalize("/a/./.git%2f"), "/a/.git/");
        assert_eq!(normalize("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize("/"), "/");
        assert_eq!(normalize(""), "/");
        // 壊れた `%` はそのまま
        assert_eq!(normalize("/%zz/%4"), "/%zz/%4");
        assert_eq!(normalize("/x/."), "/x/");
    }
}
