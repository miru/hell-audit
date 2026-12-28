//! 外の一覧を取りに行く。OS の `curl` を使い、TLS の更新を OS に任せる。
//!
//! 送るのは、パッケージの名前と版、CVE の番号、方針に書いた GitHub のリポジトリの名前だけ。
//! どのサーバーのものかは送らない。

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::time::Duration;

use hell_audit_core::runner::{CommandSpec, RunError, Runner};

const MAX_BODY: u64 = 64 * 1024 * 1024;
const MAX_HEADERS: u64 = 256 * 1024;
/// 続きのページをたどる数の上限
const MAX_PAGES: usize = 10;
const USER_AGENT: &str = concat!("hell-audit/", env!("CARGO_PKG_VERSION"));

pub trait Web {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<Vec<u8>, String>;
    /// 並べて取る。取れなかったものは `None`
    fn get_all(&self, urls: &[String]) -> Result<Vec<Option<Vec<u8>>>, String>;
    /// `Link` ヘッダーの `rel="next"` をたどって、全部のページを取る。1 つでも取れなければ失敗
    fn get_pages(&self, url: &str) -> Result<Vec<Vec<u8>>, String>;
}

pub struct Curl<'a> {
    runner: &'a dyn Runner,
    proxy: Option<OsString>,
}

impl<'a> Curl<'a> {
    /// `proxy` は `https_proxy` の値
    pub fn new(runner: &'a dyn Runner, proxy: Option<OsString>) -> Self {
        Curl { runner, proxy }
    }

    fn spec(&self) -> CommandSpec {
        // -q: 利用者の .curlrc を読まない。転送先 (-L) は追わない
        let spec = CommandSpec::new("curl")
            .args(["-q", "--silent", "--show-error", "--fail", "--compressed"])
            .args(["--proto", "=https", "--connect-timeout", "20"])
            .args(["--max-time", "180", "--retry", "3"])
            // 取った一覧はファイルに書くので、読むときの上限だけでなく、書く量にも上限を付ける
            .args(["--max-filesize", &MAX_BODY.to_string()])
            .args(["--user-agent", USER_AGENT]);
        match &self.proxy {
            Some(proxy) => spec.env("https_proxy", proxy),
            None => spec,
        }
    }
}

impl Web for Curl<'_> {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        let file = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
        std::fs::write(file.path(), body).map_err(|e| e.to_string())?;
        let mut data = OsString::from("@");
        data.push(file.path());
        let spec = self
            .spec()
            .args(["--header", "Content-Type: application/json"])
            .arg("--data-binary")
            .arg(data)
            .arg(url)
            .timeout(Duration::from_secs(15 * 60))
            .max_output(MAX_BODY as usize);
        let out = self.runner.run(&spec).map_err(|e| e.to_string())?;
        Ok(out.stdout.into_bytes())
    }

    fn get_all(&self, urls: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut config = String::new();
        for (i, url) in urls.iter().enumerate() {
            // 引用符の中で意味を持つ文字を入れさせない
            if url.contains(['"', '\\', '\n', '\r']) {
                return Err("使えない文字の入った URL".into());
            }
            let out = dir.path().join(i.to_string());
            let _ = writeln!(config, "url = \"{url}\"\noutput = \"{}\"", out.display());
        }
        let list = dir.path().join("config");
        std::fs::write(&list, config).map_err(|e| e.to_string())?;
        let spec = self
            .spec()
            .args(["--globoff", "--parallel", "--parallel-max", "8"])
            .arg("--config")
            .arg(list)
            .timeout(Duration::from_secs(15 * 60));
        match self.runner.run(&spec) {
            // 1 つでも取れないと失敗の終了コードになる。どれが取れたかはファイルで分かる
            Ok(_) | Err(RunError::Failed { .. }) => {}
            Err(e) => return Err(e.to_string()),
        }
        let read = |i: usize| {
            let mut data = Vec::new();
            let file = File::open(dir.path().join(i.to_string())).ok()?;
            file.take(MAX_BODY + 1).read_to_end(&mut data).ok()?;
            (data.len() as u64 <= MAX_BODY).then_some(data)
        };
        Ok((0..urls.len()).map(read).collect())
    }

    fn get_pages(&self, url: &str) -> Result<Vec<Vec<u8>>, String> {
        let mut pages = Vec::new();
        let mut next = Some(url.to_owned());
        while let Some(url) = next {
            if pages.len() == MAX_PAGES {
                return Err("ページが多すぎる".into());
            }
            let headers = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
            let spec = self
                .spec()
                .arg("--globoff")
                .arg("--dump-header")
                .arg(headers.path())
                .arg(&url)
                .timeout(Duration::from_secs(15 * 60))
                .max_output(MAX_BODY as usize);
            let out = self.runner.run(&spec).map_err(|e| e.to_string())?;
            pages.push(out.stdout.into_bytes());
            let mut text = Vec::new();
            File::open(headers.path())
                .and_then(|f| f.take(MAX_HEADERS).read_to_end(&mut text))
                .map_err(|e| e.to_string())?;
            next = next_page(&String::from_utf8_lossy(&text), &url)?;
        }
        Ok(pages)
    }
}

/// `Link: <…>; rel="next"` の URL。続きが無ければ `None`。違うサーバーへは進まない
fn next_page(headers: &str, from: &str) -> Result<Option<String>, String> {
    // プロキシや再試行の応答のヘッダーが前に付くので、最後の応答だけを見る
    let last = headers
        .rfind("HTTP/")
        .and_then(|at| headers.get(at..))
        .unwrap_or_default();
    let next = last
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("link"))
        .flat_map(|(_, value)| value.split(','))
        .find_map(|link| {
            let (url, params) = link.split_once(';')?;
            let is_next = params.split(';').any(|p| p.trim() == "rel=\"next\"");
            is_next.then(|| url.trim().strip_prefix('<')?.strip_suffix('>'))?
        });
    let Some(next) = next else {
        return Ok(None);
    };
    let origin = |url: &str| {
        let rest = url.strip_prefix("https://")?;
        Some(rest.split(['/', '?', '#']).next()?.to_owned())
    };
    if origin(next).is_none() || origin(next) != origin(from) || next.len() > 2000 {
        return Err("続きのページの URL が、別のサーバーのものか、読めない".into());
    }
    Ok(Some(next.to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const FROM: &str = "https://api.example.com/a?per_page=100";

    #[test]
    fn follows_only_the_next_page() {
        let first = "HTTP/1.1 200 Connection Established\r\n\r\nHTTP/2 200 \r\naccess-control-expose-headers: ETag, Link\r\n\
            link: <https://api.example.com/b?after=x%3D>; rel=\"next\", <https://api.example.com/b>; rel=\"last\"\r\n\r\n";
        assert_eq!(
            next_page(first, FROM).unwrap().as_deref(),
            Some("https://api.example.com/b?after=x%3D")
        );
        let end = "HTTP/2 200 \r\nLink: <https://api.example.com/b?before=x>; rel=\"prev\"\r\n\r\n";
        assert_eq!(next_page(end, FROM).unwrap(), None);
        // 前の応答 (再試行の前など) のヘッダーは見ない
        let retried = format!("{first}HTTP/2 200 \r\ndate: x\r\n\r\n");
        assert_eq!(next_page(&retried, FROM).unwrap(), None);
        assert_eq!(next_page("", FROM).unwrap(), None);
    }

    #[test]
    fn does_not_move_to_another_server() {
        for url in [
            "https://evil.example/b",
            "http://api.example.com/b",
            "https://api.example.com.evil.example/b",
            "https://api.example.com@evil.example/b",
            "file:///etc/passwd",
        ] {
            let headers = format!("HTTP/2 200 \r\nlink: <{url}>; rel=\"next\"\r\n\r\n");
            assert!(next_page(&headers, FROM).is_err(), "{url}");
        }
    }
}
