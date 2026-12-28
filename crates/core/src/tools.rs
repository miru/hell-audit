//! モジュールが使う小さな道具。ログを数える、アドレスの範囲を読む。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use crate::runner::CommandSpec;

/// ログは多いことがあるので、上限をほかのコマンドより大きくする
const MAX_LOG: usize = 64 * 1024 * 1024;

/// この 24 時間の、本文だけのログ。当たるものが無いときも、終了コードは 0
pub fn journal() -> CommandSpec {
    CommandSpec::new("journalctl")
        .args(["--since", "-24h", "--no-pager", "-q", "-o", "cat"])
        .max_output(MAX_LOG)
}

/// 多いものから `n` 個。同じ数なら名前の順
pub fn top(counts: HashMap<String, u32>, n: usize) -> BTreeMap<String, u32> {
    let mut all: Vec<(String, u32)> = counts.into_iter().collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    all.into_iter().take(n).collect()
}

/// `198.51.100.1 (12 回)、…`。多いものから
pub fn list(counts: &BTreeMap<String, u32>, n: usize) -> String {
    let mut all: Vec<(&String, &u32)> = counts.iter().collect();
    all.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let shown: Vec<String> = all
        .into_iter()
        .take(n)
        .map(|(k, v)| format!("{k} ({v} 回)"))
        .collect();
    shown.join("、")
}

/// `192.0.2.0/24` のような範囲。書き方が違えば `None`
pub fn parse_network(text: &str) -> Option<(IpAddr, u32)> {
    let (address, bits) = match text.split_once('/') {
        Some((a, b)) => (a.parse().ok()?, Some(b.parse().ok()?)),
        None => (text.parse().ok()?, None),
    };
    let max = if matches!(address, IpAddr::V4(_)) {
        32
    } else {
        128
    };
    let bits = bits.unwrap_or(max);
    (bits <= max).then_some((address, bits))
}

pub fn contains((network, bits): (IpAddr, u32), address: IpAddr) -> bool {
    let (a, b, size) = match (network, address.to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits().into(), b.to_bits().into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return false,
    };
    let diff: u128 = a ^ b;
    // 先頭の `bits` ビットが同じか
    diff.checked_shr(size - bits).unwrap_or(0) == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn networks() {
        let inside = |n: &str, a: &str| contains(parse_network(n).unwrap(), a.parse().unwrap());
        assert!(inside("192.0.2.0/24", "192.0.2.255"));
        assert!(!inside("192.0.2.0/24", "192.0.3.0"));
        assert!(inside("192.0.2.1", "192.0.2.1"));
        assert!(inside("192.0.2.1", "::ffff:192.0.2.1"));
        assert!(inside("0.0.0.0/0", "192.0.2.1"));
        assert!(inside("::/0", "2001:db8::1"));
        assert!(inside("2001:db8::/32", "2001:db8:ffff::1"));
        assert!(!inside("2001:db8::/32", "2001:db9::1"));
        assert!(!inside("0.0.0.0/0", "2001:db8::1"));
        assert_eq!(parse_network("192.0.2.0/33"), None);
        assert_eq!(parse_network("example"), None);
    }
}
