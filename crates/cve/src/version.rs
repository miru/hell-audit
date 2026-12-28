//! dpkg、rpm、クレート (SemVer) の版の比べ方。

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    Deb,
    Rpm,
    SemVer,
}

impl Scheme {
    pub fn compare(self, a: &str, b: &str) -> Ordering {
        let ((ea, a), (eb, b)) = (epoch(a), epoch(b));
        ea.cmp(&eb).then_with(|| match self {
            Scheme::Deb => {
                // 版の中にも - があるので、最後の - で分ける
                let split = |v| str::rsplit_once(v, '-').unwrap_or((v, ""));
                let ((ua, ra), (ub, rb)) = (split(a), split(b));
                deb_part(ua, ub).then_with(|| deb_part(ra, rb))
            }
            Scheme::Rpm => {
                let split = |v| str::split_once(v, '-').map_or((v, None), |(v, r)| (v, Some(r)));
                let ((va, ra), (vb, rb)) = (split(a), split(b));
                rpm_part(va, vb).then_with(|| match (ra, rb) {
                    (Some(ra), Some(rb)) => rpm_part(ra, rb),
                    // リリースの無い書き方は、どのリリースにも合う
                    _ => Ordering::Equal,
                })
            }
            Scheme::SemVer => semver(a, b),
        })
    }
}

fn epoch(version: &str) -> (u64, &str) {
    match version.split_once(':') {
        Some((e, rest)) => (e.parse().unwrap_or(0), rest),
        None => (0, version),
    }
}

/// 先頭から、条件に合う間だけを切り取る
fn take(text: &str, keep: impl Fn(char) -> bool) -> (&str, &str) {
    text.split_at(text.find(|c| !keep(c)).unwrap_or(text.len()))
}

fn numbers(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// SemVer の順。ビルドの印 (`+` の後) は見ない
fn semver(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (&str, Option<&str>) {
        let v = v.split_once('+').map_or(v, |(v, _)| v);
        v.split_once('-')
            .map_or((v, None), |(v, pre)| (v, Some(pre)))
    }
    let ((va, pa), (vb, pb)) = (split(a), split(b));
    let (mut xs, mut ys) = (va.split('.'), vb.split('.'));
    loop {
        // 短い書き方 (1.2) は 1.2.0 とみなす
        let order = match (xs.next(), ys.next()) {
            (None, None) => break,
            (x, y) => numbers(x.unwrap_or("0"), y.unwrap_or("0")),
        };
        if order.is_ne() {
            return order;
        }
    }
    let (pa, pb) = match (pa, pb) {
        (None, None) => return Ordering::Equal,
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(pa), Some(pb)) => (pa, pb),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let (mut xs, mut ys) = (pa.split('.'), pb.split('.'));
    loop {
        let order = match (xs.next(), ys.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(x), Some(y)) => match (digits(x), digits(y)) {
                (true, true) => numbers(x, y),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => x.cmp(y),
            },
        };
        if order.is_ne() {
            return order;
        }
    }
}

/// dpkg の `verrevcmp`。`~` は終わりより前、文字は記号より前
fn deb_part(mut a: &str, mut b: &str) -> Ordering {
    fn order(c: Option<char>) -> u32 {
        match c {
            None => 1,
            Some('~') => 0,
            Some(c) if c.is_ascii_alphabetic() => u32::from(c) + 1,
            Some(c) => u32::from(c) + 1000,
        }
    }
    while !a.is_empty() || !b.is_empty() {
        let ((ta, ra), (tb, rb)) = (
            take(a, |c| !c.is_ascii_digit()),
            take(b, |c| !c.is_ascii_digit()),
        );
        let (mut ca, mut cb) = (ta.chars(), tb.chars());
        loop {
            let (x, y) = (ca.next(), cb.next());
            if x.is_none() && y.is_none() {
                break;
            }
            match order(x).cmp(&order(y)) {
                Ordering::Equal => {}
                other => return other,
            }
        }
        let ((na, ra), (nb, rb)) = (
            take(ra, |c| c.is_ascii_digit()),
            take(rb, |c| c.is_ascii_digit()),
        );
        match numbers(na, nb) {
            Ordering::Equal => (a, b) = (ra, rb),
            other => return other,
        }
    }
    Ordering::Equal
}

/// rpm の `rpmvercmp`。記号は区切りとしてだけ見る。`~` は終わりより前、`^` は終わりより後
fn rpm_part<'a>(mut a: &'a str, mut b: &'a str) -> Ordering {
    let skip = |v: &'a str| {
        take(v, |c: char| {
            !c.is_ascii_alphanumeric() && !matches!(c, '~' | '^')
        })
        .1
    };
    loop {
        (a, b) = (skip(a), skip(b));
        for (mark, when_missing) in [('~', Ordering::Less), ('^', Ordering::Greater)] {
            match (a.strip_prefix(mark), b.strip_prefix(mark)) {
                (Some(ra), Some(rb)) => {
                    return rpm_part(ra, rb);
                }
                // `^` は、相手が続いていればそちらが新しい
                (Some(_), None) if mark == '^' && !b.is_empty() => return Ordering::Less,
                (None, Some(_)) if mark == '^' && !a.is_empty() => return Ordering::Greater,
                (Some(_), None) => return when_missing,
                (None, Some(_)) => return when_missing.reverse(),
                (None, None) => {}
            }
        }
        match (a.chars().next(), b.chars().next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let digits = x.is_ascii_digit();
                // 数字は文字より新しい
                if digits != y.is_ascii_digit() {
                    return if digits {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    };
                }
                let same = |c: char| c.is_ascii_alphanumeric() && c.is_ascii_digit() == digits;
                let ((sa, ra), (sb, rb)) = (take(a, same), take(b, same));
                let order = if digits { numbers(sa, sb) } else { sa.cmp(sb) };
                if order.is_ne() {
                    return order;
                }
                (a, b) = (ra, rb);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 左が古い
    fn check(scheme: Scheme, pairs: &[(&str, &str)]) {
        for (a, b) in pairs {
            assert_eq!(scheme.compare(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(scheme.compare(b, a), Ordering::Greater, "{b} > {a}");
            assert_eq!(scheme.compare(a, a), Ordering::Equal, "{a}");
        }
    }

    #[test]
    fn deb() {
        check(
            Scheme::Deb,
            &[
                ("3.0.13-0ubuntu3", "3.0.13-0ubuntu3.1"),
                ("3.0.13-0ubuntu3.9", "3.0.13-0ubuntu3.10"),
                ("1.0~rc1-1", "1.0-1"),
                ("1.0-1", "1.0+dfsg-1"),
                ("9.9-1", "1:1.0-1"),
                ("1.0a-1", "1.0+-1"),
                ("1.0-1~24.04", "1.0-1"),
                ("2.0-1-1", "2.0-2-1"),
            ],
        );
        assert_eq!(Scheme::Deb.compare("1.02-1", "0:1.2-1"), Ordering::Equal);
    }

    #[test]
    fn semver() {
        check(
            Scheme::SemVer,
            &[
                ("0.2.9", "0.2.23"),
                ("0.0.0-0", "0.0.0"),
                ("0.0.0-0", "0.0.1"),
                // SemVer の仕様書の例
                ("1.0.0-alpha", "1.0.0-alpha.1"),
                ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
                ("1.0.0-alpha.beta", "1.0.0-beta"),
                ("1.0.0-beta.2", "1.0.0-beta.11"),
                ("1.0.0-beta.11", "1.0.0-rc.1"),
                ("1.0.0-rc.1", "1.0.0"),
            ],
        );
        for (a, b) in [("1.0.0+a", "1.0.0+b"), ("1.2", "1.2.0")] {
            assert_eq!(Scheme::SemVer.compare(a, b), Ordering::Equal, "{a} {b}");
        }
    }

    #[test]
    fn rpm() {
        check(
            Scheme::Rpm,
            &[
                ("1:3.0.7-1.el9", "1:3.0.7-24.el9"),
                ("1:3.5.10-1.el10_3", "1:3.5.10-1.el10_3.alma.1"),
                ("5.14.0-503.9.1.el9", "5.14.0-503.11.1.el9"),
                ("9.0-1", "1:1.0-1"),
                ("1.0~rc1-1", "1.0-1"),
                ("1.0-1", "1.0^git1-1"),
                ("1.0^git1-1", "1.0.1-1"),
                ("1.0a-1", "1.0.1-1"),
                ("2.0.a-1", "2.0.1-1"),
                ("1.0-1", "1.0a-1"),
            ],
        );
        assert_eq!(Scheme::Rpm.compare("1.0_1-1", "1.0.1-1"), Ordering::Equal);
        assert_eq!(Scheme::Rpm.compare("0:1.0-1.el9", "1.0"), Ordering::Equal);
    }
}
