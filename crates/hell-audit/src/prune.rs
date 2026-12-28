//! 監査サーバーに溜まる古いファイルの片付け (`hell-audit prune`)。
//!
//! 消すのは、渡されたフォルダの中の決まった形のものだけ。リンクの先と、知らない名前のものには
//! 触れない。古さは監査サーバーの側の時刻で決める (報告の中の時刻はサーバーが書くので使わない)。

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

/// 古くても残す、新しいほうからの数。止まっているホストの最後の報告や、監査サーバーの時計が
/// 先に飛んだときの、全部の報告を消さないため。レポートが読む数と同じ
const KEEP: usize = crate::report::HISTORY + 1;

/// `<フォルダ>/<ホスト>/*.json` のうち、`days` 日より前に書かれたもの。ホストごとに新しい
/// [`KEEP`] 件は残す
pub fn reports(dir: &Path, days: u16, now: OffsetDateTime) -> Result<usize> {
    let limit = SystemTime::from(now - Duration::days(days.into()));
    let mut removed = 0;
    for host in entries(dir)? {
        if !is(&host, |m| m.is_dir()) {
            continue;
        }
        let mut files: Vec<(SystemTime, PathBuf)> = entries(&host)?
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "json") && is(p, |m| m.is_file()))
            .map(|p| Ok((std::fs::symlink_metadata(&p)?.modified()?, p)))
            .collect::<std::io::Result<_>>()
            .with_context(|| host.display().to_string())?;
        files.sort_by(|a, b| b.cmp(a));
        for (_, path) in files.iter().skip(KEEP).filter(|(at, _)| *at < limit) {
            std::fs::remove_file(path).with_context(|| path.display().to_string())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// `<フォルダ>/<年-月-日>/` のうち、`days` 日より前の日のもの。新しい [`KEEP`] 日分は残す
pub fn outputs(dir: &Path, days: u16, now: OffsetDateTime) -> Result<usize> {
    let limit = now.to_offset(time::UtcOffset::UTC).date() - Duration::days(days.into());
    let mut found: Vec<(Date, PathBuf)> = entries(dir)?
        .into_iter()
        .filter(|p| is(p, |m| m.is_dir()))
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?;
            let day = Date::parse(name, format_description!("[year]-[month]-[day]")).ok()?;
            Some((day, p))
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    let mut removed = 0;
    for (_, path) in found.iter().skip(KEEP).filter(|(day, _)| *day < limit) {
        // リンクの先はたどらない
        std::fs::remove_dir_all(path).with_context(|| path.display().to_string())?;
        removed += 1;
    }
    Ok(removed)
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    std::fs::read_dir(dir)
        .and_then(|list| list.map(|e| Ok(e?.path())).collect())
        .with_context(|| dir.display().to_string())
}

/// リンクはたどらない
fn is(path: &Path, kind: impl Fn(&std::fs::Metadata) -> bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| kind(&m))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2027-06-01 06:30 UTC);

    fn file(path: &Path, age_days: i64) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let file = std::fs::File::create(path).unwrap();
        file.set_modified((NOW - Duration::days(age_days)).into())
            .unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = entries(dir)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn old_reports_go_but_the_newest_of_each_host_stay() {
        let dir = tempfile::tempdir().unwrap();
        let at = |p: &str| dir.path().join("reports").join(p);
        // 毎日届いているホスト。119、120 日前は残り、121 日前からは消える
        for day in [0, 1, 2, 3, 4, 5, 6, 7, 119, 120, 121, 300] {
            file(&at(&format!("web1/{day:03}.json")), day);
        }
        file(&at("web1/notes.txt"), 300);
        // ずっと前に止まったホスト
        for day in 200..210 {
            file(&at(&format!("db1/{day}.json")), day);
        }
        // リンクの先 (別の場所) には触れない
        for day in 300..320 {
            file(&dir.path().join(format!("elsewhere/{day}.json")), day);
        }
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), at("linked")).unwrap();

        assert_eq!(reports(&at(""), 120, NOW).unwrap(), 2 + 2);
        assert_eq!(
            names(&at("web1")),
            [
                "000.json",
                "001.json",
                "002.json",
                "003.json",
                "004.json",
                "005.json",
                "006.json",
                "007.json",
                "119.json",
                "120.json",
                "notes.txt"
            ]
        );
        assert_eq!(names(&at("db1")).len(), KEEP);
        assert_eq!(names(&at("db1")).first().unwrap(), "200.json");
        assert_eq!(names(&dir.path().join("elsewhere")).len(), 20);
        assert_eq!(reports(&at(""), 120, NOW).unwrap(), 0);
        assert!(reports(&dir.path().join("missing"), 120, NOW).is_err());
    }

    #[test]
    fn old_output_folders_go_by_the_date_in_the_name() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        for day in 0..8 {
            file(&out.join(format!("2027-05-{:02}/report.md", 24 + day)), 0);
        }
        // 120 日前は 2027-02-01
        for name in [
            "2027-02-01",
            "2027-01-31",
            "2026-12-01",
            "2026-13-01",
            "old",
        ] {
            file(&out.join(name).join("report.md"), 400);
        }
        file(&out.join("2020-01-01"), 400);
        file(&dir.path().join("keep/x"), 400);
        std::os::unix::fs::symlink(dir.path().join("keep"), out.join("2020-01-02")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("keep"), out.join("2026-12-01/in")).unwrap();

        assert_eq!(outputs(&out, 120, NOW).unwrap(), 2);
        let left = names(&out);
        for gone in ["2027-01-31", "2026-12-01"] {
            assert!(!left.contains(&gone.to_owned()), "{gone}");
        }
        assert_eq!(left.len(), 8 + 5, "{left:?}");
        assert!(dir.path().join("keep/x").exists());
    }
}
