//! ダッシュボードの図 (SVG)。ホストごとに、報告ごとの所見の数と、推移を見る数値を小さなグラフで並べる。
//!
//! 1 つのグラフには 1 つの系列だけを描く (ホストを色で見分けさせない)。値は点の上に
//! 置いたポインタで読める (`<title>`)。明るい画面と暗い画面の両方の色を持つ。

use std::fmt::Write;

use time::OffsetDateTime;
use time::macros::format_description;

use crate::report::{Host, TRENDS, metric};

const COLUMNS: usize = 4;
const CELL_W: f64 = 220.0;
const CELL_H: f64 = 120.0;
const MARGIN: f64 = 16.0;
const HOST_TITLE_H: f64 = 34.0;
/// 1 つのグラフの中の描く範囲
const PLOT_LEFT: f64 = 44.0;
const PLOT_RIGHT: f64 = 14.0;
const PLOT_TOP: f64 = 30.0;
const PLOT_BOTTOM: f64 = 22.0;

const STYLE: &str = r#"<style>
svg { --surface: #ffffff; --text: #191919; --text2: #666666; --grid: #e0e0e0; --series: #257de0; }
@media (prefers-color-scheme: dark) {
  svg { --surface: #191919; --text: #efefef; --text2: #9c9c9c; --grid: #383838; --series: #338ced; }
}
text { font-family: system-ui, -apple-system, "Hiragino Sans", "Noto Sans CJK JP", sans-serif; }
.bg { fill: var(--surface); }
.host { fill: var(--text); font-size: 15px; font-weight: 600; }
.title { fill: var(--text); font-size: 12px; }
.axis { fill: var(--text2); font-size: 10px; }
.grid { stroke: var(--grid); stroke-width: 1; }
.line { fill: none; stroke: var(--series); stroke-width: 2; stroke-linejoin: round; }
.dot { fill: var(--series); stroke: var(--surface); stroke-width: 2; }
</style>"#;

/// 1 つのグラフの系列。古い順
struct Series {
    title: String,
    points: Vec<(OffsetDateTime, f64)>,
}

fn series(h: &Host) -> Vec<Series> {
    let mut out = vec![Series {
        title: "warning 以上の所見".into(),
        points: h
            .counts
            .iter()
            .rev()
            .map(|c| (c.at, (c.warning + c.critical) as f64))
            .collect(),
    }];
    for (module, name, title) in TRENDS {
        let points: Vec<_> = h
            .reports
            .iter()
            .rev()
            .filter_map(|r| Some((r.generated_at, metric(r, module, name)?)))
            .filter(|(_, v)| v.is_finite())
            .collect();
        if !points.is_empty() {
            out.push(Series {
                title: title.into(),
                points,
            });
        }
    }
    out
}

/// 図に描く長さ。報告の時刻はサーバーが書くので、1 台がとても古い時刻の報告を置いても、
/// 全部のホストの線が端に潰れないように、いちばん新しい点からこの長さで切る
const WINDOW: time::Duration = time::Duration::days(9);

pub fn svg(hosts: &[Host]) -> String {
    let mut all: Vec<(&Host, Vec<Series>)> = hosts.iter().map(|h| (h, series(h))).collect();
    let newest = all
        .iter()
        .flat_map(|(_, s)| s.iter().flat_map(|s| s.points.iter().map(|p| p.0)))
        .max();
    if let Some(newest) = newest {
        for (_, list) in &mut all {
            for s in list.iter_mut() {
                s.points.retain(|p| p.0 >= newest - WINDOW);
            }
            list.retain(|s| !s.points.is_empty());
        }
    }
    // 時刻の軸は全部のホストで共通にする
    let times = all
        .iter()
        .flat_map(|(_, s)| s.iter().flat_map(|s| s.points.iter().map(|p| p.0)));
    let (first, last) = times.fold((None, None), |(lo, hi): (Option<_>, Option<_>), t| {
        (
            Some(lo.map_or(t, |lo: OffsetDateTime| lo.min(t))),
            Some(hi.map_or(t, |hi: OffsetDateTime| hi.max(t))),
        )
    });
    let range = first.zip(last);

    let width = MARGIN * 2.0 + CELL_W * COLUMNS as f64;
    let mut body = String::new();
    let mut y = MARGIN;
    for (h, list) in &all {
        let _ = writeln!(
            body,
            r#"<text class="host" x="{MARGIN}" y="{:.1}">{}</text>"#,
            y + 20.0,
            xml(&h.name)
        );
        y += HOST_TITLE_H;
        for (i, s) in list.iter().enumerate() {
            let x = MARGIN + CELL_W * (i % COLUMNS) as f64;
            let top = y + CELL_H * (i / COLUMNS) as f64;
            cell(&mut body, x, top, s, range);
        }
        y += CELL_H * list.len().div_ceil(COLUMNS) as f64;
    }
    let height = y + MARGIN;
    let mut out = String::new();
    let _ = writeln!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" aria-label="ホストごとの所見の数と数値の推移">"#
    );
    out.push_str(STYLE);
    let _ = writeln!(
        out,
        r#"<rect class="bg" x="0" y="0" width="{width:.0}" height="{height:.0}"/>"#
    );
    out.push_str(&body);
    out.push_str("</svg>\n");
    out
}

fn cell(
    out: &mut String,
    x: f64,
    top: f64,
    s: &Series,
    range: Option<(OffsetDateTime, OffsetDateTime)>,
) {
    let latest = s.points.last().map_or(String::new(), |p| number(p.1));
    let _ = writeln!(
        out,
        r#"<text class="title" x="{:.1}" y="{:.1}">{} (最新 {latest})</text>"#,
        x + 4.0,
        top + 16.0,
        xml(&s.title)
    );
    let (left, right) = (x + PLOT_LEFT, x + CELL_W - PLOT_RIGHT);
    let (upper, lower) = (top + PLOT_TOP, top + CELL_H - PLOT_BOTTOM);
    let Some((first, last)) = range else {
        return;
    };
    // 縦の軸。所見の数と同じく、0 を含める
    let lo = s.points.iter().map(|p| p.1).fold(0.0_f64, f64::min);
    let mut hi = s.points.iter().map(|p| p.1).fold(lo, f64::max);
    if hi <= lo {
        hi = lo + 1.0;
    }
    for (value, py) in [(hi, upper), (lo, lower)] {
        let _ = writeln!(
            out,
            r#"<line class="grid" x1="{left:.1}" y1="{py:.1}" x2="{right:.1}" y2="{py:.1}"/><text class="axis" x="{:.1}" y="{:.1}" text-anchor="end">{}</text>"#,
            left - 4.0,
            py + 3.5,
            number(value)
        );
    }
    let span = (last - first).as_seconds_f64();
    let px = |t: OffsetDateTime| {
        if span <= 0.0 {
            (left + right) / 2.0
        } else {
            left + (right - left) * (t - first).as_seconds_f64() / span
        }
    };
    let py = |v: f64| lower - (lower - upper) * (v - lo) / (hi - lo);
    for (t, anchor) in [(first, "start"), (last, "end")] {
        let tx = if anchor == "start" { left } else { right };
        let _ = writeln!(
            out,
            r#"<text class="axis" x="{tx:.1}" y="{:.1}" text-anchor="{anchor}">{}</text>"#,
            lower + 14.0,
            day(t)
        );
        if span <= 0.0 {
            break;
        }
    }
    if s.points.len() > 1 {
        let path: Vec<String> = s
            .points
            .iter()
            .map(|&(t, v)| format!("{:.1},{:.1}", px(t), py(v)))
            .collect();
        let _ = writeln!(
            out,
            r#"<polyline class="line" points="{}"/>"#,
            path.join(" ")
        );
    }
    for &(t, v) in &s.points {
        let _ = writeln!(
            out,
            r#"<circle class="dot" cx="{:.1}" cy="{:.1}" r="4"><title>{} UTC: {}</title></circle>"#,
            px(t),
            py(v),
            crate::report::when(t),
            number(v)
        );
    }
}

fn number(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

fn day(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!("[month]-[day]"))
        .unwrap_or_default()
}

/// 文字として出す。ホストの名前は決まった文字だけだが、念のため
fn xml(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_cannot_become_markup() {
        assert_eq!(xml("a<b>&\"'\u{1b}"), "a&lt;b&gt;&amp;&quot;&apos; ");
        assert_eq!(number(3.0), "3");
        assert_eq!(number(41.25), "41.2");
    }
}
