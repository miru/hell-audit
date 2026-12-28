//! 外から来た文字列を扱う小さな関数。

/// 制御文字と、表示の向きを変える文字を除き、`max` 文字で切る。
///
/// 端末やレポートにそのまま出しても、エスケープシーケンスとして働いたり、
/// 見た目と中身が食い違ったりしないようにする。改行も空白にする。
pub fn clean(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .filter(|c| !c.is_control() && !is_bidi_or_invisible(*c))
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// 表示の向きを変える文字と、見えない文字。タグの文字 (U+E0000〜U+E007F) は、見えないまま
/// ASCII の文を運べる (AI への隠れた指示に使われる) ので必ず除く
fn is_bidi_or_invisible(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_escapes_and_direction_marks() {
        assert_eq!(clean("a\x1b[31mred\x07\u{202e}x\nb", 100), "a[31mredx b");
        assert_eq!(clean("  あいう  ", 2 + 2), "あい");
        // タグの文字で隠した "hi"
        assert_eq!(clean("ok\u{e0068}\u{e0069}\u{00ad}", 100), "ok");
    }
}
