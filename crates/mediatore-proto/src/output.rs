// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Which characters of a workload's output are written as escapes wherever a person reads it
//! (ADR-0045): the guest's console copy and records, and the CLI's `mediatore logs`. One
//! predicate for both, so text the guest already escaped comes through the CLI unchanged.

/// Whether `c` is written out as an escape rather than as itself:
///
/// - every control character but the tab (Unicode's `Cc`): C0, DEL and C1, which start
///   terminal sequences, move the cursor or start a line of their own;
/// - the line and paragraph separators U+2028 and U+2029 (`Zl`, `Zp`), which some readers
///   break a line at;
/// - the format characters (`Cf`) but the zero-width non-joiner and joiner (U+200C, U+200D):
///   the bidirectional overrides, embeddings, isolates and marks that reorder what is shown,
///   the zero-width and invisible characters that hide text between visible characters, and
///   the tag characters that spell ASCII invisibly. The two joiners stay: they only join
///   glyphs, and scripts and emoji sequences need them.
///
/// The `Cf` ranges are Unicode 16's.
#[must_use]
pub fn is_escaped(c: char) -> bool {
    if c == '\t' {
        return false;
    }
    if c.is_control() {
        return true;
    }
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B
            | 0x200E..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_but_the_tab_are_escaped() {
        assert!(!is_escaped('\t'));
        for c in (0..=0x1f_u32).chain(0x7f..=0x9f) {
            let c = char::from_u32(c).unwrap();
            assert_eq!(is_escaped(c), c != '\t', "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn what_reorders_hides_or_breaks_a_line_is_escaped() {
        for c in [
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}', // embeddings, overrides
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}', // isolates
            '\u{200e}',
            '\u{200f}',
            '\u{061c}', // marks
            '\u{200b}',
            '\u{2060}',
            '\u{feff}',
            '\u{00ad}', // invisible
            '\u{2028}',
            '\u{2029}', // separators
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}', // tags
        ] {
            assert!(is_escaped(c), "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn text_scripts_need_is_kept() {
        for c in [
            'a',
            ' ',
            '\\',
            '\u{e9}',
            '\u{a0}',
            '\u{65e5}',
            '\u{1f980}',
            '\u{200c}',
            '\u{200d}',
            '\u{05d0}',
            '\u{0627}',
            '\u{2027}',
            '\u{2030}',
            '\u{2065}',
            '\u{e0080}',
        ] {
            assert!(!is_escaped(c), "U+{:04X}", u32::from(c));
        }
    }
}
