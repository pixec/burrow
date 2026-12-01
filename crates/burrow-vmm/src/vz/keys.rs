//! Linux input codes, which every display's input arrives as, to the X
//! keysyms an RFB key event carries, on a US layout. A shifted symbol is
//! sent as its unshifted key, with the Shift the input holds down.

/// The keysym of the Linux code `code`.
pub fn keysym(code: u16) -> Option<u32> {
    const ROW: [(u16, u8); 47] = [
        (2, b'1'),
        (3, b'2'),
        (4, b'3'),
        (5, b'4'),
        (6, b'5'),
        (7, b'6'),
        (8, b'7'),
        (9, b'8'),
        (10, b'9'),
        (11, b'0'),
        (12, b'-'),
        (13, b'='),
        (16, b'q'),
        (17, b'w'),
        (18, b'e'),
        (19, b'r'),
        (20, b't'),
        (21, b'y'),
        (22, b'u'),
        (23, b'i'),
        (24, b'o'),
        (25, b'p'),
        (26, b'['),
        (27, b']'),
        (30, b'a'),
        (31, b's'),
        (32, b'd'),
        (33, b'f'),
        (34, b'g'),
        (35, b'h'),
        (36, b'j'),
        (37, b'k'),
        (38, b'l'),
        (39, b';'),
        (40, b'\''),
        (41, b'`'),
        (43, b'\\'),
        (44, b'z'),
        (45, b'x'),
        (46, b'c'),
        (47, b'v'),
        (48, b'b'),
        (49, b'n'),
        (50, b'm'),
        (51, b','),
        (52, b'.'),
        (53, b'/'),
    ];
    if let Some((_, c)) = ROW.iter().find(|(linux, _)| *linux == code) {
        return Some(u32::from(*c));
    }
    Some(match code {
        1 => 0xff1b,
        14 => 0xff08,
        15 => 0xff09,
        28 => 0xff0d,
        29 => 0xffe3,
        42 => 0xffe1,
        54 => 0xffe2,
        55 => 0xffaa,
        56 => OPTION_LEFT,
        57 => 0x20,
        58 => 0xffe5,
        59..=68 => 0xffbe + u32::from(code - 59),
        69 => 0xff7f,
        70 => 0xff14,
        71 => 0xffb7,
        72 => 0xffb8,
        73 => 0xffb9,
        74 => 0xffad,
        75 => 0xffb4,
        76 => 0xffb5,
        77 => 0xffb6,
        78 => 0xffab,
        79 => 0xffb1,
        80 => 0xffb2,
        81 => 0xffb3,
        82 => 0xffb0,
        83 => 0xffae,
        87 => 0xffc8,
        88 => 0xffc9,
        96 => 0xff8d,
        97 => 0xffe4,
        98 => 0xffaf,
        99 => 0xff61,
        100 => OPTION_RIGHT,
        102 => 0xff50,
        103 => 0xff52,
        104 => 0xff55,
        105 => 0xff51,
        106 => 0xff53,
        107 => 0xff57,
        108 => 0xff54,
        109 => 0xff56,
        110 => 0xff63,
        111 => 0xffff,
        113 => 0x1008ff12,
        114 => 0x1008ff11,
        115 => 0x1008ff13,
        117 => 0xffbd,
        119 => 0xff13,
        125 => COMMAND_LEFT,
        126 => COMMAND_RIGHT,
        127 => 0xff67,
        183..=190 => 0xffca + u32::from(code - 183),
        _ => return None,
    })
}

/// What the framework's server takes as the Command and Option keys: Alt
/// and Meta, as a Mac keyboard's keys are labelled in X.
const COMMAND_LEFT: u32 = 0xffe9;
const COMMAND_RIGHT: u32 = 0xffea;
const OPTION_LEFT: u32 = 0xffe7;
const OPTION_RIGHT: u32 = 0xffe8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_keysyms() {
        // a, z, 1, Return, Escape, Space, Up, F1, F12, Option, Command.
        for (linux, keysym_) in [
            (30, u32::from(b'a')),
            (44, u32::from(b'z')),
            (2, u32::from(b'1')),
            (28, 0xff0d),
            (1, 0xff1b),
            (57, 0x20),
            (103, 0xff52),
            (59, 0xffbe),
            (88, 0xffc9),
            (56, OPTION_LEFT),
            (125, COMMAND_LEFT),
        ] {
            assert_eq!(keysym(linux), Some(keysym_), "{linux}");
        }
        assert_eq!(keysym(0), None);
    }
}
