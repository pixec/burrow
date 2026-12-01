//! Linux input codes, which every display's input arrives as, to the virtual
//! key codes and modifier flags a Mac keyboard event carries.

/// `NX_NONCOALSESCEDMASK`, set on every event a real keyboard sends.
const NON_COALESCED: usize = 0x100;
const CAPS_LOCK: usize = 1 << 16;
const SHIFT: usize = 1 << 17;
const CONTROL: usize = 1 << 18;
const OPTION: usize = 1 << 19;
const COMMAND: usize = 1 << 20;

/// A modifier key: its virtual key code, and the flags it holds down, the
/// device's own left or right bit among them. The view reads that bit to
/// tell a modifier's press from its release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Modifier {
    pub key: u16,
    pub flags: usize,
}

pub const KEY_CAPSLOCK: u16 = 58;

/// The modifier the Linux code `code` is, if it is one.
pub fn modifier(code: u16) -> Option<Modifier> {
    let (key, flags) = match code {
        29 => (59, CONTROL | 0x0001),
        97 => (62, CONTROL | 0x2000),
        42 => (56, SHIFT | 0x0002),
        54 => (60, SHIFT | 0x0004),
        56 => (58, OPTION | 0x0020),
        100 => (61, OPTION | 0x0040),
        125 => (55, COMMAND | 0x0008),
        126 => (54, COMMAND | 0x0010),
        _ => return None,
    };
    Some(Modifier { key, flags })
}

/// The flags of an event sent while `held` are down, and Caps Lock on when
/// `is_caps_locked`.
pub fn flags(held: impl IntoIterator<Item = Modifier>, is_caps_locked: bool) -> usize {
    let caps = if is_caps_locked { CAPS_LOCK } else { 0 };
    held.into_iter()
        .fold(NON_COALESCED | caps, |flags, held| flags | held.flags)
}

/// The virtual key code of the Linux code `code`, for a key that is not a
/// modifier.
pub fn key(code: u16) -> Option<u16> {
    Some(match code {
        1 => 53,
        2 => 18,
        3 => 19,
        4 => 20,
        5 => 21,
        6 => 23,
        7 => 22,
        8 => 26,
        9 => 28,
        10 => 25,
        11 => 29,
        12 => 27,
        13 => 24,
        14 => 51,
        15 => 48,
        16 => 12,
        17 => 13,
        18 => 14,
        19 => 15,
        20 => 17,
        21 => 16,
        22 => 32,
        23 => 34,
        24 => 31,
        25 => 35,
        26 => 33,
        27 => 30,
        28 => 36,
        30 => 0,
        31 => 1,
        32 => 2,
        33 => 3,
        34 => 5,
        35 => 4,
        36 => 38,
        37 => 40,
        38 => 37,
        39 => 41,
        40 => 39,
        41 => 50,
        43 => 42,
        44 => 6,
        45 => 7,
        46 => 8,
        47 => 9,
        48 => 11,
        49 => 45,
        50 => 46,
        51 => 43,
        52 => 47,
        53 => 44,
        55 => 67,
        57 => 49,
        KEY_CAPSLOCK => 57,
        59 => 122,
        60 => 120,
        61 => 99,
        62 => 118,
        63 => 96,
        64 => 97,
        65 => 98,
        66 => 100,
        67 => 101,
        68 => 109,
        69 => 71,
        71 => 89,
        72 => 91,
        73 => 92,
        74 => 78,
        75 => 86,
        76 => 87,
        77 => 88,
        78 => 69,
        79 => 83,
        80 => 84,
        81 => 85,
        82 => 82,
        83 => 65,
        86 => 10,
        87 => 103,
        88 => 111,
        89 => 94,
        96 => 76,
        98 => 75,
        99 => 105,
        102 => 115,
        103 => 126,
        104 => 116,
        105 => 123,
        106 => 124,
        107 => 119,
        108 => 125,
        109 => 121,
        110 => 114,
        111 => 117,
        113 => 74,
        114 => 73,
        115 => 72,
        117 => 81,
        119 => 113,
        121 => 95,
        124 => 93,
        127 => 110,
        183 => 105,
        184 => 107,
        185 => 113,
        186 => 106,
        187 => 64,
        188 => 79,
        189 => 80,
        190 => 90,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_mac_virtual_codes() {
        // a, z, Return, Escape, Space, Up.
        for (linux, mac) in [(30, 0), (44, 6), (28, 36), (1, 53), (57, 49), (103, 126)] {
            assert_eq!(key(linux), Some(mac));
        }
        assert_eq!(key(125), None, "Command is a modifier");
        assert_eq!(modifier(30), None);
    }

    #[test]
    fn modifiers_carry_their_side() {
        let left_command = modifier(125).unwrap();
        let right_shift = modifier(54).unwrap();
        assert_eq!(left_command.key, 55);
        assert_eq!(flags([left_command], false), 0x100108);
        assert_eq!(flags([left_command, right_shift], true), 0x13010c);
        assert_eq!(flags([], false), NON_COALESCED);
    }
}
