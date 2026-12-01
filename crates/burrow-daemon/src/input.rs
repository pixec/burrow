//! The Access service's Input call: one action on a display's keyboard and
//! tablet, planned as the batches of evdev events a VNC client's input would
//! become, with pauses between them.

use std::collections::BTreeSet;
use std::time::Duration;

use api::input_request::Action;
use burrow_display::input::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, InputEvent, REL_HWHEEL,
    REL_WHEEL, tablet_axis,
};
use burrow_proto::api::v1 as api;
use tokio_util::sync::CancellationToken;

use crate::display::Viewer;

/// Between a move and a press, a press and its release, and two clicks:
/// well inside any double-click interval.
const PRESS_GAP: Duration = Duration::from_millis(20);
const DRAG_STEPS: u32 = 10;
const DRAG_GAP: Duration = Duration::from_millis(15);
const SCROLL_GAP: Duration = Duration::from_millis(10);
const MAX_CLICKS: u32 = 3;
const MAX_SCROLL: i32 = 100;
const MAX_TEXT: usize = 10_000;
const MAX_DELAY_MS: u32 = 1000;
const MAX_HOLD_MS: u32 = 10_000;
/// The longest typing a call may ask for, in characters times delay.
const MAX_TYPING_MS: u64 = 600_000;

const KEY_ENTER: u16 = 28;
const KEY_TAB: u16 = 15;
const KEY_LEFTSHIFT: u16 = 42;

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Events(Vec<InputEvent>),
    Pause(Duration),
}

/// Whether the action names a point, and so needs the screen's size.
pub fn has_point(action: &Action) -> bool {
    match action {
        Action::Move(_) | Action::Drag(_) => true,
        Action::Click(click) => click.at.is_some(),
        Action::Button(button) => button.at.is_some(),
        Action::Scroll(scroll) => scroll.at.is_some(),
        Action::Text(_) | Action::Keys(_) => false,
    }
}

/// The steps that carry out `action` on a screen of `size` pixels.
pub fn plan(action: &Action, size: (u32, u32)) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    match action {
        Action::Move(to) => steps.push(Step::Events(point(to, size)?)),
        Action::Click(click) => {
            let button = button_code(click.button());
            let count = match click.count {
                0 => 1,
                n if n <= MAX_CLICKS => n,
                _ => return Err(format!("count is at most {MAX_CLICKS}")),
            };
            move_first(&mut steps, click.at.as_ref(), size)?;
            for i in 0..count {
                if i > 0 {
                    steps.push(Step::Pause(PRESS_GAP));
                }
                steps.push(Step::Events(vec![InputEvent::new(EV_KEY, button, 1)]));
                steps.push(Step::Pause(PRESS_GAP));
                steps.push(Step::Events(vec![InputEvent::new(EV_KEY, button, 0)]));
            }
        }
        Action::Button(press) => {
            move_first(&mut steps, press.at.as_ref(), size)?;
            let value = i32::from(press.is_pressed);
            let event = InputEvent::new(EV_KEY, button_code(press.button()), value);
            steps.push(Step::Events(vec![event]));
        }
        Action::Drag(drag) => {
            let button = button_code(drag.button());
            let (Some(start), Some(end)) = (&drag.start, &drag.end) else {
                return Err("a drag needs start and end".into());
            };
            point(end, size)?;
            steps.push(Step::Events(point(start, size)?));
            steps.push(Step::Pause(PRESS_GAP));
            steps.push(Step::Events(vec![InputEvent::new(EV_KEY, button, 1)]));
            for i in 1..=DRAG_STEPS {
                let between = |a: u32, b: u32| {
                    (i64::from(a)
                        + (i64::from(b) - i64::from(a)) * i64::from(i) / i64::from(DRAG_STEPS))
                        as u32
                };
                let at = api::DisplayPoint {
                    x: between(start.x, end.x),
                    y: between(start.y, end.y),
                };
                steps.push(Step::Pause(DRAG_GAP));
                steps.push(Step::Events(point(&at, size)?));
            }
            steps.push(Step::Pause(PRESS_GAP));
            steps.push(Step::Events(vec![InputEvent::new(EV_KEY, button, 0)]));
        }
        Action::Scroll(scroll) => {
            if scroll.dx == 0 && scroll.dy == 0 {
                return Err("a scroll needs dx or dy".into());
            }
            if scroll.dx.abs() > MAX_SCROLL || scroll.dy.abs() > MAX_SCROLL {
                return Err(format!(
                    "dx and dy are at most {MAX_SCROLL} steps either way"
                ));
            }
            move_first(&mut steps, scroll.at.as_ref(), size)?;
            // The wheel turns up for a positive value, which scrolls up.
            let wheel = (0..scroll.dy.unsigned_abs())
                .map(|_| InputEvent::new(EV_REL, REL_WHEEL, -scroll.dy.signum()));
            let hwheel = (0..scroll.dx.unsigned_abs())
                .map(|_| InputEvent::new(EV_REL, REL_HWHEEL, scroll.dx.signum()));
            for (i, event) in wheel.chain(hwheel).enumerate() {
                if i > 0 {
                    steps.push(Step::Pause(SCROLL_GAP));
                }
                steps.push(Step::Events(vec![event]));
            }
        }
        Action::Text(text) => {
            let length = text.text.chars().count();
            if length > MAX_TEXT {
                return Err(format!("text is at most {MAX_TEXT} characters"));
            }
            if text.delay_ms > MAX_DELAY_MS {
                return Err(format!("delay_ms is at most {MAX_DELAY_MS}"));
            }
            if length as u64 * u64::from(text.delay_ms) > MAX_TYPING_MS {
                return Err(format!(
                    "typing this text with that delay would take over {} minutes",
                    MAX_TYPING_MS / 60_000
                ));
            }
            for (key, is_shifted) in text_keys(&text.text)? {
                let codes: &[u16] = match is_shifted {
                    true => &[KEY_LEFTSHIFT, key],
                    false => &[key],
                };
                press(&mut steps, codes, Duration::ZERO);
                if text.delay_ms > 0 {
                    steps.push(Step::Pause(Duration::from_millis(text.delay_ms.into())));
                }
            }
        }
        Action::Keys(keys) => {
            if keys.hold_ms > MAX_HOLD_MS {
                return Err(format!("hold_ms is at most {MAX_HOLD_MS}"));
            }
            let codes = parse_keys(&keys.keys)?;
            press(
                &mut steps,
                &codes,
                Duration::from_millis(keys.hold_ms.into()),
            );
        }
    }
    Ok(steps)
}

/// Presses `codes` in order, one batch each, holds them for `hold`, and
/// releases them in reverse.
fn press(steps: &mut Vec<Step>, codes: &[u16], hold: Duration) {
    let key = |code, value| Step::Events(vec![InputEvent::new(EV_KEY, code, value)]);
    steps.extend(codes.iter().map(|code| key(*code, 1)));
    if !hold.is_zero() {
        steps.push(Step::Pause(hold));
    }
    steps.extend(codes.iter().rev().map(|code| key(*code, 0)));
}

fn move_first(
    steps: &mut Vec<Step>,
    at: Option<&api::DisplayPoint>,
    size: (u32, u32),
) -> Result<(), String> {
    if let Some(at) = at {
        steps.push(Step::Events(point(at, size)?));
        steps.push(Step::Pause(PRESS_GAP));
    }
    Ok(())
}

/// The tablet events that put the pointer on pixel `at`, mapped as the RFB
/// server maps a client's pointer.
fn point(at: &api::DisplayPoint, (width, height): (u32, u32)) -> Result<Vec<InputEvent>, String> {
    if at.x >= width || at.y >= height {
        return Err(format!(
            "({}, {}) is outside the {width}x{height} screen",
            at.x, at.y
        ));
    }
    Ok(vec![
        InputEvent::new(EV_ABS, ABS_X, tablet_axis(at.x, width)),
        InputEvent::new(EV_ABS, ABS_Y, tablet_axis(at.y, height)),
    ])
}

fn button_code(button: api::PointerButton) -> u16 {
    match button {
        api::PointerButton::Unspecified | api::PointerButton::Left => BTN_LEFT,
        api::PointerButton::Middle => BTN_MIDDLE,
        api::PointerButton::Right => BTN_RIGHT,
    }
}

/// The evdev key that types an ASCII character on a US layout, and whether
/// it takes Shift.
pub fn ascii_key(c: u8) -> Option<(u16, bool)> {
    const ROW: &[(u8, u8, u16)] = &[
        (b'1', b'!', 2),
        (b'2', b'@', 3),
        (b'3', b'#', 4),
        (b'4', b'$', 5),
        (b'5', b'%', 6),
        (b'6', b'^', 7),
        (b'7', b'&', 8),
        (b'8', b'*', 9),
        (b'9', b'(', 10),
        (b'0', b')', 11),
        (b'-', b'_', 12),
        (b'=', b'+', 13),
        (b'[', b'{', 26),
        (b']', b'}', 27),
        (b';', b':', 39),
        (b'\'', b'"', 40),
        (b'`', b'~', 41),
        (b'\\', b'|', 43),
        (b',', b'<', 51),
        (b'.', b'>', 52),
        (b'/', b'?', 53),
        (b' ', b' ', 57),
    ];
    const LETTERS: &[u8; 26] = b"qwertyuiopasdfghjklzxcvbnm";
    const LETTER_KEYS: [u16; 26] = [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 38, 44, 45, 46, 47,
        48, 49, 50,
    ];
    if let Some(i) = LETTERS.iter().position(|l| *l == c.to_ascii_lowercase()) {
        return Some((LETTER_KEYS[i], c.is_ascii_uppercase()));
    }
    ROW.iter()
        .find(|(plain, shifted, _)| *plain == c || *shifted == c)
        .map(|(plain, _, key)| (*key, *plain != c))
}

/// The key that types `c`, and whether it takes Shift.
fn char_key(c: char) -> Option<(u16, bool)> {
    match c {
        '\n' => Some((KEY_ENTER, false)),
        '\t' => Some((KEY_TAB, false)),
        c => ascii_key(u8::try_from(c).ok()?),
    }
}

/// The keys that type `text`, or the characters no key types.
pub fn text_keys(text: &str) -> Result<Vec<(u16, bool)>, String> {
    let mut untypable: Vec<char> = Vec::new();
    let keys: Vec<_> = text
        .chars()
        .filter_map(|c| {
            let key = char_key(c);
            if key.is_none() && !untypable.contains(&c) {
                untypable.push(c);
            }
            key
        })
        .collect();
    if !untypable.is_empty() {
        let names: Vec<String> = untypable.iter().map(|c| format!("{c:?}")).collect();
        return Err(format!("a US keyboard cannot type {}", names.join(", ")));
    }
    Ok(keys)
}

/// The evdev key a chord names.
fn named_key(name: &str) -> Option<u16> {
    Some(match name {
        "ctrl" | "control" | "lctrl" => 29,
        "rctrl" => 97,
        "alt" | "lalt" | "option" | "opt" => 56,
        "ralt" | "altgr" | "roption" | "ropt" => 100,
        "shift" | "lshift" => KEY_LEFTSHIFT,
        "rshift" => 54,
        "super" | "meta" | "win" | "cmd" | "command" | "lsuper" => 125,
        "rsuper" | "rcmd" | "rcommand" => 126,
        "enter" | "return" => KEY_ENTER,
        "tab" => KEY_TAB,
        "escape" | "esc" => 1,
        "backspace" => 14,
        "delete" | "del" => 111,
        "insert" | "ins" => 110,
        "home" => 102,
        "end" => 107,
        "pageup" | "pgup" => 104,
        "pagedown" | "pgdn" => 109,
        "up" => 103,
        "down" => 108,
        "left" => 105,
        "right" => 106,
        "space" => 57,
        "capslock" => 58,
        "numlock" => 69,
        "scrolllock" => 70,
        "printscreen" | "print" | "sysrq" => 99,
        "pause" => 119,
        "menu" => 127,
        "volumeup" => 115,
        "volumedown" => 114,
        "mute" => 113,
        _ => {
            let n: u16 = name.strip_prefix('f')?.parse().ok()?;
            match n {
                1..=10 => 58 + n,
                11 => 87,
                12 => 88,
                13..=24 => 170 + n,
                _ => return None,
            }
        }
    })
}

/// The keys of a chord such as "ctrl+shift+t", in the order they are
/// pressed. A character that takes Shift adds it before itself.
pub fn parse_keys(chord: &str) -> Result<Vec<u16>, String> {
    let chord = chord.trim();
    let mut names: Vec<&str> = match chord {
        "+" => vec![],
        _ => match chord.strip_suffix("++") {
            Some(rest) => rest.split('+').collect(),
            None => chord.split('+').collect(),
        },
    };
    if chord == "+" || chord.ends_with("++") {
        names.push("+");
    }
    let mut codes: Vec<u16> = Vec::new();
    let mut add = |code: u16| {
        if !codes.contains(&code) {
            codes.push(code);
        }
    };
    for name in names {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return Err(format!("{chord:?} has an empty key"));
        }
        if let Some(code) = named_key(&lower) {
            add(code);
            continue;
        }
        let mut chars = lower.chars();
        let key = match (chars.next(), chars.next()) {
            (Some(c), None) => char_key(c),
            _ => None,
        };
        let Some((code, is_shifted)) = key else {
            return Err(format!("{name:?} is not a key"));
        };
        if is_shifted {
            add(KEY_LEFTSHIFT);
        }
        add(code);
    }
    Ok(codes)
}

/// Carries out `steps` on the display. A revoke ends it at the next pause,
/// with whatever it pressed released.
pub async fn run(
    viewer: &Viewer,
    steps: Vec<Step>,
    ended: &CancellationToken,
) -> Result<(), tonic::Status> {
    let unavailable =
        |err: std::io::Error| tonic::Status::unavailable(format!("the display: {err}"));
    let mut held = BTreeSet::new();
    for step in steps {
        match step {
            Step::Events(events) => {
                for event in events.iter().filter(|e| e.kind == EV_KEY) {
                    match event.value {
                        0 => held.remove(&event.code),
                        _ => held.insert(event.code),
                    };
                }
                viewer.deliver(events).await.map_err(unavailable)?;
            }
            Step::Pause(pause) => {
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = ended.cancelled() => {
                        let released = held
                            .iter()
                            .map(|code| InputEvent::new(EV_KEY, *code, 0))
                            .collect();
                        viewer.deliver(released).await.map_err(unavailable)?;
                        return Err(crate::access::revoked());
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_of(steps: &[Step]) -> Vec<(u16, i32)> {
        steps
            .iter()
            .filter_map(|step| match step {
                Step::Events(events) => Some(events),
                Step::Pause(_) => None,
            })
            .flatten()
            .filter(|e| e.kind == EV_KEY)
            .map(|e| (e.code, e.value))
            .collect()
    }

    #[test]
    fn chords_parse_names_modifiers_and_characters() {
        assert_eq!(parse_keys("ctrl+c"), Ok(vec![29, 46]));
        assert_eq!(parse_keys("Ctrl+Alt+Delete"), Ok(vec![29, 56, 111]));
        assert_eq!(parse_keys("enter"), Ok(vec![28]));
        assert_eq!(parse_keys("f5"), Ok(vec![63]));
        assert_eq!(parse_keys("F12"), Ok(vec![88]));
        assert_eq!(parse_keys("f13"), Ok(vec![183]));
        assert_eq!(parse_keys("f24"), Ok(vec![194]));
        assert_eq!(parse_keys("shift+tab"), Ok(vec![42, 15]));
        assert_eq!(parse_keys("super+l"), Ok(vec![125, 38]));
        assert_eq!(parse_keys("cmd+space"), Ok(vec![125, 57]));
        assert_eq!(parse_keys("Command+Option+Esc"), Ok(vec![125, 56, 1]));
        assert_eq!(parse_keys("opt+rcmd+q"), Ok(vec![56, 126, 16]));
        assert_eq!(parse_keys("ctrl+!"), Ok(vec![29, 42, 2]));
        assert_eq!(parse_keys("ctrl+shift+!"), Ok(vec![29, 42, 2]));
        assert_eq!(parse_keys("ctrl++"), Ok(vec![29, 42, 13]));
        assert_eq!(parse_keys("+"), Ok(vec![42, 13]));
        assert_eq!(parse_keys("ctrl+C"), Ok(vec![29, 46]));
        assert_eq!(parse_keys("rctrl+ralt+/"), Ok(vec![97, 100, 53]));
        assert!(parse_keys("ctrl+").is_err());
        assert!(parse_keys("ctrl+hyper").unwrap_err().contains("\"hyper\""));
        assert!(parse_keys("f25").is_err());
        assert!(parse_keys("é").is_err());
        assert!(parse_keys("").is_err());
    }

    #[test]
    fn text_maps_to_a_us_layout() {
        assert_eq!(
            text_keys("aZ1!\n\t ~"),
            Ok(vec![
                (30, false),
                (44, true),
                (2, false),
                (2, true),
                (28, false),
                (15, false),
                (57, false),
                (41, true),
            ])
        );
        let err = text_keys("café → ok é").unwrap_err();
        assert_eq!(err, "a US keyboard cannot type 'é', '→'");
        assert!(text_keys("\r").is_err());
        assert!(text_keys("\u{7f}").is_err());
    }

    #[test]
    fn typing_shifts_only_what_needs_it() {
        let text = Action::Text(api::InputText {
            text: "aB".into(),
            delay_ms: 0,
        });
        let steps = plan(&text, (0, 0)).unwrap();
        assert_eq!(
            keys_of(&steps),
            [(30, 1), (30, 0), (42, 1), (48, 1), (48, 0), (42, 0)]
        );
        assert!(
            steps
                .iter()
                .all(|s| matches!(s, Step::Events(e) if e.len() == 1))
        );
        let slow = Action::Text(api::InputText {
            text: "ab".into(),
            delay_ms: 50,
        });
        let pauses = plan(&slow, (0, 0))
            .unwrap()
            .into_iter()
            .filter(|s| *s == Step::Pause(Duration::from_millis(50)))
            .count();
        assert_eq!(pauses, 2);
        let refused = Action::Text(api::InputText {
            text: "naïve".into(),
            delay_ms: 0,
        });
        assert!(plan(&refused, (0, 0)).unwrap_err().contains("'ï'"));
    }

    #[test]
    fn points_map_onto_the_tablet_and_stay_on_screen() {
        let size = (1280, 800);
        let to = |x, y| Action::Move(api::DisplayPoint { x, y });
        assert_eq!(
            plan(&to(0, 0), size).unwrap(),
            [Step::Events(vec![
                InputEvent::new(EV_ABS, ABS_X, 0),
                InputEvent::new(EV_ABS, ABS_Y, 0),
            ])]
        );
        assert_eq!(
            plan(&to(1279, 799), size).unwrap(),
            [Step::Events(vec![
                InputEvent::new(EV_ABS, ABS_X, 0x7fff),
                InputEvent::new(EV_ABS, ABS_Y, 0x7fff),
            ])]
        );
        assert_eq!(
            plan(&to(640, 400), size).unwrap(),
            [Step::Events(vec![
                InputEvent::new(EV_ABS, ABS_X, 16396),
                InputEvent::new(EV_ABS, ABS_Y, 16404),
            ])]
        );
        assert!(plan(&to(1280, 0), size).unwrap_err().contains("1280x800"));
        assert!(plan(&to(0, 800), size).is_err());
    }

    #[test]
    fn clicks_drags_and_scrolls() {
        let size = (1024, 768);
        let double = Action::Click(api::InputClick {
            at: Some(api::DisplayPoint { x: 10, y: 10 }),
            button: api::PointerButton::Right as i32,
            count: 2,
        });
        assert_eq!(
            keys_of(&plan(&double, size).unwrap()),
            [
                (BTN_RIGHT, 1),
                (BTN_RIGHT, 0),
                (BTN_RIGHT, 1),
                (BTN_RIGHT, 0)
            ]
        );
        let four = Action::Click(api::InputClick {
            count: 4,
            ..Default::default()
        });
        assert!(plan(&four, size).is_err());

        let drag = Action::Drag(api::InputDrag {
            start: Some(api::DisplayPoint { x: 100, y: 100 }),
            end: Some(api::DisplayPoint { x: 200, y: 50 }),
            button: 0,
        });
        let steps = plan(&drag, size).unwrap();
        assert_eq!(keys_of(&steps), [(BTN_LEFT, 1), (BTN_LEFT, 0)]);
        let last_move = steps
            .iter()
            .rev()
            .find_map(|s| match s {
                Step::Events(e) if e[0].kind == EV_ABS => Some(e.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(last_move[0].value, tablet_axis(200, 1024));
        assert_eq!(last_move[1].value, tablet_axis(50, 768));
        let off = Action::Drag(api::InputDrag {
            start: Some(api::DisplayPoint { x: 100, y: 100 }),
            end: Some(api::DisplayPoint { x: 2000, y: 50 }),
            button: 0,
        });
        assert!(plan(&off, size).is_err());

        let scroll = Action::Scroll(api::InputScroll {
            at: None,
            dx: -1,
            dy: 2,
        });
        let wheel: Vec<_> = plan(&scroll, size)
            .unwrap()
            .into_iter()
            .filter_map(|s| match s {
                Step::Events(e) => Some((e[0].code, e[0].value)),
                Step::Pause(_) => None,
            })
            .collect();
        assert_eq!(wheel, [(REL_WHEEL, -1), (REL_WHEEL, -1), (REL_HWHEEL, -1)]);
        let none = Action::Scroll(api::InputScroll::default());
        assert!(plan(&none, size).is_err());
    }

    #[test]
    fn a_chord_is_held_then_released_in_reverse() {
        let keys = Action::Keys(api::InputKeys {
            keys: "ctrl+alt+delete".into(),
            hold_ms: 100,
        });
        let steps = plan(&keys, (0, 0)).unwrap();
        assert_eq!(
            keys_of(&steps),
            [(29, 1), (56, 1), (111, 1), (111, 0), (56, 0), (29, 0)]
        );
        assert_eq!(steps[3], Step::Pause(Duration::from_millis(100)));
    }
}
