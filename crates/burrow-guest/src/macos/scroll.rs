//! Which way the console user's scrolling goes.
//!
//! macOS turns a wheel's scrolling around while natural scrolling is on,
//! which it is unless the user turned it off. The setting is
//! `com.apple.swipescrolldirection` in the user's global domain. It is read
//! from the domain's file, which the user's cfprefsd writes as the setting
//! changes: asked for another user's preferences, root's sees none of them.

use std::ffi::c_void;
use std::os::unix::fs::MetadataExt as _;

type CFTypeRef = *const c_void;

const UTF8: u32 = 0x0800_0100;
const KEY: &str = "com.apple.swipescrolldirection";
const GLOBAL_DOMAIN: &str = "Library/Preferences/.GlobalPreferences.plist";

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: isize) -> CFTypeRef;
    fn CFPropertyListCreateWithData(
        allocator: CFTypeRef,
        data: CFTypeRef,
        options: usize,
        format: *mut isize,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: bool,
    ) -> CFTypeRef;
    fn CFDictionaryGetValue(dictionary: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFGetTypeID(object: CFTypeRef) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFRelease(object: CFTypeRef);
}

/// Whether scrolling is natural for whoever is logged in at the console, and
/// macOS's default, natural, when nobody is or they never chose.
pub fn is_inverted() -> bool {
    let Some(prefs) = std::fs::metadata("/dev/console")
        .ok()
        .filter(|console| console.uid() != 0)
        .and_then(|console| super::directory::user_with_id(console.uid()))
        .and_then(|user| std::fs::read(std::path::Path::new(&user.home).join(GLOBAL_DOMAIN)).ok())
    else {
        return true;
    };
    // SAFETY: every object made here is released before returning, and the
    // value looked up is the dictionary's, compared by identity alone.
    unsafe {
        let data = CFDataCreate(std::ptr::null(), prefs.as_ptr(), prefs.len() as isize);
        let list = CFPropertyListCreateWithData(
            std::ptr::null(),
            data,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        CFRelease(data);
        if list.is_null() {
            return true;
        }
        let key = CFStringCreateWithBytes(
            std::ptr::null(),
            KEY.as_ptr(),
            KEY.len() as isize,
            UTF8,
            false,
        );
        let is_inverted = CFGetTypeID(list) != CFDictionaryGetTypeID() || {
            let value = CFDictionaryGetValue(list, key);
            value.is_null() || value == kCFBooleanTrue
        };
        CFRelease(key);
        CFRelease(list);
        is_inverted
    }
}
