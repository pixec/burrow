//! Read access to a file for one more uid, by an entry in its POSIX access
//! ACL, for as long as a [`Grant`] lives.
//!
//! A warm snapshot's memory is shared by every sandbox restored from it, and
//! each sandbox's VMM runs as a uid of its own. Linking the one file into
//! each restore and letting that VMM read it keeps every restore on the one
//! page cache, where a copy of its own would be read from disk.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const XATTR: &str = "system.posix_acl_access";
const VERSION: u32 = 2;
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
const UNDEFINED_ID: u32 = u32::MAX;
const READ: u16 = 4;

/// Serialises the read, change and write of an ACL between grants.
static EDITING: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    tag: u16,
    id: u32,
    perm: u16,
}

/// `uid`'s read access to a file, taken away when dropped.
#[derive(Debug)]
pub(crate) struct Grant {
    path: PathBuf,
    uid: u32,
}

impl Grant {
    pub(crate) fn read(path: &Path, uid: u32) -> io::Result<Self> {
        edit(path, |entries| {
            entries.retain(|e| !(e.tag == USER && e.id == uid));
            entries.push(Entry {
                tag: USER,
                id: uid,
                perm: READ,
            });
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            uid,
        })
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        let uid = self.uid;
        if let Err(err) = edit(&self.path, |entries| {
            entries.retain(|e| !(e.tag == USER && e.id == uid))
        }) {
            tracing::warn!(path = %self.path.display(), uid, %err, "could not take back read access");
        }
    }
}

/// A file's mode without what its ACL grants to named users and groups: the
/// mode a copy of it that must reach no one else carries.
pub fn plain_mode(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt as _;

    let mode = std::fs::metadata(path)?.mode();
    let entries = match xattr::get(path, XATTR) {
        Ok(Some(raw)) => decode(&raw)?,
        Ok(None) => return Ok(mode & 0o7777),
        Err(err)
            if err.kind() == io::ErrorKind::Unsupported
                || err.raw_os_error() == Some(libc::EOPNOTSUPP) =>
        {
            return Ok(mode & 0o7777);
        }
        Err(err) => return Err(err),
    };
    let perm = |tag| {
        entries
            .iter()
            .find(|e| e.tag == tag)
            .map_or(0, |e| u32::from(e.perm))
    };
    Ok((mode & 0o7000) | (perm(USER_OBJ) << 6) | (perm(GROUP_OBJ) << 3) | perm(OTHER))
}

fn edit(path: &Path, change: impl FnOnce(&mut Vec<Entry>)) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let _editing = EDITING.lock().unwrap();
    let mode = std::fs::metadata(path)?.mode();
    let mut entries = match xattr::get(path, XATTR)? {
        Some(raw) => decode(&raw)?,
        None => base(mode),
    };
    change(&mut entries);
    entries.retain(|e| e.tag != MASK);
    let named = entries.iter().any(|e| matches!(e.tag, USER | GROUP));
    let perm = |tag| entries.iter().find(|e| e.tag == tag).map_or(0, |e| e.perm);
    if !named {
        // Back to a plain mode, which is what the base entries say.
        let plain = (perm(USER_OBJ) << 6) | (perm(GROUP_OBJ) << 3) | perm(OTHER);
        match xattr::remove(path, XATTR) {
            Err(err) if err.raw_os_error() != Some(libc::ENODATA) => return Err(err),
            _ => {}
        }
        return std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(u32::from(plain) | (mode & !0o777)),
        );
    }
    let mask = entries
        .iter()
        .filter(|e| matches!(e.tag, USER | GROUP | GROUP_OBJ))
        .fold(0, |mask, e| mask | e.perm);
    entries.push(Entry {
        tag: MASK,
        id: UNDEFINED_ID,
        perm: mask,
    });
    entries.sort();
    xattr::set(path, XATTR, &encode(&entries))
}

/// The entries a file with no ACL has, from its mode.
fn base(mode: u32) -> Vec<Entry> {
    [(USER_OBJ, 6), (GROUP_OBJ, 3), (OTHER, 0)]
        .into_iter()
        .map(|(tag, shift)| Entry {
            tag,
            id: UNDEFINED_ID,
            perm: ((mode >> shift) & 7) as u16,
        })
        .collect()
}

fn decode(raw: &[u8]) -> io::Result<Vec<Entry>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "a malformed POSIX ACL");
    let (header, body) = raw.split_at_checked(4).ok_or_else(invalid)?;
    if u32::from_le_bytes(header.try_into().unwrap()) != VERSION || body.len() % 8 != 0 {
        return Err(invalid());
    }
    Ok(body
        .chunks(8)
        .map(|e| Entry {
            tag: u16::from_le_bytes([e[0], e[1]]),
            perm: u16::from_le_bytes([e[2], e[3]]),
            id: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
        })
        .collect())
}

fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut out = VERSION.to_le_bytes().to_vec();
    for e in entries {
        out.extend_from_slice(&e.tag.to_le_bytes());
        out.extend_from_slice(&e.perm.to_le_bytes());
        out.extend_from_slice(&e.id.to_le_bytes());
    }
    out
}

#[cfg(target_os = "linux")]
mod xattr {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    fn c(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
    }

    pub fn get(path: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
        let (path, name) = (c(path)?, CString::new(name).map_err(io::Error::other)?);
        let mut buf = vec![0u8; 512];
        // SAFETY: both strings are NUL-terminated and buf is buf.len() bytes.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENODATA) => Ok(None),
                _ => Err(err),
            };
        }
        buf.truncate(n as usize);
        Ok(Some(buf))
    }

    pub fn set(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
        let (path, name) = (c(path)?, CString::new(name).map_err(io::Error::other)?);
        // SAFETY: both strings are NUL-terminated and value is value.len() bytes.
        let r = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        match r {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn remove(path: &Path, name: &str) -> io::Result<()> {
        let (path, name) = (c(path)?, CString::new(name).map_err(io::Error::other)?);
        // SAFETY: both strings are NUL-terminated.
        match unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod xattr {
    use std::io;
    use std::path::Path;

    pub fn get(_: &Path, _: &str) -> io::Result<Option<Vec<u8>>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn set(_: &Path, _: &str, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn remove(_: &Path, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_acl_round_trips_through_its_xattr_form() {
        let entries = vec![
            Entry {
                tag: USER_OBJ,
                id: UNDEFINED_ID,
                perm: 6,
            },
            Entry {
                tag: USER,
                id: 1_400_004,
                perm: READ,
            },
            Entry {
                tag: GROUP_OBJ,
                id: UNDEFINED_ID,
                perm: 0,
            },
            Entry {
                tag: MASK,
                id: UNDEFINED_ID,
                perm: READ,
            },
            Entry {
                tag: OTHER,
                id: UNDEFINED_ID,
                perm: 0,
            },
        ];
        assert_eq!(decode(&encode(&entries)).unwrap(), entries);
        assert_eq!(&encode(&entries)[..4], &[2, 0, 0, 0]);
        assert!(decode(&[1, 0, 0, 0]).is_err());
    }

    #[test]
    fn a_plain_mode_is_its_base_entries() {
        let perms: Vec<_> = base(0o100640).iter().map(|e| (e.tag, e.perm)).collect();
        assert_eq!(perms, [(USER_OBJ, 6), (GROUP_OBJ, 4), (OTHER, 0)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_grant_lets_one_uid_read_until_it_is_dropped() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!("burrow-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memory");
        std::fs::write(&path, b"guest").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let grant = match Grant::read(&path, 1_400_004) {
            Ok(grant) => grant,
            // A filesystem without ACLs, which a restore falls back from.
            Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                std::fs::remove_dir_all(&dir).unwrap();
                return;
            }
            Err(err) => panic!("{err}"),
        };
        let second = Grant::read(&path, 1_400_008).unwrap();
        assert_ne!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(plain_mode(&path).unwrap(), 0o600);
        let entries = decode(&xattr::get(&path, XATTR).unwrap().unwrap()).unwrap();
        let users: Vec<_> = entries
            .iter()
            .filter(|e| e.tag == USER)
            .map(|e| e.id)
            .collect();
        assert_eq!(users, [1_400_004, 1_400_008]);
        drop(grant);
        drop(second);
        assert!(xattr::get(&path, XATTR).unwrap().is_none());
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
