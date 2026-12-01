//! Reads an nftables table's named counters with one netlink dump, the
//! request `nft list counters` makes, without starting a process.

use std::io;

use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWOBJ: u16 = 18;
const NFT_MSG_GETOBJ: u16 = 19;
const NFPROTO_INET: u8 = 1;
const NFT_OBJECT_COUNTER: u32 = 1;
const NFTA_OBJ_TABLE: u16 = 1;
const NFTA_OBJ_NAME: u16 = 2;
const NFTA_OBJ_TYPE: u16 = 3;
const NFTA_OBJ_DATA: u16 = 4;
const NFTA_COUNTER_BYTES: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
/// A dump the ruleset changed under is read again, as nft does.
const ATTEMPTS: usize = 3;

/// Each counter in the inet table `table`, by name, with its bytes.
pub async fn counters(table: &str) -> io::Result<Vec<(String, u64)>> {
    let mut attempt = 1;
    loop {
        match dump(table).await {
            Err(err) if err.kind() == io::ErrorKind::Interrupted && attempt < ATTEMPTS => {
                attempt += 1;
            }
            read => return read,
        }
    }
}

async fn dump(table: &str) -> io::Result<Vec<(String, u64)>> {
    let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
    socket.send(&request(table)).await?;
    let mut counters = Vec::new();
    loop {
        let (reply, _) = socket.recv_from_full().await?;
        if read_reply(&reply, &mut counters)? {
            return Ok(counters);
        }
    }
}

fn request(table: &str) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDRLEN];
    msg.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
    let mut name = table.as_bytes().to_vec();
    name.push(0);
    put_attr(&mut msg, NFTA_OBJ_TABLE, &name);
    put_attr(&mut msg, NFTA_OBJ_TYPE, &NFT_OBJECT_COUNTER.to_be_bytes());
    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    msg[4..6].copy_from_slice(&(NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_GETOBJ).to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg
}

fn put_attr(msg: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    msg.extend_from_slice(&(len as u16).to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(value);
    msg.resize(msg.len() + (align(len) - len), 0);
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed nftables netlink reply",
    )
}

/// Adds the counters in one datagram to `counters`; true once the dump is
/// done.
fn read_reply(mut buf: &[u8], counters: &mut Vec<(String, u64)>) -> io::Result<bool> {
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len < NLMSG_HDRLEN || len > buf.len() {
            return Err(invalid());
        }
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        let flags = u16::from_ne_bytes([buf[6], buf[7]]);
        let body = &buf[NLMSG_HDRLEN..len];
        if flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let errno =
                    i32::from_ne_bytes(body.get(..4).ok_or_else(invalid)?.try_into().unwrap());
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            _ if kind == NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWOBJ => {
                counters.extend(counter(body.get(NFGENMSG_LEN..).ok_or_else(invalid)?));
            }
            _ => {}
        }
        buf = &buf[align(len).min(buf.len())..];
    }
    Ok(false)
}

fn counter(attrs_of_obj: &[u8]) -> Option<(String, u64)> {
    let mut name = None;
    let mut bytes = None;
    for (kind, value) in attrs(attrs_of_obj) {
        match kind {
            NFTA_OBJ_NAME => {
                let value = value.strip_suffix(&[0]).unwrap_or(value);
                name = Some(String::from_utf8(value.to_vec()).ok()?);
            }
            NFTA_OBJ_DATA => {
                bytes = attrs(value)
                    .find(|(kind, _)| *kind == NFTA_COUNTER_BYTES)
                    .and_then(|(_, value)| Some(u64::from_be_bytes(value.try_into().ok()?)));
            }
            _ => {}
        }
    }
    Some((name?, bytes?))
}

fn attrs(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if len < 4 || len > buf.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        let value = &buf[4..len];
        buf = &buf[align(len).min(buf.len())..];
        Some((kind, value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(name: &str, bytes: u64) -> Vec<u8> {
        let mut msg = vec![0u8; NLMSG_HDRLEN];
        msg.extend_from_slice(&[NFPROTO_INET, 0, 0, 0]);
        put_attr(&mut msg, NFTA_OBJ_TABLE, b"t\0");
        put_attr(&mut msg, NFTA_OBJ_NAME, format!("{name}\0").as_bytes());
        put_attr(&mut msg, NFTA_OBJ_TYPE, &NFT_OBJECT_COUNTER.to_be_bytes());
        let mut data = Vec::new();
        put_attr(&mut data, NFTA_COUNTER_BYTES, &bytes.to_be_bytes());
        put_attr(&mut data, 2, &7u64.to_be_bytes());
        put_attr(&mut msg, NFTA_OBJ_DATA | 0x8000, &data);
        header(msg, NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWOBJ, 0x2)
    }

    fn header(mut msg: Vec<u8>, kind: u16, flags: u16) -> Vec<u8> {
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&kind.to_ne_bytes());
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());
        msg
    }

    #[test]
    fn a_dump_is_read_to_its_end() {
        let mut reply = object("rx_10_99_0_6", 1 << 40);
        reply.extend(object("tx_10_99_0_6", 780));
        let mut counters = Vec::new();
        assert!(!read_reply(&reply, &mut counters).unwrap());
        let done = header(vec![0u8; NLMSG_HDRLEN + 4], NLMSG_DONE, 0x2);
        assert!(read_reply(&done, &mut counters).unwrap());
        assert_eq!(
            counters,
            [
                ("rx_10_99_0_6".into(), 1 << 40),
                ("tx_10_99_0_6".into(), 780)
            ]
        );
    }

    #[test]
    fn an_interrupted_dump_and_an_error_are_reported() {
        let interrupted = header(
            object("rx_1_2_3_4", 1),
            NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWOBJ,
            NLM_F_DUMP_INTR,
        );
        let err = read_reply(&interrupted, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        let mut error = vec![0u8; NLMSG_HDRLEN];
        error.extend_from_slice(&(-libc::EPERM).to_ne_bytes());
        error.extend_from_slice(&[0u8; NLMSG_HDRLEN]);
        let err = read_reply(&header(error, NLMSG_ERROR, 0), &mut Vec::new()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn the_request_names_the_table_and_the_counter_type() {
        let msg = request("burrow_meter");
        assert_eq!(
            u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize,
            msg.len()
        );
        let attrs: Vec<_> = attrs(&msg[NLMSG_HDRLEN + NFGENMSG_LEN..]).collect();
        assert_eq!(
            attrs,
            [
                (NFTA_OBJ_TABLE, &b"burrow_meter\0"[..]),
                (NFTA_OBJ_TYPE, &NFT_OBJECT_COUNTER.to_be_bytes()[..])
            ]
        );
    }
}
