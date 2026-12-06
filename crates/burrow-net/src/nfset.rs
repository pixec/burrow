//! Adds elements to nftables sets with one netlink batch, the request
//! `nft add element` makes, without starting a process.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io;

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_DATA_VALUE: u16 = 1;
const NLA_F_NESTED: u16 = 0x8000;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_HDRLEN: usize = 16;
#[cfg(target_os = "linux")]
const NLMSG_ERROR: u16 = 2;

/// The family of the table a set is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Inet = 1,
    Ip = 2,
    Ip6 = 10,
}

/// One element for one set: its key as nftables lays it out, each field of
/// a concatenation in network order and padded to four bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub family: Family,
    pub table: &'static str,
    pub set: &'static str,
    pub key: Vec<u8>,
}

/// The batch adding `elements`, each its own message, numbered from `seq`.
fn batch(elements: &[Element], seq: u32) -> Vec<u8> {
    let mut out = message(
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        seq,
        0,
        NFNL_SUBSYS_NFTABLES,
        &[],
    );
    for (index, element) in elements.iter().enumerate() {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NFTA_SET_ELEM_LIST_TABLE, &cstr(element.table));
        put_attr(&mut attrs, NFTA_SET_ELEM_LIST_SET, &cstr(element.set));
        let mut value = Vec::new();
        put_attr(&mut value, NFTA_DATA_VALUE, &element.key);
        let mut key = Vec::new();
        put_attr(&mut key, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &value);
        let mut item = Vec::new();
        put_attr(&mut item, NFTA_LIST_ELEM | NLA_F_NESTED, &key);
        put_attr(
            &mut attrs,
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &item,
        );
        out.extend(message(
            NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq + 1 + index as u32,
            element.family as u8,
            0,
            &attrs,
        ));
    }
    out.extend(message(
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        seq + 1 + elements.len() as u32,
        0,
        NFNL_SUBSYS_NFTABLES,
        &[],
    ));
    out
}

fn message(kind: u16, flags: u16, seq: u32, family: u8, res_id: u16, attrs: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + 4 + attrs.len();
    let mut msg = Vec::with_capacity(len);
    msg.extend_from_slice(&(len as u32).to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&[family, 0]);
    msg.extend_from_slice(&res_id.to_be_bytes());
    msg.extend_from_slice(attrs);
    msg
}

fn cstr(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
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

/// Adds every one of `elements` or, the batch being one transaction, none.
#[cfg(target_os = "linux")]
pub async fn add(elements: &[Element]) -> io::Result<()> {
    use netlink_sys::protocols::NETLINK_NETFILTER;
    use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket};

    const SEQ: u32 = 1;
    let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
    socket.send(&batch(elements, SEQ)).await?;
    let mut waiting: std::collections::HashSet<u32> =
        (SEQ + 1..=SEQ + elements.len() as u32).collect();
    let mut failed = None;
    let answered = async {
        while !waiting.is_empty() {
            let (reply, _) = socket.recv_from_full().await?;
            for (seq, errno) in acks(&reply)? {
                if waiting.remove(&seq) && errno != 0 && failed.is_none() {
                    failed = Some(io::Error::from_raw_os_error(-errno));
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), answered)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    match failed {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn add(_elements: &[Element]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The sequence number and errno of each acknowledgement in a datagram.
#[cfg(target_os = "linux")]
fn acks(mut buf: &[u8]) -> io::Result<Vec<(u32, i32)>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "malformed netlink reply");
    let mut acks = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len < NLMSG_HDRLEN || len > buf.len() {
            return Err(invalid());
        }
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if kind == NLMSG_ERROR {
            let body = buf.get(NLMSG_HDRLEN..len).ok_or_else(invalid)?;
            let errno = i32::from_ne_bytes(body.get(..4).ok_or_else(invalid)?.try_into().unwrap());
            let request = body.get(4..4 + NLMSG_HDRLEN).ok_or_else(invalid)?;
            let seq = u32::from_ne_bytes(request[8..12].try_into().unwrap());
            acks.push((seq, errno));
        }
        buf = &buf[align(len).min(buf.len())..];
    }
    Ok(acks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(mut buf: &[u8]) -> Vec<(u16, u16, u32, Vec<u8>)> {
        let mut out = Vec::new();
        while buf.len() >= NLMSG_HDRLEN {
            let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes([buf[4], buf[5]]);
            let flags = u16::from_ne_bytes([buf[6], buf[7]]);
            let seq = u32::from_ne_bytes(buf[8..12].try_into().unwrap());
            out.push((kind, flags, seq, buf[NLMSG_HDRLEN..len].to_vec()));
            buf = &buf[align(len)..];
        }
        out
    }

    #[test]
    fn a_batch_wraps_one_message_per_element() {
        let elements = [
            Element {
                family: Family::Inet,
                table: "burrow",
                set: "open4",
                key: vec![10, 99, 0, 6],
            },
            Element {
                family: Family::Ip,
                table: "burrow_nat",
                set: "redirect4",
                key: vec![10, 99, 0, 6],
            },
        ];
        let sent = messages(&batch(&elements, 7));
        let kinds: Vec<_> = sent.iter().map(|(kind, _, seq, _)| (*kind, *seq)).collect();
        let element = NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWSETELEM;
        assert_eq!(
            kinds,
            [
                (NFNL_MSG_BATCH_BEGIN, 7),
                (element, 8),
                (element, 9),
                (NFNL_MSG_BATCH_END, 10)
            ]
        );
        assert_eq!(&sent[0].3[2..4], &NFNL_SUBSYS_NFTABLES.to_be_bytes());
        assert_eq!(sent[1].1, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK);
        assert_eq!(sent[1].3[0], Family::Inet as u8);
        assert_eq!(sent[2].3[0], Family::Ip as u8);
        let body = &sent[1].3[4..];
        let mut want = Vec::new();
        put_attr(&mut want, NFTA_SET_ELEM_LIST_TABLE, b"burrow\0");
        put_attr(&mut want, NFTA_SET_ELEM_LIST_SET, b"open4\0");
        let mut value = Vec::new();
        put_attr(&mut value, NFTA_DATA_VALUE, &[10, 99, 0, 6]);
        let mut key = Vec::new();
        put_attr(&mut key, NFTA_SET_ELEM_KEY | NLA_F_NESTED, &value);
        let mut item = Vec::new();
        put_attr(&mut item, NFTA_LIST_ELEM | NLA_F_NESTED, &key);
        put_attr(&mut want, NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED, &item);
        assert_eq!(body, want);
    }
}
