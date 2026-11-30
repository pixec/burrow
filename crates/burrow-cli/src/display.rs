//! `burrow display`: a local port that relays clients to a sandbox's display
//! through its node's Access service. A client speaking RFB directly waits
//! for the server to talk first, so a connection that opens with an HTTP
//! request is a browser: `/` is the H.264 page, `/h264` its WebSocket, and a
//! WebSocket anywhere else is a VNC client such as noVNC.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use burrow_proto::api::v1 as api;
use sha1::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::{BearerAuth, Client};

/// How long a fresh connection may stay silent and still be taken for RFB.
const SNIFF: Duration = Duration::from_millis(300);
/// A grant this close to expiry is replaced before a connection uses it.
const GRANT_MARGIN_MS: i64 = 30_000;
const MAX_HTTP_REQUEST: usize = 16 * 1024;
const MAX_FRAME: u64 = 1 << 20;

pub async fn serve(
    client: Client,
    sandbox: String,
    is_view_only: bool,
    listen: Option<SocketAddr>,
    insecure: bool,
) -> anyhow::Result<()> {
    let op = match is_view_only {
        true => "display:view",
        false => "display:control",
    };
    let mut grants = Grants {
        client,
        sandbox,
        op,
        current: None,
    };
    grants.get().await?;
    let listener = match listen {
        Some(addr) => TcpListener::bind(addr).await?,
        None => first_free().await?,
    };
    let addr = listener.local_addr()?;
    println!("http://{addr}/ in a browser, as H.264");
    println!("vnc://{addr}");
    println!("ws://{addr} for a WebSocket client such as noVNC");
    eprintln!(
        "{} access to {}; Ctrl+C to stop",
        if is_view_only { "view-only" } else { "full" },
        grants.sandbox
    );
    loop {
        let (socket, peer) = listener.accept().await?;
        let grant = match grants.get().await {
            Ok(grant) => grant,
            Err(err) => {
                eprintln!("{peer}: {err}");
                continue;
            }
        };
        tokio::spawn(async move {
            if let Err(err) = relay(socket, grant, insecure).await {
                eprintln!("{peer}: {err}");
            }
        });
    }
}

struct Grants {
    client: Client,
    sandbox: String,
    op: &'static str,
    current: Option<api::AccessGrant>,
}

impl Grants {
    async fn get(&mut self) -> anyhow::Result<api::AccessGrant> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        if let Some(grant) = &self.current
            && grant.expires_at_unix_ms - now > GRANT_MARGIN_MS
        {
            return Ok(grant.clone());
        }
        let grant = self
            .client
            .issue_access(api::IssueAccessRequest {
                sandbox_id: self.sandbox.clone(),
                ops: vec![self.op.to_string()],
                ..Default::default()
            })
            .await?
            .into_inner();
        self.current = Some(grant.clone());
        Ok(grant)
    }
}

async fn first_free() -> anyhow::Result<TcpListener> {
    for port in 5900..6000 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return Ok(listener);
        }
    }
    Ok(TcpListener::bind(("127.0.0.1", 0)).await?)
}

/// What a connection asked for.
enum Wanted {
    Rfb { is_websocket: bool },
    H264,
}

async fn relay(socket: TcpStream, grant: api::AccessGrant, insecure: bool) -> anyhow::Result<()> {
    socket.set_nodelay(true)?;
    let mut peek = [0u8; 4];
    let is_http = matches!(
        tokio::time::timeout(SNIFF, socket.peek(&mut peek)).await,
        Ok(Ok(4)) if &peek == b"GET "
    );
    let (mut reader, mut writer) = socket.into_split();
    let wanted = match is_http {
        false => Wanted::Rfb {
            is_websocket: false,
        },
        true => {
            let request = read_request(&mut reader).await?;
            if request.header("upgrade").is_none() {
                return serve_page(&request, &mut writer).await;
            }
            let wanted = match request.path() == "/h264" {
                true => {
                    let host = request.header("host").unwrap_or_default();
                    if request
                        .header("origin")
                        .is_some_and(|origin| origin != format!("http://{host}"))
                    {
                        writer
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                            .await?;
                        anyhow::bail!("refused an H.264 WebSocket from another origin");
                    }
                    Wanted::H264
                }
                false => Wanted::Rfb { is_websocket: true },
            };
            accept_websocket(&request, &mut writer).await?;
            wanted
        }
    };
    let protocol = match wanted {
        Wanted::H264 => api::DisplayProtocol::H264,
        Wanted::Rfb { .. } => api::DisplayProtocol::Rfb,
    };
    let is_websocket = !matches!(
        wanted,
        Wanted::Rfb {
            is_websocket: false
        }
    );
    let channel = crate::connect(&grant.endpoint, insecure).await?;
    let mut access =
        api::access_client::AccessClient::with_interceptor(channel, BearerAuth(Some(grant.token)));
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tx.send(api::DisplayInput {
        input: Some(api::display_input::Input::Start(api::DisplayStart {
            sandbox_id: grant.sandbox_id,
            protocol: protocol.into(),
        })),
    })
    .await?;
    let mut output = match access.display(ReceiverStream::new(rx)).await {
        Ok(output) => output.into_inner(),
        Err(status) => {
            if is_websocket {
                let reason = status.message().as_bytes();
                let mut close = 4000u16.to_be_bytes().to_vec();
                close.extend_from_slice(&reason[..reason.len().min(120)]);
                let _ = writer.write_all(&ws_frame(0x8, &close)).await;
            }
            return Err(status.into());
        }
    };
    let upstream = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let data = match is_websocket {
                true => match next_frame(&mut reader).await? {
                    Some(data) => data,
                    None => return anyhow::Ok(()),
                },
                false => match reader.read(&mut buf).await? {
                    0 => return Ok(()),
                    n => buf[..n].to_vec(),
                },
            };
            let input = api::DisplayInput {
                input: Some(api::display_input::Input::Data(data)),
            };
            if tx.send(input).await.is_err() {
                return Ok(());
            }
        }
    };
    let downstream = async move {
        while let Some(message) = output.next().await {
            let data = message?.data;
            match is_websocket {
                true => {
                    let head = ws_head(0x2, data.len());
                    writer
                        .write_all_buf(&mut bytes::Buf::chain(&head[..], &data[..]))
                        .await?
                }
                false => writer.write_all(&data).await?,
            }
        }
        anyhow::Ok(())
    };
    tokio::select! {
        result = upstream => result,
        result = downstream => result,
    }
}

/// The page that plays the H.264 stream.
const PAGE: &str = include_str!("display.html");

struct HttpRequest(String);

impl HttpRequest {
    fn path(&self) -> &str {
        let target = self.0.split(' ').nth(1).unwrap_or("/");
        target.split('?').next().unwrap_or(target)
    }

    fn header(&self, name: &str) -> Option<String> {
        self.0.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }
}

async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<HttpRequest> {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        if request.len() > MAX_HTTP_REQUEST || reader.read(&mut byte).await? == 0 {
            anyhow::bail!("not an HTTP request");
        }
        request.push(byte[0]);
    }
    Ok(HttpRequest(String::from_utf8_lossy(&request).into_owned()))
}

async fn serve_page<W: AsyncWrite + Unpin>(
    request: &HttpRequest,
    writer: &mut W,
) -> anyhow::Result<()> {
    let response = match request.path() {
        "/" | "/index.html" => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n{PAGE}",
            PAGE.len()
        ),
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    };
    writer.write_all(response.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn accept_websocket<W: AsyncWrite + Unpin>(
    request: &HttpRequest,
    writer: &mut W,
) -> anyhow::Result<()> {
    let key = request
        .header("sec-websocket-key")
        .ok_or_else(|| anyhow::anyhow!("a WebSocket request without Sec-WebSocket-Key"))?;
    let accept = base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ));
    let protocol = request
        .header("sec-websocket-protocol")
        .filter(|offered| offered.split(',').any(|p| p.trim() == "binary"))
        .map(|_| "Sec-WebSocket-Protocol: binary\r\n")
        .unwrap_or_default();
    writer
        .write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n{protocol}\r\n"
            )
            .as_bytes(),
        )
        .await?;
    Ok(())
}

/// A WebSocket client's next data payload, or None once it closes.
async fn next_frame<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<Option<Vec<u8>>> {
    loop {
        let mut head = [0u8; 2];
        if reader.read_exact(&mut head).await.is_err() {
            return Ok(None);
        }
        let opcode = head[0] & 0x0f;
        let len = match head[1] & 0x7f {
            126 => u64::from(reader.read_u16().await?),
            127 => reader.read_u64().await?,
            n => u64::from(n),
        };
        if len > MAX_FRAME {
            anyhow::bail!("a WebSocket frame of {len} bytes");
        }
        let mut mask = [0u8; 4];
        if head[1] & 0x80 != 0 {
            reader.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload).await?;
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        match opcode {
            0x0..=0x2 => return Ok(Some(payload)),
            0x8 => return Ok(None),
            _ => continue,
        }
    }
}

fn ws_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut out = ws_head(opcode, data.len());
    out.extend_from_slice(data);
    out
}

/// A WebSocket frame's header, for `len` bytes of payload.
fn ws_head(opcode: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(0x80 | opcode);
    match len {
        n if n < 126 => out.push(n as u8),
        n if n <= 0xffff => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_websocket_handshake_and_masked_frame_unwrap() {
        let request = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
        let mask = [1u8, 2, 3, 4];
        let mut input = request.to_vec();
        input.extend_from_slice(&[0x82, 0x83]);
        input.extend_from_slice(&mask);
        input.extend(b"RFB".iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        input.extend_from_slice(&[0x88, 0x80, 0, 0, 0, 0]);
        let mut reader = &input[..];
        let mut written = Vec::new();
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.path(), "/");
        accept_websocket(&request, &mut written).await.unwrap();
        let response = String::from_utf8(written).unwrap();
        assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(response.contains("Sec-WebSocket-Protocol: binary\r\n"));
        assert_eq!(
            next_frame(&mut reader).await.unwrap().as_deref(),
            Some(&b"RFB"[..])
        );
        assert_eq!(next_frame(&mut reader).await.unwrap(), None);
        assert_eq!(ws_frame(2, b"hi"), [0x82, 2, b'h', b'i']);
    }
}
