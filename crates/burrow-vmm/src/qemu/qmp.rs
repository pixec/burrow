//! A QMP client: QEMU's JSON control protocol on its monitor socket.
//!
//! One connection is held for the VM's life, since QEMU serves one client at
//! a time on the socket. Commands go one at a time, each answered by a
//! `return` or an `error` carrying its id; the events QEMU sends between
//! answers are skipped, and what the node waits on it polls for instead.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::error::{Error, Result};

/// How long QEMU gets to answer a command. Every command the node sends
/// returns at once: a migration is started by one and followed by polling.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest line QEMU is read for; `query-*` answers stay far below it.
const MAX_LINE: usize = 4 << 20;

pub(crate) struct Qmp {
    conn: tokio::sync::Mutex<Conn>,
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
}

impl Qmp {
    /// Connects to the monitor at `socket`, reads its greeting and leaves
    /// capabilities negotiation, so commands are accepted.
    pub async fn connect(socket: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket).await?;
        let (read, writer) = stream.into_split();
        let mut conn = Conn {
            reader: BufReader::new(read),
            writer,
            next_id: 0,
        };
        let greeting = tokio::time::timeout(COMMAND_TIMEOUT, conn.read_message())
            .await
            .map_err(|_| timeout("the QMP greeting"))??;
        if greeting.get("QMP").is_none() {
            return Err(protocol(format!("expected a QMP greeting, got {greeting}")));
        }
        let qmp = Self {
            conn: tokio::sync::Mutex::new(conn),
        };
        qmp.execute("qmp_capabilities", None).await?;
        Ok(qmp)
    }

    /// Runs `command` with `arguments` and returns what it returned.
    pub async fn execute(&self, command: &str, arguments: Option<Value>) -> Result<Value> {
        self.execute_with_fds(command, arguments, &[]).await
    }

    /// [`Self::execute`], handing QEMU `fds` with the command, as `getfd`
    /// and `add-fd` take them.
    pub async fn execute_with_fds(
        &self,
        command: &str,
        arguments: Option<Value>,
        fds: &[std::os::fd::RawFd],
    ) -> Result<Value> {
        let mut conn = self.conn.lock().await;
        tokio::time::timeout(COMMAND_TIMEOUT, conn.execute(command, arguments, fds))
            .await
            .map_err(|_| timeout(command))?
    }

    /// Runs `command`, ignoring what it returns.
    pub async fn run(&self, command: &str, arguments: Value) -> Result<()> {
        self.execute(command, Some(arguments)).await.map(drop)
    }
}

impl Conn {
    async fn execute(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        fds: &[std::os::fd::RawFd],
    ) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let mut message = json!({ "execute": command, "id": id });
        if let Some(arguments) = arguments {
            message["arguments"] = arguments;
        }
        let mut line = serde_json::to_vec(&message)?;
        line.push(b'\n');
        self.send(&line, fds).await?;
        loop {
            let reply = self.read_message().await?;
            if reply.get("event").is_some() || reply["id"] != id {
                continue;
            }
            if let Some(returned) = reply.get("return") {
                return Ok(returned.clone());
            }
            let error = &reply["error"];
            return Err(Error::Api {
                method: "QMP".into(),
                path: command.to_string(),
                status: 0,
                body: format!(
                    "{}: {}",
                    error["class"].as_str().unwrap_or("Error"),
                    error["desc"].as_str().unwrap_or("no description")
                ),
            });
        }
    }

    #[cfg(target_os = "linux")]
    async fn send(&mut self, line: &[u8], fds: &[std::os::fd::RawFd]) -> Result<()> {
        use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
        use std::os::fd::AsRawFd as _;
        if fds.is_empty() {
            self.writer.write_all(line).await?;
            return Ok(());
        }
        let stream = self.writer.as_ref();
        let sent = loop {
            stream.writable().await?;
            match stream.try_io(tokio::io::Interest::WRITABLE, || {
                sendmsg::<()>(
                    stream.as_raw_fd(),
                    &[std::io::IoSlice::new(line)],
                    &[ControlMessage::ScmRights(fds)],
                    MsgFlags::empty(),
                    None,
                )
                .map_err(std::io::Error::from)
            }) {
                Ok(sent) => break sent,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err.into()),
            }
        };
        self.writer.write_all(&line[sent..]).await?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    async fn send(&mut self, line: &[u8], fds: &[std::os::fd::RawFd]) -> Result<()> {
        if !fds.is_empty() {
            return Err(protocol(
                "descriptors are passed to QEMU on Linux only".into(),
            ));
        }
        self.writer.write_all(line).await?;
        Ok(())
    }

    async fn read_message(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        let read = (&mut self.reader)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "QEMU closed its monitor",
            )));
        }
        Ok(serde_json::from_slice(&line)?)
    }
}

fn timeout(what: &str) -> Error {
    Error::Timeout {
        what: format!("QEMU to answer {what}"),
        timeout_ms: COMMAND_TIMEOUT.as_millis() as u64,
    }
}

fn protocol(body: String) -> Error {
    Error::Api {
        method: "QMP".into(),
        path: String::new(),
        status: 0,
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command's answer is the one carrying its id; events and a stale
    /// answer before it are passed over.
    #[tokio::test]
    async fn an_answer_is_matched_to_its_command_past_events() {
        let dir = std::env::temp_dir().join(format!("burrow-qmp-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let path = dir.join("qmp.sock");
        let _ = tokio::fs::remove_file(&path).await;
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write
                .write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n")
                .await
                .unwrap();
            let negotiate: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(negotiate["execute"], "qmp_capabilities");
            write
                .write_all(b"{\"return\": {}, \"id\": 1}\n")
                .await
                .unwrap();
            let query: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(query["execute"], "query-status");
            write
                .write_all(
                    b"{\"event\": \"STOP\", \"timestamp\": {}}\n{\"return\": {}, \"id\": 1}\n\
                      {\"return\": {\"status\": \"paused\"}, \"id\": 2}\n",
                )
                .await
                .unwrap();
            let bad: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            write
                .write_all(
                    format!(
                        "{{\"error\": {{\"class\": \"GenericError\", \"desc\": \"no\"}}, \"id\": {}}}\n",
                        bad["id"]
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let qmp = Qmp::connect(&path).await.unwrap();
        let status = qmp.execute("query-status", None).await.unwrap();
        assert_eq!(status["status"], "paused");
        let err = qmp.execute("cont", None).await.unwrap_err();
        assert!(err.to_string().contains("GenericError: no"), "{err}");
        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
