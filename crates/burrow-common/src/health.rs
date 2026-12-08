//! Liveness and readiness over plain HTTP, for kubelet and load balancer
//! probes.
//!
//! `/livez` answers 200 whenever the runtime gets to the request at all.
//! `/readyz` answers 200 when every check passes and 503 when one does not,
//! with a line per check and per note. Neither says anything beyond check
//! names, why a check fails and how far a migration has got.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

/// How long a probe has to send its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// One readiness check: its name, and why it fails when it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub failure: Option<String>,
}

impl Check {
    pub fn pass(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            failure: None,
        }
    }

    pub fn fail(name: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            failure: Some(why.into()),
        }
    }

    pub fn is_passing(&self) -> bool {
        self.failure.is_none()
    }
}

/// What `/readyz` answers: the checks, which decide it, and notes, which
/// never do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub checks: Vec<Check>,
    pub notes: Vec<(String, String)>,
}

impl Report {
    pub fn is_ready(&self) -> bool {
        self.checks.iter().all(Check::is_passing)
    }

    /// The plain-text body: `ready` or `not ready`, then `ok <check>`,
    /// `fail <check>: <why>` and `info <note>: <text>` lines.
    pub fn body(&self) -> String {
        let mut out = String::from(match self.is_ready() {
            true => "ready\n",
            false => "not ready\n",
        });
        for check in &self.checks {
            match &check.failure {
                None => out.push_str(&format!("ok {}\n", check.name)),
                Some(why) => out.push_str(&format!("fail {}: {why}\n", check.name)),
            }
        }
        for (name, text) in &self.notes {
            out.push_str(&format!("info {name}: {text}\n"));
        }
        out
    }
}

/// Binds `listen` and answers probes on it until the process ends.
/// `readiness` is asked for a report on every `/readyz`, so whatever it
/// reaches beyond memory it caches.
pub async fn serve<F, Fut>(listen: SocketAddr, readiness: F) -> std::io::Result<()>
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Report> + Send,
{
    let listener = TcpListener::bind(listen).await?;
    tracing::info!(%listen, "health probes listening on /livez and /readyz");
    serve_on(listener, readiness).await
}

pub async fn serve_on<F, Fut>(listener: TcpListener, readiness: F) -> std::io::Result<()>
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Report> + Send,
{
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                tracing::debug!(%err, "could not accept a health probe");
                continue;
            }
        };
        let readiness = readiness.clone();
        tokio::spawn(async move {
            let Ok(Ok(head)) =
                tokio::time::timeout(REQUEST_TIMEOUT, crate::edge::read_head(&mut stream)).await
            else {
                return;
            };
            let (status, body) = match route(&head) {
                Some(Probe::Live) => (200, "ok\n".to_string()),
                Some(Probe::Ready) => {
                    let report = readiness().await;
                    (if report.is_ready() { 200 } else { 503 }, report.body())
                }
                None => (404, "not found\n".to_string()),
            };
            let _ = stream.write_all(response(status, &body).as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Live,
    Ready,
}

fn route(head: &[u8]) -> Option<Probe> {
    let line = String::from_utf8_lossy(head);
    let mut parts = line.lines().next()?.split(' ');
    let method = parts.next()?;
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let path = parts.next()?;
    match path.split('?').next()? {
        "/livez" => Some(Probe::Live),
        "/readyz" => Some(Probe::Ready),
        _ => None,
    }
}

fn response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         content-type: text/plain; charset=utf-8\r\n\
         cache-control: no-store\r\n\
         content-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// How often the gRPC health service's status follows readiness.
const GRPC_FOLLOW: Duration = Duration::from_secs(5);

/// The standard `grpc.health.v1.Health` service, answering for the whole
/// server: serving while `readiness` reports ready, not serving otherwise.
pub fn grpc<F, Fut>(
    readiness: F,
) -> tonic_health::pb::health_server::HealthServer<impl tonic_health::pb::health_server::Health>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Report> + Send,
{
    let (reporter, server) = tonic_health::server::health_reporter();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(GRPC_FOLLOW);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let status = match readiness().await.is_ready() {
                true => tonic_health::ServingStatus::Serving,
                false => tonic_health::ServingStatus::NotServing,
            };
            reporter.set_service_status("", status).await;
        }
    });
    server
}

/// A value refreshed at most once per `ttl`, for checks that reach outside
/// the process.
pub struct Cached<T> {
    ttl: Duration,
    value: tokio::sync::Mutex<Option<(std::time::Instant, T)>>,
}

impl<T: Clone> Cached<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            value: tokio::sync::Mutex::new(None),
        }
    }

    /// The cached value, or `refresh`'s when the last is older than the ttl.
    /// Concurrent callers wait for one refresh.
    pub async fn get<Fut: Future<Output = T>>(&self, refresh: impl FnOnce() -> Fut) -> T {
        let mut value = self.value.lock().await;
        if let Some((at, cached)) = &*value
            && at.elapsed() < self.ttl
        {
            return cached.clone();
        }
        let fresh = refresh().await;
        *value = Some((std::time::Instant::now(), fresh.clone()));
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nhost: probe\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        let status = out.split(' ').nth(1).unwrap().parse().unwrap();
        let body = out.split_once("\r\n\r\n").unwrap().1.to_string();
        (status, body)
    }

    #[tokio::test]
    async fn readyz_answers_503_naming_the_failing_check_and_200_once_it_passes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let left = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(12));
        let counter = std::sync::Arc::clone(&left);
        tokio::spawn(serve_on(listener, move || {
            let left = counter.load(std::sync::atomic::Ordering::Relaxed);
            async move {
                Report {
                    checks: vec![
                        Check::pass("registered"),
                        match left {
                            0 => Check::pass("recovery"),
                            n => Check::fail("recovery", format!("{n} sandboxes left")),
                        },
                    ],
                    notes: vec![("migration reseal".into(), "2 left".into())],
                }
            }
        }));

        assert_eq!(get(addr, "/livez").await, (200, "ok\n".into()));
        let (status, body) = get(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(
            body,
            "not ready\nok registered\nfail recovery: 12 sandboxes left\ninfo migration reseal: 2 left\n"
        );
        left.store(0, std::sync::atomic::Ordering::Relaxed);
        let (status, body) = get(addr, "/readyz?verbose").await;
        assert_eq!(status, 200);
        assert!(body.starts_with("ready\n"), "{body}");
        assert_eq!(get(addr, "/metrics").await.0, 404);
    }

    #[test]
    fn only_gets_of_the_two_paths_are_probes() {
        assert_eq!(route(b"GET /livez HTTP/1.1\r\n\r\n"), Some(Probe::Live));
        assert_eq!(route(b"HEAD /readyz HTTP/1.1\r\n\r\n"), Some(Probe::Ready));
        assert_eq!(route(b"POST /readyz HTTP/1.1\r\n\r\n"), None);
        assert_eq!(route(b"GET /readyz/x HTTP/1.1\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn a_cached_value_is_refreshed_once_its_ttl_passes() {
        let cached = Cached::new(Duration::from_millis(50));
        assert_eq!(cached.get(|| async { 1 }).await, 1);
        assert_eq!(cached.get(|| async { 2 }).await, 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(cached.get(|| async { 3 }).await, 3);
    }
}
