//! Log, metric and trace initialisation, shared by both daemons.
//!
//! Logs always go to stdout. Each signal is also exported over OTLP once an
//! endpoint is configured for it: a host with nowhere to send telemetry should
//! not pay to build it. Every exporter drains a bounded queue on a thread of
//! its own, so a collector that is slow or down costs dropped records, counted
//! in `otel.sdk.processor.log.processed{error.type="queue_full"}`, and never
//! stalls the daemon talking to it.
//!
//! An `Exec` runs across client, orchestrator, node and guest agent, so "which
//! hop was slow" is not answerable from any one process's logs.

use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tonic::metadata::{AsciiMetadataKey, AsciiMetadataValue, MetadataMap};
use tracing_subscriber::layer::{Layered, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

/// How long one export may take before it is abandoned.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long each signal gets to flush what is queued on shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Protocol {
    /// OTLP over gRPC.
    Grpc,
    /// OTLP as protobuf over HTTP.
    #[default]
    #[value(alias = "http/protobuf")]
    Http,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat {
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// A header sent with every export. Its value is often a credential, so it
/// never reaches a log.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    name: AsciiMetadataKey,
    value: AsciiMetadataValue,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}=<redacted>", self.name)
    }
}

impl std::str::FromStr for Header {
    type Err = String;

    fn from_str(header: &str) -> Result<Self, String> {
        let (name, value) = header
            .split_once('=')
            .ok_or("a header is written KEY=VALUE")?;
        Ok(Self {
            name: name
                .trim()
                .parse()
                .map_err(|_| format!("{:?} is not a header name", name.trim()))?,
            value: value
                .trim()
                .parse()
                .map_err(|_| format!("the value of {} is not a header value", name.trim()))?,
        })
    }
}

/// Where and how the daemon's logs, metrics and traces go.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct TelemetryArgs {
    /// OTLP endpoint for logs, metrics and traces. Over HTTP the signal's
    /// path is appended, so `http://collector:4318` receives logs at
    /// `/v1/logs`; over gRPC it is dialled as given, e.g.
    /// `http://collector:4317`. Unset, only signals with an endpoint of their
    /// own are exported.
    #[arg(long, env = "OTEL_EXPORTER_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,
    /// Where logs are exported, used as given, e.g.
    /// `http://victorialogs:9428/insert/opentelemetry/v1/logs`.
    #[arg(long, env = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")]
    pub otlp_logs_endpoint: Option<String>,
    /// Where metrics are exported, used as given, e.g.
    /// `http://victoriametrics:8428/opentelemetry/v1/metrics`.
    #[arg(long, env = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")]
    pub otlp_metrics_endpoint: Option<String>,
    /// Where traces are exported, used as given, e.g.
    /// `http://victoriatraces:10428/insert/opentelemetry/v1/traces`.
    #[arg(long, env = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")]
    pub otlp_traces_endpoint: Option<String>,
    /// How every signal is exported.
    #[arg(long, value_enum, default_value_t, env = "OTEL_EXPORTER_OTLP_PROTOCOL")]
    pub otlp_protocol: Protocol,
    /// A header sent with every export, as `KEY=VALUE`; repeatable. Those in
    /// OTEL_EXPORTER_OTLP_HEADERS are sent too.
    #[arg(long = "otlp-header", value_name = "KEY=VALUE")]
    pub otlp_headers: Vec<Header>,
    /// How log lines are written to stdout.
    #[arg(long, value_enum, default_value_t, env = "BURROW_LOG_FORMAT")]
    pub log_format: LogFormat,
}

#[derive(Clone, Copy, Debug)]
enum Signal {
    Logs,
    Metrics,
    Traces,
}

impl Signal {
    fn name(self) -> &'static str {
        match self {
            Signal::Logs => "logs",
            Signal::Metrics => "metrics",
            Signal::Traces => "traces",
        }
    }
}

impl TelemetryArgs {
    fn endpoint(&self, signal: Signal) -> Option<String> {
        let own = match signal {
            Signal::Logs => &self.otlp_logs_endpoint,
            Signal::Metrics => &self.otlp_metrics_endpoint,
            Signal::Traces => &self.otlp_traces_endpoint,
        };
        if let Some(own) = own.as_deref().filter(|e| !e.is_empty()) {
            return Some(own.to_string());
        }
        let base = self.otlp_endpoint.as_deref().filter(|e| !e.is_empty())?;
        Some(match self.otlp_protocol {
            Protocol::Grpc => base.to_string(),
            Protocol::Http => format!("{}/v1/{}", base.trim_end_matches('/'), signal.name()),
        })
    }
}

/// The async reqwest client, its requests spawned onto the daemon's runtime.
///
/// Exports run on the SDK's own threads, which have no reactor to drive a
/// socket on; a blocking client would bring a second runtime of its own.
#[derive(Clone, Debug)]
struct RuntimeClient {
    client: reqwest::Client,
    runtime: tokio::runtime::Handle,
}

#[tonic::async_trait]
impl opentelemetry_http::HttpClient for RuntimeClient {
    async fn send_bytes(
        &self,
        request: opentelemetry_http::Request<opentelemetry_http::Bytes>,
    ) -> Result<
        opentelemetry_http::Response<opentelemetry_http::Bytes>,
        opentelemetry_http::HttpError,
    > {
        let client = self.client.clone();
        self.runtime
            .spawn(async move { client.send_bytes(request).await })
            .await?
    }
}

struct Transport<'a> {
    protocol: Protocol,
    headers: &'a [Header],
}

impl Transport<'_> {
    fn metadata(&self) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        for header in self.headers {
            metadata.insert(header.name.clone(), header.value.clone());
        }
        metadata
    }

    fn headers(&self) -> std::collections::HashMap<String, String> {
        self.headers
            .iter()
            .filter_map(|header| {
                Some((
                    header.name.to_string(),
                    header.value.to_str().ok()?.to_string(),
                ))
            })
            .collect()
    }

    fn http_client(&self, endpoint: &str) -> Result<RuntimeClient, BoxError> {
        // reqwest takes its TLS provider from the process default.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut client = reqwest::Client::builder().timeout(EXPORT_TIMEOUT);
        // A plaintext endpoint needs no roots, and a host without any would
        // otherwise refuse to build the client.
        if endpoint.starts_with("http://") {
            client = client.tls_certs_only([]);
        }
        Ok(RuntimeClient {
            client: client.build()?,
            runtime: tokio::runtime::Handle::try_current()?,
        })
    }
}

macro_rules! exporter {
    ($kind:ident, $transport:expr, $endpoint:expr) => {
        match $transport.protocol {
            Protocol::Grpc => opentelemetry_otlp::$kind::builder()
                .with_tonic()
                .with_endpoint($endpoint)
                .with_timeout(EXPORT_TIMEOUT)
                .with_metadata($transport.metadata())
                .build()?,
            Protocol::Http => opentelemetry_otlp::$kind::builder()
                .with_http()
                .with_endpoint($endpoint)
                .with_timeout(EXPORT_TIMEOUT)
                .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
                .with_headers($transport.headers())
                .with_http_client($transport.http_client($endpoint)?)
                .build()?,
        }
    };
}

fn meter_provider(
    transport: &Transport,
    endpoint: &str,
    resource: Resource,
    interval: Duration,
) -> Result<SdkMeterProvider, BoxError> {
    let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(exporter!(
        MetricExporter,
        transport,
        endpoint
    ))
    .with_interval(interval)
    .build();
    Ok(SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(resource)
        .build())
}

fn logger_provider(
    transport: &Transport,
    endpoint: &str,
    resource: Resource,
) -> Result<SdkLoggerProvider, BoxError> {
    Ok(SdkLoggerProvider::builder()
        .with_batch_exporter(exporter!(LogExporter, transport, endpoint))
        .with_resource(resource)
        .build())
}

fn tracer_provider(
    transport: &Transport,
    endpoint: &str,
    resource: Resource,
) -> Result<SdkTracerProvider, BoxError> {
    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter!(SpanExporter, transport, endpoint))
        .with_resource(resource)
        .build())
}

fn resource(service_name: &'static str, instance_id: Option<&str>) -> Resource {
    let host = sysinfo::System::host_name().ok();
    let instance = instance_id
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .or_else(|| host.clone());
    let mut attributes = vec![
        KeyValue::new("service.name", service_name),
        KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
    ];
    attributes.extend(host.map(|host| KeyValue::new("host.name", host)));
    attributes.extend(instance.map(|id| KeyValue::new("service.instance.id", id)));
    Resource::builder_empty()
        .with_attributes(attributes)
        .build()
}

/// Events from the export path itself. Exporting them would feed every failed
/// export back into the queue it failed to drain.
fn is_export_path(target: &str) -> bool {
    [
        "opentelemetry",
        "hyper",
        "h2",
        "tonic",
        "tower",
        "reqwest",
        "rustls",
    ]
    .iter()
    .any(|prefix| target.starts_with(prefix))
}

/// Keeps the exporters alive and flushes them on shutdown.
///
/// Batched records live in memory until an exporter ships them, so dropping
/// this without shutting down loses the last batch.
pub struct Telemetry {
    logs: Option<SdkLoggerProvider>,
    traces: Option<SdkTracerProvider>,
    meters: Option<SdkMeterProvider>,
}

impl Telemetry {
    /// Flushes what is still queued, a few seconds for each signal. On the
    /// blocking pool, since HTTP exports run on this runtime and it has to keep
    /// turning while they finish.
    pub async fn shutdown(self) {
        let _ = tokio::task::spawn_blocking(move || self.flush()).await;
    }

    fn flush(self) {
        if let Some(traces) = self.traces
            && let Err(err) = traces.shutdown_with_timeout(SHUTDOWN_TIMEOUT)
        {
            tracing::warn!(%err, "otlp trace exporter did not flush cleanly");
        }
        if let Some(logs) = self.logs
            && let Err(err) = logs.shutdown_with_timeout(SHUTDOWN_TIMEOUT)
        {
            tracing::warn!(%err, "otlp log exporter did not flush cleanly");
        }
        // Last, so its final export carries the other signals' drop counts.
        if let Some(meters) = self.meters
            && let Err(err) = meters.shutdown_with_timeout(SHUTDOWN_TIMEOUT)
        {
            tracing::warn!(%err, "otlp metric exporter did not flush cleanly");
        }
    }
}

/// Installs the global subscriber and whichever exporters `args` configures.
///
/// `instance_id` names this process among others of its service; without one
/// the host name does. Metrics recorded through the global meter are read
/// every `metrics_interval`.
pub fn init(
    service_name: &'static str,
    instance_id: Option<&str>,
    args: &TelemetryArgs,
    metrics_interval: Duration,
) -> Telemetry {
    let resource = resource(service_name, instance_id);
    let transport = Transport {
        protocol: args.otlp_protocol,
        headers: &args.otlp_headers,
    };
    let mut exporting = Vec::new();
    let mut failed = Vec::new();
    let mut enable = |signal: Signal, build: &mut dyn FnMut(&str) -> Result<(), BoxError>| {
        let Some(endpoint) = args.endpoint(signal) else {
            return;
        };
        match build(&endpoint) {
            Ok(()) => exporting.push((signal, endpoint)),
            Err(err) => failed.push((signal, endpoint, err)),
        }
    };

    // First, because the log and span processors register their drop counters
    // on the global meter as they are built.
    let mut meters = None;
    enable(Signal::Metrics, &mut |endpoint| {
        let provider = meter_provider(&transport, endpoint, resource.clone(), metrics_interval)?;
        opentelemetry::global::set_meter_provider(provider.clone());
        meters = Some(provider);
        Ok(())
    });
    let mut logs = None;
    enable(Signal::Logs, &mut |endpoint| {
        logs = Some(logger_provider(&transport, endpoint, resource.clone())?);
        Ok(())
    });
    let mut traces = None;
    enable(Signal::Traces, &mut |endpoint| {
        traces = Some(tracer_provider(&transport, endpoint, resource.clone())?);
        Ok(())
    });

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let mut layers: Vec<Box<dyn Layer<Layered<EnvFilter, Registry>> + Send + Sync>> =
        vec![match args.log_format {
            LogFormat::Text => tracing_subscriber::fmt::layer().boxed(),
            LogFormat::Json => tracing_subscriber::fmt::layer()
                .json()
                .flatten_event(true)
                .boxed(),
        }];
    if let Some(provider) = &logs {
        layers.push(
            OpenTelemetryTracingBridge::new(provider)
                .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                    !is_export_path(metadata.target())
                }))
                .boxed(),
        );
    }
    if let Some(provider) = &traces {
        // Both ends must agree on the header format before either can join a
        // trace the other started.
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        layers.push(
            tracing_opentelemetry::layer()
                .with_tracer(provider.tracer(service_name))
                .boxed(),
        );
    }
    tracing_subscriber::registry()
        .with(filter)
        .with(layers)
        .init();

    for (signal, endpoint) in exporting {
        tracing::info!(
            signal = signal.name(),
            endpoint,
            protocol = ?args.otlp_protocol,
            headers = args.otlp_headers.len(),
            "exporting over otlp"
        );
    }
    // Deliberately not fatal. A collector that cannot be reached is an
    // observability problem; refusing to run sandboxes over it would turn it
    // into an availability one.
    for (signal, endpoint, err) in failed {
        tracing::error!(
            signal = signal.name(),
            endpoint,
            %err,
            "otlp exporter unavailable; this signal is not being exported"
        );
    }

    Telemetry {
        logs,
        traces,
        meters,
    }
}

/// W3C trace-context propagation across the orchestrator-to-node hop.
///
/// Without it every process starts a fresh trace, so no span on the node is
/// linked to the request that caused it.
pub mod propagation {
    use opentelemetry::propagation::{Extractor, Injector};
    use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
    use tracing_opentelemetry::OpenTelemetrySpanExt;

    struct MetadataInjector<'a>(&'a mut MetadataMap);

    impl Injector for MetadataInjector<'_> {
        fn set(&mut self, key: &str, value: String) {
            // A header that will not parse is dropped rather than escalated:
            // an unpropagated trace is a gap in a graph, not a failed request.
            if let (Ok(key), Ok(value)) = (
                MetadataKey::from_bytes(key.as_bytes()),
                MetadataValue::try_from(value.as_str()),
            ) {
                self.0.insert(key, value);
            }
        }
    }

    struct MetadataExtractor<'a>(&'a MetadataMap);

    impl Extractor for MetadataExtractor<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.0.get(key).and_then(|value| value.to_str().ok())
        }

        fn keys(&self) -> Vec<&str> {
            self.0
                .keys()
                .filter_map(|key| match key {
                    tonic::metadata::KeyRef::Ascii(key) => Some(key.as_str()),
                    tonic::metadata::KeyRef::Binary(_) => None,
                })
                .collect()
        }
    }

    /// Writes the calling span's trace context into an outgoing request.
    pub fn inject(metadata: &mut MetadataMap) {
        let context = tracing::Span::current().context();
        opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&context, &mut MetadataInjector(metadata));
        });
    }

    /// A span joined to an incoming request's trace, to parent the handler's
    /// own span.
    ///
    /// A span's parent can only be set before it is first entered, so a
    /// handler cannot adopt one from inside its span. A request without trace
    /// context simply starts its own trace, which is what a direct call to a
    /// node should do.
    pub fn remote(metadata: &MetadataMap) -> tracing::Span {
        let parent = opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.extract(&MetadataExtractor(metadata))
        });
        let span = tracing::info_span!("remote");
        let _ = span.set_parent(parent);
        span
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(protocol: Protocol) -> TelemetryArgs {
        TelemetryArgs {
            otlp_protocol: protocol,
            ..TelemetryArgs::default()
        }
    }

    #[test]
    fn over_http_the_base_endpoint_gains_the_signal_path() {
        let mut args = args(Protocol::Http);
        args.otlp_endpoint = Some("http://collector:4318/".into());
        assert_eq!(
            args.endpoint(Signal::Logs).as_deref(),
            Some("http://collector:4318/v1/logs")
        );
        assert_eq!(
            args.endpoint(Signal::Traces).as_deref(),
            Some("http://collector:4318/v1/traces")
        );
    }

    #[test]
    fn over_grpc_the_base_endpoint_is_dialled_as_given() {
        let mut args = args(Protocol::Grpc);
        args.otlp_endpoint = Some("http://collector:4317".into());
        assert_eq!(
            args.endpoint(Signal::Metrics).as_deref(),
            Some("http://collector:4317")
        );
    }

    #[test]
    fn a_signal_endpoint_overrides_the_base_and_is_used_as_given() {
        let mut args = args(Protocol::Http);
        args.otlp_endpoint = Some("http://collector:4318".into());
        args.otlp_logs_endpoint = Some("http://vl:9428/insert/opentelemetry/v1/logs".into());
        assert_eq!(
            args.endpoint(Signal::Logs).as_deref(),
            Some("http://vl:9428/insert/opentelemetry/v1/logs")
        );
        assert_eq!(
            args.endpoint(Signal::Metrics).as_deref(),
            Some("http://collector:4318/v1/metrics")
        );
    }

    #[test]
    fn a_signal_without_any_endpoint_is_not_exported() {
        let mut args = args(Protocol::Http);
        args.otlp_traces_endpoint = Some("http://vt:10428/insert/opentelemetry/v1/traces".into());
        assert_eq!(args.endpoint(Signal::Logs), None);
        args.otlp_endpoint = Some(String::new());
        assert_eq!(args.endpoint(Signal::Metrics), None);
    }

    #[test]
    fn headers_parse_and_keep_their_values_out_of_debug() {
        let header: Header = "AccountID=12".parse().unwrap();
        assert_eq!(format!("{header:?}"), "accountid=<redacted>");
        let header: Header = "Authorization=Bearer s3cret".parse().unwrap();
        assert!(!format!("{header:?}").contains("s3cret"));
        assert!("no-equals".parse::<Header>().is_err());
        assert!("bad name=1".parse::<Header>().is_err());
    }
}
