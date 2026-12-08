use http::{HeaderMap, Request};
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::{FutureExt as _, WithContext};
use std::task::{Context, Poll};
use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
use tower::{Layer, Service};
use tracing_opentelemetry::OpenTelemetrySpanExt;

struct MetadataInjector<'a>(&'a mut MetadataMap);

impl Injector for MetadataInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        // A header that will not parse is dropped: an unpropagated trace is a
        // gap in a graph, not a failed request.
        if let (Ok(key), Ok(value)) = (
            MetadataKey::from_bytes(key.as_bytes()),
            MetadataValue::try_from(value.as_str()),
        ) {
            self.0.insert(key, value);
        }
    }
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|key| key.as_str()).collect()
    }
}

/// Registers the W3C trace-context header format both ends read and write.
pub(super) fn install() {
    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );
}

/// Writes the calling span's trace context into an outgoing request.
pub fn inject(metadata: &mut MetadataMap) {
    let context = tracing::Span::current().context();
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&context, &mut MetadataInjector(metadata));
    });
}

/// Makes a request's trace context current for the whole call, so every span
/// created inside it, `#[tracing::instrument]` spans included, joins the
/// caller's trace. A request without one starts its own trace.
#[derive(Clone, Copy, Default)]
pub struct TraceContextLayer;

impl<S> Layer<S> for TraceContextLayer {
    type Service = TraceContextService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TraceContextService { inner }
    }
}

#[derive(Clone)]
pub struct TraceContextService<S> {
    inner: S,
}

impl<S, B> Service<Request<B>> for TraceContextService<S>
where
    S: Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = WithContext<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let context = opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.extract(&HeaderExtractor(request.headers()))
        });
        self.inner.call(request).with_context(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::{SpanId, TraceId, TracerProvider as _};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
    use tower::ServiceExt as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const PARENT_ID: &str = "b7ad6b7169203331";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01";

    /// Returns the trace context an onward call from inside the handler carries.
    #[tracing::instrument(skip_all)]
    async fn handler(_request: Request<()>) -> Result<MetadataMap, std::convert::Infallible> {
        let mut onward = MetadataMap::new();
        inject(&mut onward);
        Ok(onward)
    }

    /// Runs one request through the layer into an instrumented handler and
    /// returns the span the handler recorded and its onward call's metadata.
    async fn handle(traceparent: Option<&str>) -> (SpanData, MetadataMap) {
        install();
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut request = Request::new(());
        if let Some(traceparent) = traceparent {
            request
                .headers_mut()
                .insert("traceparent", traceparent.parse().unwrap());
        }
        let onward = TraceContextLayer
            .layer(tower::service_fn(handler))
            .oneshot(request)
            .await
            .unwrap();

        let mut spans = exporter.get_finished_spans().unwrap();
        assert_eq!(spans.len(), 1);
        (spans.remove(0), onward)
    }

    #[tokio::test]
    async fn a_request_with_a_traceparent_is_a_child_of_the_span_it_names() {
        let (span, _) = handle(Some(TRACEPARENT)).await;
        assert_eq!(
            span.span_context.trace_id(),
            TraceId::from_hex(TRACE_ID).unwrap()
        );
        assert_eq!(span.parent_span_id, SpanId::from_hex(PARENT_ID).unwrap());
        assert!(span.parent_span_is_remote);
    }

    #[tokio::test]
    async fn a_request_without_a_traceparent_starts_its_own_trace() {
        let (span, _) = handle(None).await;
        assert_ne!(span.span_context.trace_id(), TraceId::INVALID);
        assert_ne!(
            span.span_context.trace_id(),
            TraceId::from_hex(TRACE_ID).unwrap()
        );
        assert_eq!(span.parent_span_id, SpanId::INVALID);
    }

    #[tokio::test]
    async fn a_malformed_traceparent_starts_its_own_trace() {
        let (span, _) = handle(Some("not-a-traceparent")).await;
        assert_ne!(span.span_context.trace_id(), TraceId::INVALID);
        assert_eq!(span.parent_span_id, SpanId::INVALID);
    }

    #[tokio::test]
    async fn an_onward_call_carries_the_callers_trace_under_the_handlers_span() {
        let (span, onward) = handle(Some(TRACEPARENT)).await;
        let expected = format!("00-{TRACE_ID}-{}-01", span.span_context.span_id());
        assert_eq!(onward.get("traceparent").unwrap(), expected.as_str());
    }
}
