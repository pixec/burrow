use http::{HeaderMap, Request};
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::FutureExt as _;
use std::task::{Context as TaskContext, Poll};
use tonic::metadata::{MetadataKey, MetadataMap, MetadataValue};
use tower::{Layer, Service};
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

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|key| key.as_str()).collect()
    }
}

/// Writes the calling span's trace context into an outgoing request.
pub fn inject(metadata: &mut MetadataMap) {
    let context = tracing::Span::current().context();
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&context, &mut MetadataInjector(metadata));
    });
}

/// The context a request's `traceparent` names, or an empty context.
pub fn context_from(headers: &HeaderMap) -> opentelemetry::Context {
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&HeaderExtractor(headers))
    })
}

/// Makes an incoming request's trace context current for the whole call, so
/// every span created inside it is that trace's child.
///
/// Adopting from inside a handler cannot work: `#[tracing::instrument]`
/// creates the span before the first line of the body runs, so a
/// `set_parent` there changes a span that already has a parent. Attaching
/// the context first is what the tracing-opentelemetry layer reads when it
/// builds the span, so server spans join the caller's trace without every
/// handler having to remember to.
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
    type Future = opentelemetry::trace::WithContext<S::Future>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let context = context_from(request.headers());
        self.inner.call(request).with_context(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::TraceContextExt as _;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt as _;

    /// The header format `Telemetry::init` registers; tests run without it.
    fn install_propagator() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            opentelemetry::global::set_text_map_propagator(
                opentelemetry_sdk::propagation::TraceContextPropagator::new(),
            );
        });
    }

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01";

    fn current_trace_is_empty() -> bool {
        opentelemetry::Context::current()
            .span()
            .span_context()
            .trace_id()
            .to_bytes()
            .iter()
            .all(|byte| *byte == 0)
    }

    /// Runs one request through the layer and returns the trace its handler
    /// saw, which is the parent every `#[instrument]` span would inherit.
    async fn trace_seen_by_handler(traceparent: Option<&str>) -> String {
        install_propagator();
        let seen = Arc::new(Mutex::new(String::from("handler did not run")));
        let handler = tower::service_fn({
            let seen = Arc::clone(&seen);
            move |_request: Request<()>| {
                let seen = Arc::clone(&seen);
                async move {
                    let trace = opentelemetry::Context::current()
                        .span()
                        .span_context()
                        .trace_id();
                    let empty = trace.to_bytes().iter().all(|byte| *byte == 0);
                    *seen.lock().unwrap() = if empty {
                        String::new()
                    } else {
                        format!("{trace:032x}")
                    };
                    Ok::<_, std::convert::Infallible>(http::Response::new(()))
                }
            }
        });
        let mut request = Request::new(());
        if let Some(traceparent) = traceparent {
            request
                .headers_mut()
                .insert("traceparent", traceparent.parse().unwrap());
        }
        TraceContextLayer
            .layer(handler)
            .oneshot(request)
            .await
            .unwrap();
        seen.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_request_joins_the_trace_its_traceparent_names() {
        assert_eq!(trace_seen_by_handler(Some(TRACEPARENT)).await, TRACE_ID);
    }

    #[tokio::test]
    async fn a_request_without_a_traceparent_starts_its_own_trace() {
        assert_eq!(trace_seen_by_handler(None).await, "");
    }

    #[tokio::test]
    async fn a_malformed_traceparent_is_ignored_rather_than_refused() {
        assert_eq!(trace_seen_by_handler(Some("not-a-traceparent")).await, "");
    }

    #[test]
    fn a_request_without_a_context_has_no_current_span() {
        assert!(current_trace_is_empty());
    }
}
