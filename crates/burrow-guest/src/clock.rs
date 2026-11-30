//! Keeping the guest's wall clock on the host's between handshakes.
//!
//! The host decides: it measures the offset over a round trip, which this
//! cannot, since a request held up on its way reads as the guest running
//! ahead, and asks for a step relative to the guest's own clock.

use tonic::Status;

use burrow_proto::guest::v1 as guestpb;

use crate::os;

fn unix_nanos_now() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => since.as_nanos() as i64,
        Err(before) => -(before.duration().as_nanos() as i64),
    }
}

#[allow(clippy::result_large_err)]
pub fn sync(req: guestpb::SyncClockRequest) -> Result<guestpb::SyncClockResponse, Status> {
    if req.host_time_unix_nanos <= 0 {
        return Err(Status::invalid_argument("no host time"));
    }
    let offset_nanos = unix_nanos_now().saturating_sub(req.host_time_unix_nanos);
    let is_disciplined = os::is_clock_disciplined();
    let is_stepped = req.step_nanos != 0;
    if is_stepped {
        os::set_clock(unix_nanos_now().saturating_add(req.step_nanos))
            .map_err(|err| Status::internal(format!("setting the clock: {err}")))?;
        tracing::info!(
            step_ms = req.step_nanos / 1_000_000,
            is_disciplined,
            "guest clock had drifted from the host's; stepped it"
        );
    }
    Ok(guestpb::SyncClockResponse {
        offset_nanos,
        is_stepped,
        is_disciplined,
    })
}
