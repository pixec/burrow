//! A QEMU guest's bandwidth limits, on its tap.
//!
//! QEMU's NIC has no rate limiter of its own, so the limits are the host's
//! traffic control on the tap: what the guest receives leaves the host
//! through the tap's root qdisc, a token bucket filter, and what it sends
//! arrives on the tap's ingress, where a policer drops what exceeds its
//! bucket. vhost-net moves packets through the same tap, so both apply to it.

use burrow_common::bandwidth::{Bandwidth, Limit};

use crate::error::{Error, Result};

/// How long a packet may wait in the receive bucket before it is dropped.
const LATENCY: &str = "50ms";

/// Gives `tap` the buckets of `bandwidth`, replacing whatever it had.
pub(crate) async fn apply(tap: &str, bandwidth: &Bandwidth) -> Result<()> {
    for command in commands(tap, bandwidth) {
        let is_removal = command.get(1).is_some_and(|word| word == "del");
        let output = tokio::process::Command::new("tc")
            .args(&command)
            .output()
            .await?;
        if !output.status.success() && !is_removal {
            return Err(Error::Io(std::io::Error::other(format!(
                "tc {}: {}",
                command.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))));
        }
    }
    Ok(())
}

/// The `tc` invocations that give `tap` the buckets of `bandwidth`. A
/// removal that finds nothing to remove is not a failure.
fn commands(tap: &str, bandwidth: &Bandwidth) -> Vec<Vec<String>> {
    let words = |text: &str| -> Vec<String> {
        text.split_whitespace()
            .map(|word| word.replace("{tap}", tap))
            .collect()
    };
    let mut commands = vec![
        words("qdisc del dev {tap} root"),
        words("qdisc del dev {tap} ingress"),
    ];
    if let Some((rate, burst)) = bucket(&bandwidth.ingress) {
        commands.push(words(&format!(
            "qdisc add dev {{tap}} root tbf rate {rate}bit burst {burst} latency {LATENCY}"
        )));
    }
    if let Some((rate, burst)) = bucket(&bandwidth.egress) {
        commands.push(words("qdisc add dev {tap} handle ffff: ingress"));
        commands.push(words(&format!(
            "filter add dev {{tap}} parent ffff: matchall action police rate {rate}bit burst \
             {burst} conform-exceed drop"
        )));
    }
    commands
}

/// A limited direction's rate in bits a second and burst in bytes.
fn bucket(limit: &Limit) -> Option<(u64, u64)> {
    (!limit.is_unlimited()).then(|| {
        (
            limit.bytes_per_sec * 8,
            limit
                .burst_bytes
                .max(burrow_common::bandwidth::MIN_BURST_BYTES),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_limited_direction_gets_its_bucket_and_the_rest_is_cleared() {
        let unlimited = commands("bt3", &Bandwidth::default());
        assert_eq!(
            unlimited,
            [
                ["qdisc", "del", "dev", "bt3", "root"],
                ["qdisc", "del", "dev", "bt3", "ingress"]
            ]
        );
        let limited = Bandwidth {
            egress: Limit {
                bytes_per_sec: 1_000_000,
                burst_bytes: 250_000,
            },
            ingress: Limit {
                bytes_per_sec: 2_000_000,
                burst_bytes: 0,
            },
        };
        let all = commands("bt3", &limited)
            .into_iter()
            .map(|command| command.join(" "))
            .collect::<Vec<_>>();
        assert_eq!(
            all[2],
            "qdisc add dev bt3 root tbf rate 16000000bit burst 65536 latency 50ms"
        );
        assert_eq!(all[3], "qdisc add dev bt3 handle ffff: ingress");
        assert_eq!(
            all[4],
            "filter add dev bt3 parent ffff: matchall action police rate 8000000bit burst 250000 \
             conform-exceed drop"
        );
    }
}
