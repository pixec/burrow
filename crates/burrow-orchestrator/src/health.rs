//! Whether this replica can serve calls: its readiness checks, served on
//! `--health-listen` and as `grpc.health.v1.Health` on the API port.
//! Leadership is not one of them; any replica serves the API.

use std::sync::LazyLock;
use std::time::Duration;

use burrow_common::health::{Cached, Check, Report};

use crate::OrchestratorState;

const DATABASE_TTL: Duration = Duration::from_secs(5);
const OBJECT_STORE_TTL: Duration = Duration::from_secs(30);
/// How long one look at the database or the object store may take before
/// it counts as unreachable.
const TIMEOUT: Duration = Duration::from_secs(10);

static DATABASE: LazyLock<Cached<Result<(), String>>> = LazyLock::new(|| Cached::new(DATABASE_TTL));
static OBJECT_STORE: LazyLock<Cached<Result<(), String>>> =
    LazyLock::new(|| Cached::new(OBJECT_STORE_TTL));

pub async fn report(state: &OrchestratorState) -> Report {
    let database = DATABASE.get(|| database(state)).await;
    let object_store = OBJECT_STORE.get(|| object_store(state)).await;
    Report {
        checks: vec![
            as_check("database", database),
            as_check("object_store", object_store),
        ],
        notes: crate::migrate_0_3::migrations()
            .into_iter()
            .map(|m| (format!("migration {}", m.name), m.detail))
            .collect(),
    }
}

fn as_check(name: &str, result: Result<(), String>) -> Check {
    match result {
        Ok(()) => Check::pass(name),
        Err(why) => Check::fail(name, why),
    }
}

async fn database(state: &OrchestratorState) -> Result<(), String> {
    let versions = tokio::time::timeout(TIMEOUT, state.sandboxes.store().schema_versions()).await;
    match versions {
        Err(_) => Err(format!("no answer within {}s", TIMEOUT.as_secs())),
        Ok(Err(err)) => Err(format!("unreachable: {err}")),
        Ok(Ok(versions)) => schema(versions),
    }
}

fn schema((applied, latest): (i64, i64)) -> Result<(), String> {
    match applied >= latest {
        true => Ok(()),
        false => Err(format!(
            "schema migration {applied} applied, {latest} expected"
        )),
    }
}

async fn object_store(state: &OrchestratorState) -> Result<(), String> {
    let Some(fleet) = &state.object_store else {
        return Err("none configured".into());
    };
    match tokio::time::timeout(TIMEOUT, fleet.operator().stat("shared/.readyz")).await {
        Err(_) => Err(format!("no answer within {}s", TIMEOUT.as_secs())),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(err)) if err.kind() == opendal::ErrorKind::NotFound => Ok(()),
        Ok(Err(err)) => Err(format!("unreachable: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_behind_this_build_s_schema_is_not_ready() {
        assert_eq!(schema((36, 36)), Ok(()));
        assert_eq!(
            schema((35, 36)),
            Err("schema migration 35 applied, 36 expected".into())
        );
    }

    #[tokio::test]
    async fn readiness_checks_the_database_and_the_object_store() {
        let api = crate::api::tests::replica(crate::sandboxes::SandboxRegistry::in_memory().await);
        let report = report(&api.0).await;
        assert_eq!(
            report.checks,
            [
                Check::pass("database"),
                Check::fail("object_store", "none configured")
            ]
        );
        assert!(
            report
                .notes
                .iter()
                .any(|(name, _)| name == "migration move-old-layout")
        );
    }
}
