//! Registry credentials as a secret holds them.
//!
//! A value is one of two JSON shapes, each naming exactly one registry:
//!
//! - a Docker config with one entry:
//!   `{"auths": {"ghcr.io": {"auth": "<base64 user:token>"}}}`, where the
//!   entry may instead carry `username` and `password`;
//! - explicit fields: `{"registry": "ghcr.io", "username": "u", "password": "t"}`.
//!
//! Errors name the shape that was wrong and never quote the value, which is
//! why fields are read out of a parsed value rather than deserialised: serde's
//! type errors quote what they were given.

use base64::Engine as _;
use serde_json::Value;

/// The longest value a registry credential may be.
pub const MAX_VALUE_BYTES: usize = 16 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct RegistryCredential {
    /// The registry host, lowercased, without scheme or path.
    pub registry: String,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for RegistryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryCredential")
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl RegistryCredential {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(format!(
                "a registry credential is at most {MAX_VALUE_BYTES} bytes"
            ));
        }
        let parsed: Value = serde_json::from_str(value)
            .map_err(|_| "a registry credential is a JSON object".to_string())?;
        let Some(object) = parsed.as_object() else {
            return Err("a registry credential is a JSON object".to_string());
        };
        let text = |entry: &serde_json::Map<String, Value>, key: &str| {
            entry
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };

        let (host, username, password) = match object.get("auths") {
            Some(auths) => {
                let auths = auths
                    .as_object()
                    .ok_or("auths is an object keyed by registry host")?;
                let mut entries = auths.iter();
                let (Some((host, entry)), None) = (entries.next(), entries.next()) else {
                    return Err(format!(
                        "auths names {} registries; a registry credential names exactly one",
                        auths.len()
                    ));
                };
                let entry = entry
                    .as_object()
                    .ok_or_else(|| format!("auths entry for {host} is not an object"))?;
                let (username, password) = (text(entry, "username"), text(entry, "password"));
                match text(entry, "auth") {
                    encoded if !encoded.is_empty() => {
                        let (username, password) = decode_auth(&encoded).ok_or_else(|| {
                            format!("auth for {host} is not base64 of user:password")
                        })?;
                        (host.clone(), username, password)
                    }
                    _ => (host.clone(), username, password),
                }
            }
            None => (
                text(object, "registry"),
                text(object, "username"),
                text(object, "password"),
            ),
        };

        let registry = host_of(&host)?;
        if username.is_empty() || password.is_empty() {
            return Err(format!(
                "the credential for {registry} needs a username and a password or token"
            ));
        }
        if [&username, &password]
            .iter()
            .any(|field| field.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(format!(
                "the credential for {registry} has a control character in it"
            ));
        }
        Ok(Self {
            registry,
            username,
            password,
        })
    }
}

fn decode_auth(encoded: &str) -> Option<(String, String)> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (username, password) = decoded.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

/// The bare host a registry is written as: `https://ghcr.io/` and `GHCR.io`
/// are both `ghcr.io`.
fn host_of(written: &str) -> Result<String, String> {
    let host = written
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = host
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let usable = !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if !usable {
        return Err(format!("{written:?} is not a registry host"));
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_docker_auth_entry_is_decoded() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("me:tok:en");
        let parsed = RegistryCredential::parse(&format!(
            r#"{{"auths":{{"https://GHCR.io/":{{"auth":"{encoded}"}}}}}}"#
        ))
        .unwrap();
        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(parsed.username, "me");
        assert_eq!(parsed.password, "tok:en");
    }

    #[test]
    fn explicit_fields_and_an_entry_with_fields_are_read() {
        let parsed = RegistryCredential::parse(
            r#"{"registry":"registry.local:5000","username":"u","password":"p"}"#,
        )
        .unwrap();
        assert_eq!(parsed.registry, "registry.local:5000");
        assert_eq!(
            (parsed.username.as_str(), parsed.password.as_str()),
            ("u", "p")
        );
        let parsed =
            RegistryCredential::parse(r#"{"auths":{"r.io":{"username":"u","password":"p"}}}"#)
                .unwrap();
        assert_eq!(parsed.registry, "r.io");
    }

    #[test]
    fn errors_never_quote_the_value() {
        let secret = "hunter2-very-secret";
        for value in [
            format!(r#"{{"registry":"r.io","username":"u","password":{secret:?}"#),
            format!(r#"{{"registry":"r.io","username":"u","password":["{secret}"]}}"#),
            format!(r#"{{"auths":{{"a.io":{{"auth":"{secret}"}},"b.io":{{}}}}}}"#),
            format!(r#"{{"auths":{{"a.io":{{"auth":"{secret}"}}}}}}"#),
            format!(r#"["{secret}"]"#),
            format!(r#"{{"registry":"r io","username":"u","password":"{secret}"}}"#),
            format!(r#"{{"username":"u","password":"{secret}"}}"#),
        ] {
            let err = RegistryCredential::parse(&value).unwrap_err();
            assert!(!err.contains(secret), "{err}");
        }
    }

    #[test]
    fn debug_leaves_out_the_password() {
        let parsed =
            RegistryCredential::parse(r#"{"registry":"r.io","username":"u","password":"pw-xyz"}"#)
                .unwrap();
        assert!(!format!("{parsed:?}").contains("pw-xyz"));
    }
}
