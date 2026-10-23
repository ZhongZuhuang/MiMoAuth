//! Minimal polkit Authority shim backed by MiMoAuth.
//!
//! Provides `org.freedesktop.PolicyKit1.Authority.CheckAuthorization` on the
//! SYSTEM bus so applications written against polkit (pkexec & friends) keep
//! working on systems WITHOUT polkitd — the authorization itself is delegated
//! to the user's mimoauthd session daemon (rules, dialogs, cache).
//!
//! Opt-in only: on systems that already run polkitd this service must NOT be
//! installed (it would fight for the well-known name).

use std::collections::HashMap;

use mimoauth_common::dbus::Auth1Proxy;
use zbus::zvariant::{OwnedValue, Type, Value};

/// polkit CheckAuthorizationFlags: 1 = allow-user-interaction.
const FLAG_ALLOW_USER_INTERACTION: u32 = 1;

struct Authority;

impl Authority {
    /// Resolve the uid the request is acting on: subject hints first, then
    /// the D-Bus peer (the calling client, e.g. pkexec — same user).
    async fn subject_uid(
        &self,
        header: &zbus::message::Header<'_>,
        subject: &(String, HashMap<String, OwnedValue>),
    ) -> Result<u32, zbus::fdo::Error> {
        let (kind, fields) = subject;
        if kind == "unix-process" {
            if let Some(uid) = fields.get("uid").and_then(|v| u32::try_from(v.clone()).ok()) {
                return Ok(uid);
            }
        }
        // Fall back to the caller's credentials via the bus daemon.
        let sender = header
            .sender()
            .ok_or_else(|| zbus::fdo::Error::Failed("no sender".into()))?;
        let reply = zbus::Connection::system()
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionCredentials",
                &(sender.to_string()),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let creds: HashMap<String, OwnedValue> = reply
            .body()
            .deserialize()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        creds
            .get("UnixUserID")
            .and_then(|v| u32::try_from(v.clone()).ok())
            .ok_or_else(|| zbus::fdo::Error::Failed("no uid for subject".into()))
    }

    /// Connect to the user's MiMoAuth session daemon over their session bus.
    async fn session_auth(uid: u32) -> Result<Auth1Proxy<'static>, String> {
        let addr = format!("unix:path=/run/user/{uid}/bus");
        let conn = zbus::connection::Builder::address(addr.as_str())
            .map_err(|e| format!("session bus {addr}: {e}"))?
            .build()
            .await
            .map_err(|e| format!("session bus {addr}: {e}"))?;
        Auth1Proxy::new(&conn)
            .await
            .map_err(|e| format!("mimoauthd proxy: {e}"))
    }
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    /// polkit's core call: decide whether `action_id` is allowed for subject.
    /// Returns (is_authorized, is_challenge, details).
    async fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedValue>),
        action_id: &str,
        _details: HashMap<String, OwnedValue>,
        flags: u32,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> Result<(bool, bool, HashMap<String, OwnedValue>), zbus::fdo::Error> {
        let uid = self.subject_uid(&header, &subject).await?;
        let interact = flags & FLAG_ALLOW_USER_INTERACTION != 0;
        tracing::info!(
            "CheckAuthorization action={action_id} uid={uid} interact={interact}"
        );

        let proxy = Self::session_auth(uid)
            .await
            .map_err(zbus::fdo::Error::Failed)?;

        if !interact {
            // Query-only: report the cached state, never pop a dialog.
            let (authorized, remaining) = proxy
                .query_authorization(action_id)
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            let mut details = HashMap::new();
            if authorized {
                details.insert(
                    "mimoauth-remaining-ms".to_string(),
                    OwnedValue::try_from(Value::from(remaining))
                        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?,
                );
            }
            return Ok((authorized, false, details));
        }

        // Interactive: run the normal MiMoAuth request (GUI dialog / cache).
        let (outcome, reason, _) = proxy
            .request_authorization(
                action_id,
                &format!("polkit action: {action_id}"),
                "",
                "user",
                60_000,
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        match outcome.as_str() {
            "allow" => Ok((true, false, HashMap::new())),
            _ => {
                let mut details = HashMap::new();
                details.insert(
                    "mimoauth-reason".to_string(),
                    OwnedValue::try_from(Value::from(reason.as_str()))
                        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?,
                );
                Ok((false, false, details))
            }
        }
    }

    /// Not part of the shim: polkitd's agent registry is bypassed — the shim
    /// itself drives MiMoAuth dialogs synchronously.
    async fn register_authentication_agent(
        &self,
        _subject: (String, HashMap<String, OwnedValue>),
        _locale: &str,
        _object_path: &str,
    ) -> Result<(), zbus::fdo::Error> {
        tracing::debug!("RegisterAuthenticationAgent ignored (inline dialogs)");
        Ok(())
    }

    async fn enumerate_actions(&self) -> Result<Vec<String>, zbus::fdo::Error> {
        // No .policy XML: expose whatever the MiMoAuth rules mention.
        let rules = mimoauth_common::rules::Ruleset::load_or_builtin(
            &mimoauth_common::rules::Ruleset::default_path(),
        );
        let mut out: Vec<String> = rules
            .rules
            .iter()
            .map(|r| r.action_pattern.clone())
            .collect();
        out.push("org.freedesktop.policykit.exec".to_string());
        Ok(out)
    }

    async fn version(&self) -> (u32, u32, u32) {
        (0, 0, 0)
    }

    async fn get_authorization(&self) -> Result<(), zbus::fdo::Error> {
        Err(zbus::fdo::Error::NotSupported(
            "MiMoAuth shim: use CheckAuthorization".into(),
        ))
    }
}

// The `Type`/unused import guard for zvariant typing helpers.
const _: fn() = || {
    fn _assert_type<T: Type>() {}
    _assert_type::<HashMap<String, OwnedValue>>();
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let conn = zbus::Connection::system().await?;
    // Conflicts (e.g. polkitd already owns the name) surface as an error.
    conn.request_name("org.freedesktop.PolicyKit1")
        .await
        .map_err(|e| {
            format!("{e} — org.freedesktop.PolicyKit1 is already owned (polkitd running?). \
                    This shim is only for systems WITHOUT polkit.")
        })?;
    let authority = Authority;
    conn.object_server()
        .at("/org/freedesktop/PolicyKit1/Authority", authority)
        .await?;
    tracing::info!(
        "mimoauth-polkit shim up (org.freedesktop.PolicyKit1) — delegating to MiMoAuth"
    );
    std::future::pending::<()>().await;
    Ok(())
}
