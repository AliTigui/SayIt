//! Embedded, application-managed Arti Tor integration.
//!
//! This module contains only upstream Arti APIs. No proxy alias, simulated
//! bootstrap, fabricated onion address, or fallback transport is used.

pub(crate) mod address;
pub(crate) mod runtime;
pub(crate) mod transport;

pub use runtime::ManagedTorConfig;

/// User-visible Tor status. Every value is derived from an Arti status API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorStatus {
    /// Percentage derived from `BootstrapStatus::as_frac`, not simulated.
    pub bootstrap_percent: u8,
    /// `BootstrapStatus::ready_for_traffic`.
    pub bootstrap_ready: bool,
    /// `BootstrapStatus::blocked`.
    pub bootstrap_blocked: bool,
    /// Debug label from `OnionServiceStatus::state`.
    pub onion_state: String,
    /// True only for `Running` or `DegradedReachable` onion-service states.
    pub onion_published: bool,
    /// Local `.onion` address reported by the running Arti service.
    pub onion_address: Option<String>,
    /// Raw local hidden-service identity used for the signed binding. This is
    /// the public identity encoded in the `.onion` address, not a private key.
    pub local_hsid: Option<[u8; 32]>,
}

impl Default for TorStatus {
    fn default() -> Self {
        Self {
            bootstrap_percent: 0,
            bootstrap_ready: false,
            bootstrap_blocked: false,
            onion_state: "Unknown".to_owned(),
            onion_published: false,
            onion_address: None,
            local_hsid: None,
        }
    }
}

/// Real status events emitted by Arti background tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorEvent {
    /// A bootstrap status update from `bootstrap_events`. Progress is not
    /// monotonic and may move backwards when circuits fail.
    Bootstrap {
        percent: u8,
        ready: bool,
        blocked: bool,
    },
    /// An onion-service status update from `status_events`.
    Onion { state: String, published: bool },
    /// An actual Arti bootstrap error. No retry or readiness is implied.
    Error { reason: String },
}

impl TorEvent {
    /// Honest, user-facing text. It does not claim anonymity or delivery.
    pub fn description(&self) -> String {
        match self {
            Self::Bootstrap {
                percent,
                ready,
                blocked,
            } => {
                if *ready {
                    "Tor bootstrap ready for traffic (100%)".to_owned()
                } else if *blocked {
                    format!("Tor bootstrap blocked ({percent}%)")
                } else {
                    format!("Tor bootstrap progress {percent}%")
                }
            }
            Self::Onion { state, published } => {
                if *published {
                    format!("Onion service state {state} (descriptor published)")
                } else {
                    format!("Onion service state {state} (not published)")
                }
            }
            Self::Error { reason } => format!("Tor bootstrap error: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_events_describe_only_observed_arti_states() {
        let progress = TorEvent::Bootstrap {
            percent: 37,
            ready: false,
            blocked: false,
        };
        let blocked = TorEvent::Bootstrap {
            percent: 37,
            ready: false,
            blocked: true,
        };
        let ready = TorEvent::Bootstrap {
            percent: 100,
            ready: true,
            blocked: false,
        };
        let onion = TorEvent::Onion {
            state: "Running".to_owned(),
            published: true,
        };
        let error = TorEvent::Error {
            reason: "no directory".to_owned(),
        };
        assert_eq!(progress.description(), "Tor bootstrap progress 37%");
        assert_eq!(blocked.description(), "Tor bootstrap blocked (37%)");
        assert_eq!(
            ready.description(),
            "Tor bootstrap ready for traffic (100%)"
        );
        assert_eq!(
            onion.description(),
            "Onion service state Running (descriptor published)"
        );
        assert_eq!(error.description(), "Tor bootstrap error: no directory");
        assert!(!progress.description().contains("anonymous"));
        assert!(!onion.description().contains("anonymous"));
    }
}
