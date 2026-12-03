fn error_chain_messages(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = Some(error);
    while let Some(cause) = current {
        let message = cause.to_string();
        if !message.is_empty() {
            parts.push(message);
        }
        current = cause.source();
    }
    parts
}

fn pinned_pq_reason(parts: &[String]) -> Option<String> {
    parts
        .iter()
        .find(|part| {
            part.contains("no pinned")
                || part.contains("PQ authentication")
                || part.contains("invalid PQ transport")
        })
        .cloned()
}

fn incoming_error_reason(error: &libp2p::swarm::ListenError) -> String {
    if let libp2p::swarm::ListenError::Denied { cause } = error
        && let Some(exceeded) = cause.downcast_ref::<libp2p::connection_limits::Exceeded>()
    {
        return truncate_reason(&exceeded.to_string());
    }
    if let libp2p::swarm::ListenError::Transport(error) = error {
        let parts = error_chain_messages(error);
        if let Some(pq_reason) = pinned_pq_reason(&parts) {
            return truncate_reason(&format!("PQ transport rejected: {pq_reason}"));
        }
        if !parts.is_empty() {
            return truncate_reason(&parts.join(": "));
        }
    }
    truncate_reason(&error.to_string())
}

fn dial_error_reason(error: &libp2p::swarm::DialError) -> String {
    if let libp2p::swarm::DialError::Transport(errors) = error {
        let parts: Vec<String> = errors
            .iter()
            .flat_map(|(_, error)| error_chain_messages(error))
            .collect();
        if let Some(pq_reason) = pinned_pq_reason(&parts) {
            return truncate_reason(&format!("PQ transport rejected: {pq_reason}"));
        }
        if !parts.is_empty() {
            return truncate_reason(&parts.join(": "));
        }
    }
    truncate_reason(&error.to_string())
}
