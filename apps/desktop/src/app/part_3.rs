fn route_choice_label(mode: TransportPrivacyMode) -> &'static str {
    match mode {
        TransportPrivacyMode::ManagedTor => "Tor (default)",
        TransportPrivacyMode::Direct => "Direct connection · IP visible",
        TransportPrivacyMode::ExternalSocks5 | TransportPrivacyMode::TorRequired => {
            "External proxy"
        }
    }
}

fn short(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(feature = "native")]
fn hex16(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn vault_directory() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("p2p-messenger")
}

impl Drop for MessengerApp {
    fn drop(&mut self) {
        self.lock();
    }
}

fn desktop_file_policy(scanner_enabled: bool) -> p2p_chat::SecurityConfig {
    if !scanner_enabled {
        return p2p_chat::SecurityConfig::default();
    }
    p2p_chat::SecurityConfig::new(
        Some(std::sync::Arc::new(p2p_chat::ClamAvScanner::default())),
        p2p_chat::ReleasePolicy::new(
            p2p_chat::MAX_RELEASE_BYTES,
            vec!["txt".to_owned(), "png".to_owned(), "gif".to_owned()],
        ),
    )
}

#[cfg(feature = "native")]
fn save_released_file(path: &std::path::Path, file: &p2p_chat::ReleasedFile) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(path).map_err(|_| {
        "Could not create file. Choose a new filename; existing files are never overwritten."
            .to_owned()
    })?;
    if output
        .write_all(file.bytes())
        .and_then(|_| output.sync_all())
        .is_err()
    {
        drop(output);
        let _ = std::fs::remove_file(path);
        return Err("Could not finish saving the file.".to_owned());
    }
    Ok(())
}

#[cfg(feature = "native")]
impl eframe::App for MessengerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}
