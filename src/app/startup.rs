use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupMode {
    Capture,
    Simulation,
    OfflineReview,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Run(StartupOptions),
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupOptions {
    pub mode: StartupMode,
    pub project_path: Option<std::path::PathBuf>,
    pub telemetry_listen: Option<std::net::SocketAddr>,
    pub key_log_path: Option<std::path::PathBuf>,
    pub tls_decrypt_helper_path: Option<std::path::PathBuf>,
    pub quic_decode_helper_path: Option<std::path::PathBuf>,
    pub latch_mode: LatchMode,
    pub latch_expiry_seconds: u64,
    pub protected_addresses: Vec<std::net::IpAddr>,
    pub sandbox: bool,
    pub socket_events_path: Option<std::path::PathBuf>,
    pub latch_helper_path: Option<std::path::PathBuf>,
    pub reputation_helper_path: Option<std::path::PathBuf>,
    pub capture_helper_path: Option<std::path::PathBuf>,
    pub endpoint_evidence_path: Option<std::path::PathBuf>,
    pub archive_path: Option<std::path::PathBuf>,
    pub archive_alert_evidence_only: bool,
    pub archive_all_alerts: bool,
    pub archive_evidence_rules: Vec<String>,
    pub archive_limits: crate::storage::packet_archive::ArchiveLimits,
    pub vlan_policy: crate::analysis::vlan::VlanPolicy,
    pub capture_queue_packets: usize,
    pub capture_buffers: crate::capture::CaptureBuffers,
    pub record_redis_socket: Option<std::path::PathBuf>,
    pub record_buffer_mib: Option<u32>,
}

pub fn usage() -> String {
    let endpoint_help = concat!(
        "      --endpoint-evidence PATH import endpoint impact evidence as NDJSON\n",
        "      --single-tag-interface NAME  flag stacked VLAN tags on an exact capture interface; repeatable\n",
        "      --capture-queue-packets N   live in-memory queue (256-131072, default: 32768)\n",
        "      --pcap-buffer-mib N        kernel capture buffer (1-512, default: 32)\n",
        "      --capture-spill-mib N      temporary FIFO overflow for native live capture with --record all (1-4096)\n",
        "      --record MODE              none, all, or suspicious (default: none)\n",
        "      --record-path PATH         archive directory for all or suspicious recording\n",
        "      --record-redis-socket PATH use local Redis AOF for full recorder buffers (Unix)\n",
        "      --record-buffer-mib N     Redis recorder mmap batch size (2-64, default: 8)\n",
    );
    let base = usage_base();
    base.replace("      --key-log", "      --project PATH          open a saved project offline (standalone option)\n      --key-log")
        .replace("      --socket-events", &format!("{endpoint_help}      --archive PATH           retain packets and SQLite index (pauses at limits)\n      --archive-alert-evidence PATH  retain referenced HIGH/CRITICAL alert frames, not restored cases\n      --archive-evidence-rule RULE_ID  also retain referenced frames for this rule (up to 16, selective archive only)\n      --archive-max-mib N      archived packet bytes in MiB (default: 256)\n      --archive-max-frames N   total indexed frames (default: 100000)\n      --socket-events"))
}

pub(super) fn usage_base() -> &'static str {
    "Usage: packrat [OPTIONS]\n\nOptions:\n  -s, --simulation           run the built-in simulated traffic scenario\n      --key-log PATH         load NSS/SSLKEYLOGFILE TLS and QUIC secrets\n      --tls-decrypt-helper P delegate authenticated TLS record decode to helper\n      --quic-decode-helper P delegate protected QUIC/HTTP3 decode to helper\n      --socket-events PATH   import socket ownership CSV from an external helper\n      --capture-helper PATH  delegate packet capture to a privileged helper\n      --latch-helper PATH    delegate TrafficLatch blocks to a JSON helper command\n      --reputation-helper P  delegate explicit reputation refreshes to a helper\n      --telemetry-listen A   expose /metrics and /health (example: 127.0.0.1:9477)\n      --traffic-latch MODE   monitor, preview, manual, or auto (default: monitor)\n      --latch-seconds N      automatic firewall expiry (default: 900)\n      --protect-address IP   never contain this address; may be repeated\n      --sandbox              restrict filesystem writes with Linux Landlock\n  -h, --help                 show this help"
}

pub fn parse_startup_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_string())
        .collect();
    let mut options = StartupOptions {
        mode: StartupMode::Capture,
        project_path: None,
        telemetry_listen: None,
        key_log_path: None,
        tls_decrypt_helper_path: None,
        quic_decode_helper_path: None,
        latch_mode: LatchMode::Monitor,
        latch_expiry_seconds: 900,
        protected_addresses: Vec::new(),
        sandbox: false,
        socket_events_path: None,
        latch_helper_path: None,
        reputation_helper_path: None,
        capture_helper_path: None,
        endpoint_evidence_path: None,
        archive_path: None,
        archive_alert_evidence_only: false,
        archive_all_alerts: false,
        archive_evidence_rules: Vec::new(),
        archive_limits: Default::default(),
        vlan_policy: Default::default(),
        capture_queue_packets: crate::capture::DEFAULT_CAPTURE_QUEUE_PACKETS,
        capture_buffers: Default::default(),
        record_redis_socket: None,
        record_buffer_mib: None,
    };
    if args.iter().any(|arg| arg == "--project") {
        let [flag, path] = args.as_slice() else {
            return Err("--project requires a path and cannot be combined with other options".into());
        };
        if flag != "--project" || path.is_empty() || path.starts_with('-') {
            return Err("--project requires a project file path".into());
        }
        options.mode = StartupMode::OfflineReview;
        options.project_path = Some(path.into());
        return Ok(CliAction::Run(options));
    }
    let mut archive_limits_set = false;
    let mut record = None;
    let mut record_path = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--capture-queue-packets" | "--pcap-buffer-mib" | "--capture-spill-mib" => {
                let flag = args[index].as_str();
                let range = match flag {
                    "--capture-queue-packets" => 256..=131_072,
                    "--pcap-buffer-mib" => 1..=512,
                    _ => 1..=4096,
                };
                index += 1;
                let value = args.get(index).and_then(|value| value.parse::<u32>().ok())
                    .filter(|value| range.contains(value))
                    .ok_or_else(|| format!("{flag} requires an integer between {} and {}", range.start(), range.end()))?;
                match flag {
                    "--capture-queue-packets" => options.capture_queue_packets = value as usize,
                    "--pcap-buffer-mib" => options.capture_buffers.pcap_mib = Some(value),
                    _ => options.capture_buffers.spill_mib = Some(value),
                }
            }
            "--record" => {
                index += 1;
                let mode = args.get(index).map(String::as_str)
                    .filter(|mode| matches!(*mode, "none" | "all" | "suspicious"))
                    .ok_or("--record requires none, all, or suspicious")?;
                if record.replace(mode).is_some() {
                    return Err("Specify --record only once".into());
                }
            }
            "--record-path" => {
                index += 1;
                let path = args.get(index).filter(|path| !path.is_empty() && !path.starts_with('-'))
                    .ok_or("--record-path requires a directory")?;
                if record_path.replace(path).is_some() {
                    return Err("Specify --record-path only once".into());
                }
            }
            "--record-redis-socket" => {
                index += 1;
                let socket = args.get(index).map(std::path::PathBuf::from).filter(|path| path.is_absolute())
                    .ok_or("--record-redis-socket requires an absolute Unix socket path")?;
                if options.record_redis_socket.replace(socket).is_some() {
                    return Err("Specify --record-redis-socket only once".into());
                }
            }
            "--record-buffer-mib" => {
                index += 1;
                let value = args.get(index).and_then(|value| value.parse::<u32>().ok())
                    .filter(|value| (2..=64).contains(value))
                    .ok_or("--record-buffer-mib requires an integer between 2 and 64")?;
                options.record_buffer_mib = Some(value);
            }
            "--archive" | "--archive-alert-evidence" => {
                let flag = &args[index];
                if options.archive_path.is_some() {
                    return Err("Specify only one archive mode and directory".into());
                }
                index += 1;
                let value = args.get(index).filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| format!("{flag} requires a directory"))?;
                options.archive_path = Some(value.into());
                options.archive_alert_evidence_only = flag == "--archive-alert-evidence";
            }
            "--archive-evidence-rule" => {
                index += 1;
                let rule = args.get(index).ok_or("--archive-evidence-rule requires a rule ID")?;
                options.archive_evidence_rules.push(rule.clone());
            }
            "--archive-max-mib" | "--archive-max-frames" => {
                archive_limits_set = true;
                let flag = args[index].as_str();
                index += 1;
                let value = args
                    .get(index)
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|&value| value > 0)
                    .ok_or_else(|| format!("{flag} requires a positive integer"))?;
                if flag == "--archive-max-mib" {
                    options.archive_limits.max_payload_bytes = value
                        .checked_mul(1024 * 1024)
                        .ok_or("--archive-max-mib is too large")?;
                } else {
                    options.archive_limits.max_frames = value;
                }
            }
            "--endpoint-evidence" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--endpoint-evidence requires an NDJSON path")?;
                options.endpoint_evidence_path = Some(value.into());
            }
            "--single-tag-interface" => {
                index += 1;
                options.vlan_policy.add_single_tag_interface(
                    args.get(index).ok_or("--single-tag-interface requires a name")?,
                )?;
            }
            "-s" | "--simulation" => options.mode = StartupMode::Simulation,
            "-h" | "--help" => return Ok(CliAction::Help),
            "--telemetry-listen" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--telemetry-listen requires an address")?;
                options.telemetry_listen = Some(
                    value
                        .parse()
                        .map_err(|_| format!("invalid telemetry address: {value}"))?,
                );
            }
            "--key-log" => {
                index += 1;
                let value = args.get(index).ok_or("--key-log requires a path")?;
                options.key_log_path = Some(value.into());
            }
            "--tls-decrypt-helper" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--tls-decrypt-helper requires a path")?;
                options.tls_decrypt_helper_path = Some(value.into());
            }
            "--quic-decode-helper" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--quic-decode-helper requires a path")?;
                options.quic_decode_helper_path = Some(value.into());
            }
            "--socket-events" => {
                index += 1;
                let value = args.get(index).ok_or("--socket-events requires a path")?;
                options.socket_events_path = Some(value.into());
            }
            "--capture-helper" => {
                index += 1;
                let value = args.get(index).ok_or("--capture-helper requires a path")?;
                options.capture_helper_path = Some(value.into());
            }
            "--latch-helper" => {
                index += 1;
                let value = args.get(index).ok_or("--latch-helper requires a path")?;
                options.latch_helper_path = Some(value.into());
            }
            "--reputation-helper" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--reputation-helper requires a path")?;
                options.reputation_helper_path = Some(value.into());
            }
            "--traffic-latch" => {
                index += 1;
                let value = args.get(index).ok_or("--traffic-latch requires a mode")?;
                options.latch_mode = value.parse()?;
            }
            "--latch-seconds" => {
                index += 1;
                let value = args.get(index).ok_or("--latch-seconds requires a value")?;
                options.latch_expiry_seconds = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid latch expiry: {value}"))?;
                if !(10..=86_400).contains(&options.latch_expiry_seconds) {
                    return Err("latch expiry must be between 10 and 86400 seconds".into());
                }
            }
            "--protect-address" => {
                index += 1;
                let value = args.get(index).ok_or("--protect-address requires an IP")?;
                options.protected_addresses.push(
                    value
                        .parse()
                        .map_err(|_| format!("invalid protected address: {value}"))?,
                );
            }
            "--sandbox" => options.sandbox = true,
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
        index += 1;
    }
    if let Some(mode) = record {
        if options.archive_path.is_some() {
            return Err("Choose --record or a legacy --archive option".into());
        }
        if mode != "none" {
            options.archive_path = Some(record_path.ok_or("Recording requires --record-path PATH")?.into());
            options.archive_alert_evidence_only = mode == "suspicious";
            options.archive_all_alerts = mode == "suspicious";
        } else if record_path.is_some() {
            return Err("--record none does not use --record-path".into());
        }
    } else if record_path.is_some() {
        return Err("--record-path requires --record all or --record suspicious".into());
    }
    if options.archive_path.is_none() && archive_limits_set {
        return Err("Archive limits require an enabled recorder".into());
    }
    if options.record_redis_socket.is_some() && (!cfg!(unix) || !matches!(record, Some("all" | "suspicious"))) {
        return Err("--record-redis-socket requires --record all or --record suspicious on Unix".into());
    }
    if options.record_buffer_mib.is_some() && options.record_redis_socket.is_none() {
        return Err("--record-buffer-mib requires --record-redis-socket PATH".into());
    }
    if options.capture_buffers.spill_mib.is_some()
        && (options.mode != StartupMode::Capture || options.capture_helper_path.is_some()
            || record != Some("all") || !cfg!(feature = "real-capture"))
    {
        return Err("--capture-spill-mib requires native live capture with --record all".into());
    }
    validate_archive_evidence_rules(options.archive_alert_evidence_only, &options.archive_evidence_rules)?;
    Ok(CliAction::Run(options))
}

pub(super) fn validate_archive_evidence_rules(selective: bool, rules: &[String]) -> Result<(), String> {
    if !rules.is_empty() && !selective {
        return Err("--archive-evidence-rule requires --archive-alert-evidence PATH".into());
    }
    if rules.len() > 16 {
        return Err("Specify at most 16 archive evidence rules".into());
    }
    for (index, rule) in rules.iter().enumerate() {
        if !crate::analysis::alert_provenance::is_registered_rule_id(rule) {
            return Err(format!("Unknown archive evidence rule: {rule:?}"));
        }
        if rules[..index].contains(rule) {
            return Err(format!("Duplicate archive evidence rule: {rule}"));
        }
    }
    Ok(())
}

pub(super) fn list_interfaces(include_simulated: bool) -> Vec<String> {
    let mut ifaces = Vec::new();
    if include_simulated {
        ifaces.push("simulated".to_string());
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        let mut sys: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        sys.sort();
        ifaces.extend(sys);
    }
    ifaces
}
