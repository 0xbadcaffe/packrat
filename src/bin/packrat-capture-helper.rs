#[cfg(feature = "real-capture")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use packrat_tui::net::packet::{CaptureMetadata, CaptureTimestamp, TimestampResolution};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut interface = None;
    let mut filter = None;
    let mut timeout_ms = packrat_tui::storage::theme_store::DEFAULT_CAPTURE_TIMEOUT_MS;
    let mut pcap_mib = packrat_tui::capture::DEFAULT_PCAP_BUFFER_MIB;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--interface" => { index += 1; interface = args.get(index).cloned(); }
            "--filter" => { index += 1; filter = args.get(index).cloned(); }
            "--timeout-ms" => {
                index += 1;
                timeout_ms = args.get(index).ok_or("--timeout-ms requires a value")?.parse()?;
            }
            "--pcap-buffer-mib" => {
                index += 1;
                pcap_mib = args.get(index).and_then(|value| value.parse().ok())
                    .filter(|value| (1..=512).contains(value))
                    .ok_or("--pcap-buffer-mib requires an integer from 1 to 512")?;
            }
            unknown => return Err(format!("unknown argument: {unknown}").into()),
        }
        index += 1;
    }
    let interface = interface.ok_or("--interface is required")?;
    let mut capture = pcap::Capture::from_device(interface.as_str())?
        .promisc(true).snaplen(65_535)
        .buffer_size((pcap_mib * 1024 * 1024) as i32)
        .timeout(timeout_ms.clamp(
            packrat_tui::storage::theme_store::MIN_CAPTURE_TIMEOUT_MS,
            packrat_tui::storage::theme_store::MAX_CAPTURE_TIMEOUT_MS,
        ) as i32)
        .open()?;
    if let Some(filter) = filter { capture.filter(&filter, true)?; }
    let link_type = u32::try_from(capture.get_datalink().0)?;
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    loop {
        let packet = match capture.next_packet() {
            Ok(packet) => packet,
            Err(pcap::Error::TimeoutExpired | pcap::Error::NoMorePackets) => {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let fraction = u64::try_from(packet.header.ts.tv_usec)?;
        if fraction >= 1_000_000 { return Err("Invalid capture timestamp fraction".into()); }
        let metadata = CaptureMetadata {
            timestamp: Some(CaptureTimestamp { ticks: fraction, resolution: TimestampResolution::Decimal(6), offset_seconds: packet.header.ts.tv_sec as i64 }),
            captured_length: packet.header.caplen,
            wire_length: packet.header.len,
            link_type,
            interface_id: 0,
            section_id: 0,
            interface_name: None,
            comments: Vec::new(),
        };
        packrat_tui::capture::helper::write_capture_frame(&mut output, &metadata, packet.data)?;
    }
}

#[cfg(not(feature = "real-capture"))]
fn main() {
    eprintln!("packrat-capture-helper requires --features real-capture");
    std::process::exit(2);
}
