use packrat_tui::craft::{CraftState, F_DPORT, F_DST, F_PAYLOAD, F_PROTO, F_SPORT, F_SRC};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const USAGE: &str = "Usage: packrat-udp-test SOURCE_IPV4 DESTINATION_IPV4 PORT\n\
Sends the four bytes ba dc af fe every 100 ms. Press Ctrl+C to stop.";
const PAYLOAD: [u8; 4] = [0xba, 0xdc, 0xaf, 0xfe];
const INTERVAL: Duration = Duration::from_millis(100);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let [source, destination, port] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let source: Ipv4Addr = source.parse()?;
    let destination = SocketAddrV4::new(destination.parse()?, port.parse()?);
    if destination.port() == 0
        || destination.ip().is_multicast()
        || destination.ip().is_broadcast()
        || destination.ip().is_unspecified()
    {
        return Err("Use a single unicast destination with a nonzero UDP port".into());
    }

    let socket = UdpSocket::bind(SocketAddrV4::new(source, 0))?;
    let source_port = socket.local_addr()?.port();
    let mut craft = CraftState::default();
    craft.fields[F_PROTO].value = "UDP".into();
    craft.fields[F_SRC].value = source.to_string();
    craft.fields[F_DST].value = destination.ip().to_string();
    craft.fields[F_SPORT].value = source_port.to_string();
    craft.fields[F_DPORT].value = destination.port().to_string();
    craft.fields[F_PAYLOAD].value = "badcaffe".into();
    let packet = craft.build_packet(1)?;
    let ip = packet
        .bytes
        .get(14..)
        .ok_or("Missing crafted IPv4 header")?;
    let header_len = usize::from(ip.first().ok_or("Missing crafted IPv4 header")? & 0x0f) * 4;
    let udp = ip.get(header_len..).ok_or("Missing crafted UDP header")?;
    let udp_length = u16::from_be_bytes(
        udp.get(4..6)
            .ok_or("Missing crafted UDP length")?
            .try_into()?,
    ) as usize;
    let payload = udp
        .get(8..udp_length)
        .ok_or("Missing crafted UDP payload")?;
    if payload != PAYLOAD {
        return Err("Packrat generated a different payload".into());
    }

    let local = socket.local_addr()?;
    eprintln!("Packrat UDP {local} -> {destination}, ba dc af fe every 100 ms");
    let mut sent = 0_u64;
    loop {
        let started = Instant::now();
        if socket.send_to(payload, destination)? != payload.len() {
            return Err("Incomplete UDP send".into());
        }
        sent += 1;
        if sent == 1 || sent % 1000 == 0 {
            eprintln!("Sent {sent} datagrams to {destination}");
        }
        std::thread::sleep(INTERVAL.saturating_sub(started.elapsed()));
    }
}
