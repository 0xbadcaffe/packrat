# Packrat User Manual

Packrat is a terminal network analyzer for live inspection, deep packet analysis,
and penetration detection. Capture and response are separate choices: live
capture is the default, while traffic containment remains monitor-only unless an
operator explicitly enables another TrafficLatch mode.

## Start Packrat

Build and start live capture support:

```bash
cargo run --features real-capture
```

Packrat opens an interface picker. Select an interface with `j`/`k` or the arrow
keys, then press `Enter`. Capturing an interface normally requires suitable
operating-system permissions.

Use the deterministic scenario for training and UI review:

```bash
cargo run -- --simulation
```

`--simulation` is explicit. Without it, Packrat selects a real interface.

## Capture buffers and flight recorder

The native live capture defaults to a 32 MiB libpcap buffer and a 32,768-packet
queue. Set them at startup with `--pcap-buffer-mib` and `--capture-queue-packets`.
Both apply to each interface selected during the run. A larger queue can absorb
longer bursts and can also increase the time between capture and analysis.

| Startup options | Automatic packet retention |
|---|---|
| `--record none` | No automatic packet archive. Existing alert JSONL preferences apply. |
| `--record all --record-path PATH` | Archive each packet accepted by the pipeline, irrespective of findings. |
| `--record suspicious --record-path PATH` | Archive available packet evidence referenced by findings at any severity. |

Recording defaults to `none`. The durable recorder stores raw packet bytes and
a SQLite index compatible with `packrat-archive`. It pauses at its configured
`--archive-max-mib` or `--archive-max-frames` limit and preserves the recorded
packets. A different retention policy requires a separate directory. The legacy
`--archive` and `--archive-alert-evidence` options retain their existing behavior.

For native capture in `all` mode, `--capture-spill-mib` reserves a private,
temporary FIFO in the recorder directory. When the RAM queue fills, captured
frames enter this memory-mapped ring and return to analysis in capture order.
The spill is ephemeral, so frames queued there have not yet been committed to
the recorder. In-flight packets can be lost when capture stops. The full ring
applies backpressure, and capture can still lose packets at the kernel buffer
under sustained load. Use `capture_spilled_packets` in `/health` to count frames
that entered the spill and `pcap_buffer_drops` to measure actual kernel drops.

```bash
packrat --capture-queue-packets 65536 --pcap-buffer-mib 64 \
  --record all --record-path "$HOME/.local/share/packrat/flight-recorder" \
  --capture-spill-mib 256 --archive-max-mib 4096 --archive-max-frames 4000000
```

On Unix, select Redis 7.2 or later for the recorder with
`--record-redis-socket /absolute/path/to/redis.sock`. Give Redis a persistent
data directory, enable `appendonly yes` and `appendfsync everysec`, and use
`maxmemory-policy noeviction`. Keep the socket private to the recorder and its
operators. Start Redis before Packrat after reboot and keep both the Redis data
directory and `--record-path` on persistent storage.

`--record-buffer-mib` sets each file-backed mmap buffer to 2–64 MiB, with an
8 MiB default. Packrat sends the buffer to Redis when the next frame would exceed
its capacity. It checkpoints partially filled buffers locally about once per
second and at clean shutdown. A reboot restores these pending records from the
recorder directory. Full buffers are kept locally until Redis confirms AOF sync.
Changing the size takes effect on the next buffer after any recovered partial
buffer fills. The analysis spill continues to use `--capture-spill-mib`.

```bash
packrat --record all --record-path "$HOME/.local/share/packrat/redis-recorder" \
  --record-redis-socket /run/redis/packrat.sock --record-buffer-mib 16
packrat-archive "$HOME/.local/share/packrat/redis-recorder" --export recording.pcapng
```

Useful startup combinations:

```bash
# Expose local health and OpenMetrics endpoints.
cargo run --features real-capture -- --telemetry-listen 127.0.0.1:9477

# Correlate TLS/QUIC sessions with an NSS-compatible key log.
cargo run --features real-capture -- --key-log /secure/session-keys.log
SSLKEYLOGFILE=/secure/session-keys.log cargo run --features real-capture

# Delegate authenticated TLS record decode to a local helper.
cargo run --features real-capture -- \
  --key-log /secure/session-keys.log \
  --tls-decrypt-helper /usr/libexec/packrat-tls-decrypt

# Delegate protected QUIC/HTTP3 decode to a local helper.
cargo run --features real-capture -- --quic-decode-helper /usr/libexec/packrat-quic-decode

# Import socket ownership events captured by an external helper.
cargo run --features real-capture -- --socket-events /secure/socket-events.csv

# Delegate raw packet capture to the minimal privileged helper.
./target/release/packrat --capture-helper /usr/libexec/packrat-capture-helper

# Delegate TrafficLatch firewall changes to a minimal helper command.
cargo run --features real-capture -- --traffic-latch manual --latch-helper /usr/libexec/packrat-latch

# Delegate explicit reputation refreshes to a local helper command.
cargo run --features real-capture -- --reputation-helper /usr/libexec/packrat-reputation

# Restrict filesystem writes with Linux Landlock.
cargo run --features real-capture -- --sandbox
```

Run `cargo run -- --help` for the complete option list.

## Navigation

The top bar contains five workspaces. Press `1` through `5` to open their home
views. Press `F2` to open the current workspace's view drawer, and `Esc` to
return from a detail view to its workspace home. `Tab` also opens the drawer
outside Craft.

The navigation header shows `Workspace > Screen`. Press `Alt+Left` to return
through recently visited screens, `Ctrl+P` to search packets, hosts, and
findings, and `,` to open Preferences without leaving the current investigation.

| Key | Workspace | Included views |
|---|---|---|
| `1` | Traffic | Packets, Flows, Hosts, Encrypted |
| `2` | Inspect | Analysis, Strings, Visualize, Workbench, Objects, Diff |
| `3` | Defense | Security, Rules, Graph |
| `4` | Actions | Scanner, Traceroute, Craft |
| `5` | Case | Notebook, Dynamic |

Expert shortcuts such as `H`, `N`, `T`, `O`, `R`, `W`, `G`, and `D` remain
available. Press `h` for the keyboard reference; scroll it with `j`/`k` or
`PgUp`/`PgDn`. Press `\` to choose among
Dark Pro, White Classic, Matrix Green, VSCode Dark, VSCode Light, Accessible
Dark, Soft Light, and High Contrast themes.

## Generate packets

Press `3` for Case and use the `F2` view drawer to open **Craft**. On
**Protocol**, press `Enter` and choose TCP, UDP, ICMP, ARP, or a named custom
protocol over TCP or UDP. The form shows fields for the selected protocol.

Move with `Tab`, `Shift+Tab`, or the arrow keys. Press `Enter` to edit an
address, port, or payload. Use `Ctrl+U` to clear the field, `Enter` to apply
the edit, or `Esc` to undo it. Press `Enter` on **Payload format** to interpret
the input as hex or UTF-8 text. Hex accepts contiguous bytes such as `badcaffe`,
spaced bytes, or a single `0x` prefix. An empty payload is zero bytes.

For an interface control document (ICD) with fixed payload fields, translate
the layout into a Packrat dissector `.toml` file in
`~/.config/packrat/dissectors/` (or `$XDG_CONFIG_HOME/packrat/dissectors/`).
Press `r` in the protocol picker to reload the list, then select the layout by
name. Packrat fills in the transport and destination port from the layout. You
can edit the ports and each payload field.

```toml
name = "Example Telemetry"
transport = "udp"
port = 9000

[[fields]]
name = "Message ID"
offset = 0
length = 2
display = "dec"

[[fields]]
name = "Tag"
offset = 2
length = 4
display = "ascii"
```

Offsets count from the TCP or UDP payload. Fields use hex, unsigned
big-endian decimal for lengths of 1, 2, or 4 bytes, space-separated decimal
bytes for other lengths, or ASCII. Empty fields and gaps are zero-filled.

Check the hex and ASCII preview before pressing `x` to add the packet to
local analysis. Use `PgUp` and `PgDn` to scroll the bytes. Craft runs inside
Packrat without sending traffic on a network interface.

## Preferences

Press `,` from any workspace. Use `j`/`k` to select a preference,
`Left`/`Right` to change it, and `Enter` to toggle or edit it. Preferences
include the theme, whether the packet cursor follows new traffic, startup
workspace, deterministic alert assistance, Guard mode, block timeout, active
block limit, kill-switch reset, and alert JSONL saving.

Enable **Save alerts as JSONL** in Preferences to append versioned Alert Center
records as newline-delimited JSON at `$XDG_DATA_HOME/packrat/alerts.jsonl`
(usually `~/.local/share/packrat/alerts.jsonl`). Each line has
`schema_version`, `record_type`, a per-run `session_id`, and an `alert` object.
New alerts, correlated updates, and analyst disposition changes are appended;
existing findings are not backfilled. The setting is off by default.

Theme, packet following, startup workspace, alert assistance, and the JSONL
export toggle are saved in
the platform configuration directory's `packrat/prefs.json`. Guard starts from
the command-line policy on each launch; changing Guard controls in Preferences
affects the current process only.

## Projects and Recovery

Press `P` to create or open an investigation project and `Ctrl+S` to update the
current project. Projects preserve notebook and tag state, the active filter,
Alert Center findings and analyst dispositions, automation mode, investigation
tray items, the last Guard simulation, and the active view.

Choose **Portable** to embed the retained packet snapshots needed to restore
packet and stream investigation context on another machine. Choose
**Lightweight** for a smaller operational-state file that does not embed packet
bytes. Project loading clears the current capture state before restoring the
saved investigation, preventing evidence from two cases from being mixed.

## First Investigation

1. Start capture and use Traffic > Packets.
2. Press `/`, enter an inspection filter, and press `Enter`.
3. Select a packet with `j`/`k`; press `m` to add it to the investigation
   tray or `Enter` to add it and open Investigate immediately.
4. Open Defense > Security to review the unified Alert Center. Use `[`/`]` for
   specialist detector and sensor-health views.
5. Use Graph to correlate hosts, flows, alerts, IOCs, credentials, and objects.
6. Press `X` to write a case bundle for handoff.

## Investigation Tray

The investigation tray retains typed context across workspaces. Press `M` on a
selected packet, flow, host, alert, carved object, graph node, or note to pin it.
The Alert Center also accepts lowercase `m`. Duplicate items are focused rather
than added twice, and `d` removes the active tray item.

The right-side Context Inspector follows the active tray item. Packet items use
the complete Headers, Bytes, Flow, Strings, Encrypted, Security, and Notes tool
set. Other item types show their retained host counters, alert reason and state,
object hash and YARA results, graph risk and evidence, or note metadata. If live
source data ages out, the tray entry remains visible and is marked unavailable
instead of displaying unrelated packet context.

For packet items, Investigate keeps one active packet while you move between Summary, Headers,
Bytes, Flow, Strings, Encrypted, Security, and Notes with `[`/`]`. Use `n`/`p`
to select another tray item without returning to live capture, `w` to show
or hide the tray, `d` to remove the active item, and `l` to return to the
packet list.

Press `=` to compare the active tray packet with the next packet item.
The comparison overlay omits capture time and frame number, then reports
changed/added/removed decoded fields and the first differing byte. `Esc` closes
the overlay without changing the active packet.

Headers is keyboard searchable. Press `/`, enter a field such as `tcp.seq`, and
press `Enter` to finish the search. Move with `j`/`k`; press `f` to apply a
supported field as a packet-list filter. Press `Enter` on a byte-backed field
to open Bytes at its exact packet offset.

Bytes highlights the selected byte in hexadecimal and ASCII and interprets the
same offset as unsigned and signed 8-bit data, big- and little-endian 16-bit
data, big-endian 32-bit data, bits, ASCII, and a 16-byte entropy window. Use
`h`/`l` for one byte, `j`/`k` for 16 bytes, `g`/`G` for the first or last byte,
`n`/`p` for another tray item, and `v` to return to live packets.

From Flow, press `s` to follow the reassembled TCP stream. Press `/` to search
printable payload bytes, `n`/`N` to move through matches, and `e` to export exact
`a-to-b` and `b-to-a` binary payload files. Reassembly buffers out-of-order
segments until gaps close, trims retransmissions/overlaps, handles sequence
wraparound, and delays FIN until preceding payload is complete.

## Packet Inspection Filters

Press `/` from most views to enter a display filter. Filters update the packet
list as you type.

```text
tcp
ip.src == 192.168.10.25
tcp.port == 443
udp.dstport in [53, 5353]
frame.len > 1400
dns.qname contains "example.net"
tcp and ip.dst == 10.0.0.10
not arp
vlan.id == 20
vlan.pcp >= 5
vlan.qinq == true
vlan.outer == 100
```

`tcp.port` and `udp.port` match either direction. `vlan.id` is the inner
customer VLAN; `vlan.outer` is the provider tag in a QinQ frame.

## Deep VLAN Inspection

Open Defense > Security and select VLAN Intelligence. It reports per-VLAN
traffic and reports tag stacks, DTP traffic, and MAC addresses seen on multiple
VLANs. Tags with VID 1 or PCP 7 are informational observations. Verify native
VLAN configuration and QoS policy on the switch before escalating either.

```text
vlan.id == 30 and ip.src == 10.30.0.5
vlan.qinq == true
vlan.outer == 200 and vlan.id == 30
vlan.pcp == 7
```

## Critical Incident Workflow

Packrat opens a red alert overlay for critical built-in penetration signatures
and user rules whose `Alert` action has `Critical` severity. Lower-severity
findings remain in Defense without interrupting the operator.

1. Read the detector, attacker, target, and evidence count.
2. Press `Enter` or `A` to open Analysis > Incident History.
3. Review retained conversation traffic and the detector summary.
4. Press `C` to acknowledge the reviewed alert.

Acknowledgement removes the active warning but preserves incident history.
EvidenceVault also freezes each critical incident once as PCAP, JSON metadata,
and NDJSON beneath the platform data directory's `packrat/evidence` folder.

## Alert Center

Defense > Security opens on the Alert Center. It combines IDS, ARP, exposure,
authentication, DNS, TLS, IOC, user-rule, credential-exposure, and VLAN
findings without discarding their specialist source data. Repeated output from
the same detector and conversation is correlated into one finding with a hit
count and first/last packet evidence.

| Key | Action |
|---|---|
| `j` / `k` | Select a finding |
| `f` | Cycle all, critical, high, medium, and low severity filters |
| `Enter` | Mark the selected finding as under review |
| `C` | Confirm the finding |
| `z` | Mark the finding benign |
| `K` | Record that containment was completed |
| `x` | Close the finding |
| `a` | Return to Alert Center from a specialist view |
| `e` | Open the raw IDS findings view |

These dispositions are operator review state; they do not silently alter rules
or firewall policy. Critical incidents continue to use the mandatory red review
overlay and TrafficLatch policy gates described below.

### Watch and Triage modes

Open Preferences and select Alert assistance to cycle these deterministic modes:

| Mode | Behavior |
|---|---|
| `Off` | Record findings for manual review |
| `Watch` | Automatically pin new high and critical findings to the investigation tray |
| `Triage` | Watch behavior plus severity-based priority and source-specific next-step recommendations |

Recommendations are fixed local policy text based on finding source and
severity. There is no AI/LLM inference, external analysis request, or firewall
action in Watch or Triage mode.

## TrafficLatch Containment

TrafficLatch is `monitor` by default and does not change firewall policy. Linux
operators may explicitly select one of these modes:

| Mode | Behavior |
|---|---|
| `monitor` | record the critical incident only |
| `preview` | record the validated action that would be attempted |
| `manual` | queue an action; press `x` in reviewed Incident History to approve |
| `auto` | request an expiring nftables block only after the automatic-response gate passes |

Start with preview and protect management addresses:

```bash
cargo run --features real-capture -- \
  --traffic-latch preview \
  --latch-seconds 300 \
  --protect-address 192.0.2.10 \
  --protect-address 2001:db8::10
```

After validating policies and nftables permissions, replace `preview` with
`manual` or `auto`. TrafficLatch rejects loopback, unspecified, multicast,
broadcast, and protected addresses. Applied entries expire automatically and
all decisions are included in case exports.

Automatic mode requires one of these gates before it applies a block:

- the matching critical user rule has `"auto_contain": true`
- Packrat has at least two independent pending critical detectors for the same
  attacker and target

If neither gate passes, the action stays pending and can still be approved
manually with `x` after incident review.

### Guard simulation and emergency stop

Press `r` in the Alert Center to evaluate all pending critical incidents as if
Guard were enabled. The simulation applies the same independent-signal gate,
address validation, protection list, expiry, and maximum-active-block policy,
but never calls nftables or a latch helper. The status line reports eligible,
pending, and rejected decisions.

Press `!` from any screen to engage the Guard kill switch. This immediately
forces TrafficLatch back to `monitor`, rejects future automatic or manually
approved actions, and asks the active backend to remove every unexpired block.
Successful revocations are audited as revoked. Failed revocations remain
visibly active until their configured expiry and continue to consume the active
block limit. Reset the switch explicitly from Preferences; reset does not
restore the previous Guard mode.

By default, Packrat applies approved Linux blocks with nftables from the TUI
process. For stricter privilege separation, start it with `--latch-helper PATH`.
The helper receives a JSON request on stdin and returns a JSON response on
stdout:

Block request:

```json
{ "address": "203.0.113.9", "expires_seconds": 300 }
```

Immediate revocation request:

```json
{ "address": "203.0.113.9", "expires_seconds": 300, "operation": "unblock" }
```

```json
{ "ok": true, "detail": "blocked 203.0.113.9 for 300 seconds" }
```

The helper should be a small local program with only the firewall privileges it
needs and must support both operations if immediate emergency revocation is
required. Packrat records successful and failed helper results in incident
action history.

Containment only affects traffic controlled by the host running Packrat. An
endpoint can constrain its own traffic; a gateway can constrain forwarded
traffic; a passive mirror port has no enforcement path. Use narrowly reviewed
critical rules and preview mode before production deployment.

## User Detection Rules

Rules are loaded from `~/.config/packrat/rules/`. This example creates a
critical incident for administrative-path access from an untrusted range:

```json
{
  "id": "external-admin-path",
  "name": "External administrative path access",
  "description": "Escalate untrusted requests to management paths.",
  "enabled": true,
  "auto_contain": false,
  "condition": {
    "And": [
      { "Contains": { "field": "src", "value": "198.51.100." } },
      { "Contains": { "field": "info", "value": "/admin" } }
    ]
  },
  "actions": [
    { "Alert": { "message": "Untrusted administrative access", "severity": "Critical" } },
    { "Tag": { "tag": "incident-candidate" } }
  ],
  "hits": 0
}
```

Open Rules with `R` and press `r` to reload. Conditions include `Contains`,
`Equals`, numeric `Num`, `And`, `Or`, and `Not`. Numeric fields include
`frame.len`, TCP/UDP ports, `port`, and `ip.ttl`. Test rules against a saved
PCAP or `--simulation` before enabling response actions.

## Defense Inspection

### Short-lived socket attribution

On Linux 5.8 or newer, build and install the separate eBPF collector:

```bash
./scripts/build-ebpf-socket-collector.sh
./target/release/packrat-socket-collector --check
sudo ./scripts/install-ebpf-socket-collector.sh
sudo systemctl daemon-reload
sudo systemctl enable --now packrat-socket-collector.service
```

Then add the event stream when starting Packrat:

```bash
./target/release/packrat --socket-events /run/packrat/socket-events.csv
```

The collector attaches to the TCP state, TCP accept, and UDP send/receive kernel
hooks, drops its load-time capabilities, and records PID, UID, process,
endpoint, and protocol fields. A
non-zero `eBPF lost` value means the kernel ring buffer could not reserve space;
the missing events cannot be reconstructed, so inspect system load before
relying on complete attribution. `/proc` polling continues to supplement the
event collector for established sockets.

Use `[`/`]` in Security to cycle detector and operational views:

- Stateful packet-integrity checks detect conflicting IPv4 fragments,
  bounded out-of-order IPv6 fragment reassembly, fragment floods, malformed TCP
  headers, conflicting TCP retransmissions, illegal flag combinations, and
  payload continuing after an observed reset.
- Scan correlation detects vertical, horizontal, NULL, FIN, Xmas, ICMP sweep,
  empty-UDP probe, and SYN-flood behavior over bounded time windows.
- IPv6 and Layer-2 checks validate Neighbor Discovery hop limits, track NDP
  binding changes, detect invalid or flooded Router Advertisements, excessive
  IPv6 extension chains, STP topology changes, and LLDP identity changes.
- Behavioral correlation reports periodic fixed-size C2 candidates,
  asymmetric or high-entropy outbound transfers, NXDOMAIN bursts, oversized
  DNS TXT traffic, direct public resolver use, administrative-service fan-out,
  and NTLM authentication fan-out.
- Protocol policy checks detect DHCP server changes and starvation, DNS
  transaction/question spoofing, HTTP request-framing ambiguities, and
  state-changing Modbus, DNP3, S7comm, and BACnet operations.

- SocketScope correlates Linux socket tables with PID, UID, process, command,
  and per-process packet/byte totals. For short-lived TCP and UDP sockets, run
  the optional Linux eBPF collector and start Packrat with
  `--socket-events /run/packrat/socket-events.csv`. Packrat imports appended
  rows without restarting and shows the collector's kernel-loss count in the
  SocketScope title.
- RouteLedger records process/host-to-destination routes. Press `l` to cycle
  Observe, Learn, and Detect Drift modes; press `y` to promote observations.
  Its baseline is `~/.config/packrat/route-baseline.json`.
- WirePulse passively measures DNS transaction and TCP handshake latency and
  labels the default gateway when Linux route data is available.
- NetRegistry enriches observed addresses from
  `~/.config/packrat/identity-map.csv`. Press `r` for an explicit WHOIS refresh.
  It also loads offline reputation rows from
  `~/.config/packrat/reputation-map.csv`.

The identity map uses `CIDR,ASN,organization` rows and longest-prefix matching:

```csv
# CIDR,ASN,organization
10.20.0.0/16,,Corporate laboratory
203.0.113.0/24,AS64500,Example transit
2001:db8:42::/48,AS64501,Example IPv6 edge
```

The reputation map uses `target,severity,label,source`. Targets may be an IP,
CIDR, JA4 value, or RatQ value. This is offline operator-supplied context; no
external reputation lookup runs during packet ingestion.

```csv
# target,severity,label,source
203.0.113.9,high,test sinkhole,lab blocklist
198.51.100.0/24,medium,partner watch range,change ticket 1842
ratq1_deadbeefcafe,medium,known QUIC client shape,malware lab
```

For explicit online or API-backed reputation checks, start Packrat with
`--reputation-helper PATH`. Select an address in NetRegistry and press `r`, or
select a TLS JA4 / QUIC RatQ row in Traffic > Encrypted and press `r`. The
helper receives JSON on stdin and returns JSON on stdout:

```json
{ "kind": "address", "target": "203.0.113.9" }
```

Fingerprint refreshes use the same shape with `"kind": "fingerprint"` and the
selected JA4 or RatQ value as `target`.

```json
{
  "ok": true,
  "severity": "high",
  "label": "listed by partner feed",
  "source": "partner-feed:2026-07-11"
}
```

Packrat caches the returned finding in the current case. Without
`--reputation-helper`, `r` keeps the older explicit WHOIS behavior for selected
public addresses in NetRegistry.

Socket event imports use this CSV shape:

```csv
# protocol,local_addr,local_port,remote_addr,remote_port,pid,uid,process,command
tcp,192.0.2.10,4444,198.51.100.7,443,4242,1000,curl,curl https://example.test
```

## Encrypted Traffic

Traffic > Encrypted switches between TLS and QUIC scope with `[`/`]`. TLS
ClientHello inspection includes SNI, ALPN, supported versions, cipher and
extension metadata, ECH-offered state, and JA4. QUIC scope reports invariant
header fields, version, connection IDs, packet type, address migration signals,
and a Packrat RatQ fingerprint built from visible invariant metadata. Press `r`
with `--reputation-helper` configured to refresh the selected JA4 or RatQ
reputation explicitly.

`--key-log` or `SSLKEYLOGFILE` loads TLS 1.2, TLS 1.3, and QUIC secret labels
and correlates available material by client random. `--tls-decrypt-helper PATH`
delegates authenticated TLS record decoding to a local helper. Packrat keeps one
helper process running and exchanges newline-delimited JSON request/response
pairs. Each request includes the flow id, packet number, client random, and TLS
record bytes; plaintext is retained only when the helper returns `ok: true`.

```json
{
  "flow_id": "192.0.2.10:50000-198.51.100.7:443",
  "packet_no": 42,
  "client_random": "001122...",
  "record_hex": "170303..."
}
```

The helper must write exactly one single-line JSON response for each request
and flush stdout. If the process exits or returns malformed JSON, Packrat drops
that response and starts a fresh helper process for a later record.

```json
{
  "ok": true,
  "content_type": "http",
  "plaintext_hex": "474554202f20485454502f312e31",
  "detail": "authenticated by helper"
}
```

`--quic-decode-helper PATH` delegates protected QUIC/HTTP3 decode to a local
helper. Packrat reuses one helper process and exchanges newline-delimited JSON
request/response pairs containing the connection id, packet number, and packet
bytes. Returned frame summaries are stored only when the helper returns `ok:
true`. The helper must flush one single-line response for each request.

```json
{
  "connection_id": "0102030405060708",
  "packet_no": 42,
  "packet_hex": "c000000001..."
}
```

```json
{
  "ok": true,
  "frames": [
    { "frame_type": "headers", "detail": "GET /" }
  ],
  "detail": "authenticated by helper"
}
```

## PCAP, Evidence, and Telemetry

Press `L` to import a PCAP through the normal analysis pipeline, `w` to record
capture, and `X` to export a JSON case bundle. Case exports include incidents,
evidence locations, process traffic, route drift, latency, identity enrichment,
and containment decisions.

Enable local telemetry only when needed:

```bash
cargo run --features real-capture -- --telemetry-listen 127.0.0.1:9477
curl http://127.0.0.1:9477/health
curl http://127.0.0.1:9477/metrics
```

The endpoint is unencrypted and unauthenticated, so bind it to loopback or put
it behind an appropriate local service boundary.

## Operational Notes

- Use a capture point that can see the relevant traffic; switched traffic
  requires a suitable endpoint, bridge, tap, or mirror configuration.
- Use an isolated test network for packet crafting, replay, scanning, and
  containment validation.
- Keep PCAPs, key logs, evidence, and case exports under organizational access
  and retention controls.
- A red alert is evidence requiring review, not proof by itself. Confirm packet
  context, target role, and signature or rule scope before escalating.
