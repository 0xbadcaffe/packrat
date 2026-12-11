use super::*;
use crate::engine::PacketDisposition;
use std::collections::VecDeque;
use std::time::Instant;

const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(50);

pub(super) fn run(
    shared: ReadCore,
    limits: WorkerLimits,
    commands: Receiver<Command>,
    output: SyncSender<WorkerEvent>,
    cancel: Arc<AtomicBool>,
    monitor: &WorkerMonitor,
    event_ready: &tokio::sync::Notify,
) -> Result<(), String> {
    let mut history = VecDeque::<Packet>::new();
    let mut history_bytes = 0usize;
    let mut generation = 0;
    let mut sequence = 0;
    let mut analyzed = 0;
    let mut skipped = 0;
    let mut dirty = false;
    let mut next_snapshot = Instant::now() + SNAPSHOT_INTERVAL;
    let mut response_eligible = true;
    loop {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let command = match commands.recv_timeout(Duration::from_millis(20)) {
            Ok(command) => command,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if dirty {
                    let core = shared.0.lock().map_err(|_| "Analysis state poisoned")?;
                    publish(&core, monitor, generation, sequence, analyzed, skipped);
                    next_snapshot = Instant::now() + SNAPSHOT_INTERVAL;
                    dirty = false;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut core = shared.0.lock().map_err(|_| "Analysis state poisoned")?;
        let event = match command {
            Command::Packet {
                generation: submitted,
                sequence: number,
                packet,
                live,
            } => {
                if submitted != generation {
                    return Err("Packet crossed an analysis generation boundary".into());
                }
                response_eligible &= live;
                let mut analysis = core.analyze_with_history(&packet, history.iter().cloned());
                if analysis.disposition == PacketDisposition::Analyzed {
                    analyzed += 1;
                } else {
                    skipped += 1;
                }
                sequence = number;
                let packet_no = packet.no;
                let alert_frames = evidence::alert_frames(&core, &analysis, &packet, &history);
                analysis.retained_evidence.clear();
                if analysis.disposition == PacketDisposition::Analyzed {
                    history_bytes += packet.bytes.len();
                    history.push_back(packet);
                }
                while history.len() > limits.history_packets || history_bytes > limits.history_bytes
                {
                    if let Some(packet) = history.pop_front() {
                        history_bytes -= packet.bytes.len();
                    } else {
                        break;
                    }
                }
                dirty = true;
                WorkerEvent::Packet {
                    generation,
                    sequence,
                    packet_no,
                    live: live && response_eligible,
                    analysis,
                    alert_frames,
                }
            }
            Command::Inspect {
                generation: submitted,
                request_id,
                stream_id,
            } => {
                let result = if submitted == generation {
                    core.inspection_snapshot(&stream_id, generation, sequence)
                        .ok_or_else(|| "Requested stream is no longer retained".into())
                } else {
                    Err("Inspection belongs to an expired generation".into())
                };
                WorkerEvent::Inspection {
                    generation,
                    request_id,
                    result,
                }
            }
            Command::InspectHttp3 {
                generation: submitted,
                request_id,
                packet_no,
            } => {
                let result = if submitted == generation {
                    let tracker = &core.quic_scope.http3;
                    tracker
                        .connection_for_packet(packet_no)
                        .and_then(|id| {
                            Some(Http3InspectionSnapshot {
                                generation,
                                sequence,
                                packet_no,
                                revision: tracker.connection_revision(id)?,
                                conversation: Arc::new(tracker.conversation(id)?),
                            })
                        })
                        .ok_or_else(|| {
                            "No authenticated HTTP/3 evidence is retained for this packet".into()
                        })
                } else {
                    Err("HTTP/3 inspection belongs to an expired generation".into())
                };
                WorkerEvent::Http3Inspection {
                    generation,
                    request_id,
                    result,
                }
            }
            Command::Clear { generation: next, capture_id } => {
                if next != generation + 1 {
                    return Err("Invalid analysis clear generation".into());
                }
                generation = next;
                core.clear();
                core.alert_center.capture_id = capture_id;
                history.clear();
                history_bytes = 0;
                analyzed = 0;
                skipped = 0;
                response_eligible = true;
                publish(&core, monitor, generation, sequence, analyzed, skipped);
                next_snapshot = Instant::now() + SNAPSHOT_INTERVAL;
                dirty = false;
                continue;
            }
            Command::Update {
                generation: submitted,
                request_id,
                apply,
            } => {
                let result = if submitted == generation {
                    apply(&mut core)
                } else {
                    Err("Update belongs to an expired generation".into())
                };
                dirty = true;
                WorkerEvent::Updated {
                    generation,
                    request_id,
                    result,
                }
            }
        };
        let mut pending_alerts = core.alert_center.drain_pending_exports();
        let writer = if pending_alerts.is_empty() { None } else { core.alert_jsonl_writer.clone() };
        if writer.is_none() && core.alert_save_error.is_some() {
            core.alert_write_backlog.extend(std::mem::take(&mut pending_alerts));
        }
        if dirty && Instant::now() >= next_snapshot {
            publish(&core, monitor, generation, sequence, analyzed, skipped);
            next_snapshot = Instant::now() + SNAPSHOT_INTERVAL;
            dirty = false;
        }
        drop(core);
        // Keep append ordering on this worker, but let readers inspect the core during file I/O.
        if let Some(writer) = writer {
            let result = writer.lock().map_err(|_| "Alert writer state poisoned".to_owned())
                .and_then(|mut writer| writer.append_alerts(&pending_alerts));
            if let Err(error) = result {
                let mut core = shared.0.lock().map_err(|_| "Analysis state poisoned")?;
                if core.alert_jsonl_writer.as_ref().is_some_and(|active| Arc::ptr_eq(active, &writer)) {
                    core.record_alert_save_failure(error);
                    core.alert_jsonl_writer = None;
                    core.alert_write_backlog.extend(pending_alerts);
                }
            }
        }
        if !send(&output, event, &cancel) {
            break;
        }
        event_ready.notify_one();
    }
    let core = shared.0.lock().map_err(|_| "Analysis state poisoned")?;
    publish(&core, monitor, generation, sequence, analyzed, skipped);
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/worker_alert_persistence_tests.rs"]
mod tests;

fn publish(
    core: &AnalysisCore,
    monitor: &WorkerMonitor,
    generation: u64,
    sequence: u64,
    analyzed: u64,
    skipped: u64,
) {
    let snapshot = Arc::new(AnalysisSnapshot::capture(
        core, generation, sequence, analyzed, skipped,
    ));
    *monitor
        .latest
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = snapshot;
}

fn send(output: &SyncSender<WorkerEvent>, mut event: WorkerEvent, cancel: &AtomicBool) -> bool {
    loop {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        match output.try_send(event) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(pending)) => {
                event = pending;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
