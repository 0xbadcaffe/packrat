#![cfg(unix)]

use packrat_tui::net::{packet::Packet, parser::parse_ethernet};
use packrat_tui::storage::packet_archive::{ArchiveLimits, ArchiveWorker, PacketArchive};
use redis::{Connection, ConnectionAddr, ConnectionInfo, RedisConnectionInfo, cmd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    socket: PathBuf,
}

impl Server {
    fn start(binary: &Path, directory: &Path, aof: &str) -> Self {
        let socket = directory.join("redis.sock");
        let child = Command::new(binary)
            .args([
                "--port",
                "0",
                "--save",
                "",
                "--appendonly",
                aof,
                "--appendfsync",
                "everysec",
                "--auto-aof-rewrite-percentage",
                "0",
                "--maxmemory-policy",
                "noeviction",
                "--unixsocketperm",
                "700",
            ])
            .arg("--dir")
            .arg(directory)
            .arg("--unixsocket")
            .arg(&socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { child, socket };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(mut connection) = server.connect()
                && cmd("PING").query::<String>(&mut connection).is_ok()
            {
                return server;
            }
            assert!(Instant::now() < deadline, "Redis did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn connect(&self) -> redis::RedisResult<Connection> {
        redis::Client::open(ConnectionInfo {
            addr: ConnectionAddr::Unix(self.socket.clone()),
            redis: RedisConnectionInfo::default(),
        })?
        .get_connection_with_timeout(Duration::from_millis(200))
    }

    fn keys(&self) -> u64 {
        cmd("DBSIZE").query(&mut self.connect().unwrap()).unwrap()
    }

    fn stop(mut self) {
        let _ = cmd("SHUTDOWN")
            .arg("NOSAVE")
            .query::<()>(&mut self.connect().unwrap());
        assert!(self.child.wait().unwrap().success());
    }

    fn crash(mut self) {
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn redis_binary() -> PathBuf {
    std::env::var_os("PACKRAT_TEST_REDIS_SERVER")
        .map(PathBuf::from)
        .expect("set PACKRAT_TEST_REDIS_SERVER to the Redis 7.2+ binary")
}

fn packet(number: u64) -> Packet {
    let mut packet = parse_ethernet(&[0; 1440], number, number as f64);
    packet.bytes[14..22].copy_from_slice(&number.to_le_bytes());
    packet
}

fn record(writer: &ArchiveWorker, scope: &Arc<str>, packet: &Packet) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match writer.record_scoped(scope, packet) {
            Ok(()) => return,
            Err(error) => {
                assert!(
                    error.contains("sending on a full channel") && Instant::now() < deadline,
                    "{error}"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
#[ignore = "requires a local Redis 7.2+ binary supplied in PACKRAT_TEST_REDIS_SERVER"]
fn full_batches_survive_redis_restart_and_partial_buffers_stay_local() {
    let binary = redis_binary();
    let directory = tempfile::tempdir().unwrap();
    let archive_path = directory.path().join("archive");
    let scope: Arc<str> = "capture-a".into();
    let limits = ArchiveLimits::default();

    let server = Server::start(&binary, directory.path(), "yes");
    let mut writer =
        ArchiveWorker::open_redis(&archive_path, &server.socket, 2, limits, true).unwrap();
    for frame in 1..=16 {
        record(&writer, &scope, &packet(frame));
    }
    writer.finish().unwrap();
    drop(writer);
    assert_eq!(server.keys(), 0, "partial buffer must stay out of Redis");
    server.stop();

    let server = Server::start(&binary, directory.path(), "yes");
    let mut writer =
        ArchiveWorker::open_redis(&archive_path, &server.socket, 2, limits, true).unwrap();
    record(&writer, &scope, &packet(1)); // already staged before the restart
    for frame in 17..=1800 {
        record(&writer, &scope, &packet(frame));
    }
    writer.finish().unwrap();
    drop(writer);
    let keys = server.keys();
    assert!(keys > 1 && keys < 1800 * 2 + 1);
    assert_eq!(
        PacketArchive::open_readonly(&archive_path)
            .unwrap()
            .count()
            .unwrap(),
        1800
    );
    server.crash();

    let server = Server::start(&binary, directory.path(), "yes");
    assert_eq!(server.keys(), keys);
    {
        let mut archive = PacketArchive::open_readonly(&archive_path).unwrap();
        assert_eq!(archive.packet_ids(1797, 5).unwrap(), [1798, 1799, 1800]);
        for frame in [1, 16, 800, 1200, 1799, 1800] {
            assert_eq!(
                archive.packet(frame as i64).unwrap().bytes,
                packet(frame).bytes
            );
            assert_eq!(
                archive
                    .packet_for_capture(&scope, frame)
                    .unwrap()
                    .unwrap()
                    .bytes,
                packet(frame).bytes
            );
        }
        assert!(
            archive
                .packet_for_capture("capture-b", 1)
                .unwrap()
                .is_none()
        );
    }
    let mut writer =
        ArchiveWorker::open_redis(&archive_path, &server.socket, 4, limits, true).unwrap();
    for frame in [16, 1800, 1801] {
        record(&writer, &scope, &packet(frame));
    }
    writer.finish().unwrap();
    assert_eq!(
        PacketArchive::open_readonly(&archive_path)
            .unwrap()
            .count()
            .unwrap(),
        1801
    );
}

#[test]
#[ignore = "requires a local Redis 7.2+ binary supplied in PACKRAT_TEST_REDIS_SERVER"]
fn rejects_a_redis_instance_without_aof() {
    let binary = redis_binary();
    let directory = tempfile::tempdir().unwrap();
    let archive_path = directory.path().join("archive");
    let server = Server::start(&binary, directory.path(), "no");
    let result = ArchiveWorker::open_redis(
        &archive_path,
        &server.socket,
        2,
        ArchiveLimits::default(),
        false,
    );
    assert!(result.err().unwrap().contains("requires AOF"));
    assert!(!archive_path.join("flight-recorder.json").exists());
}

#[test]
#[ignore = "uses a local Redis 7.2+ binary to benchmark the full archive worker"]
fn compare_full_archive_workers() {
    let binary = redis_binary();
    let directory = tempfile::tempdir().unwrap();
    let server = Server::start(&binary, directory.path(), "yes");
    let scope: Arc<str> = "capture-bench".into();
    let limits = ArchiveLimits::default();
    let frames = 32_768;
    let packets: Vec<_> = (1..=frames).map(packet).collect();
    for trial in 0..3 {
        for backend in ["sqlite", "redis"] {
            let path = directory.path().join(format!("{backend}-{trial}"));
            let mut writer = if backend == "redis" {
                ArchiveWorker::open_redis(&path, &server.socket, 8, limits, false)
            } else {
                ArchiveWorker::open_with_limits(&path, limits)
            }
            .unwrap();
            let start = Instant::now();
            for packet in &packets {
                record(&writer, &scope, packet);
            }
            let submitted = start.elapsed().as_secs_f64();
            writer.finish().unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            assert_eq!(
                PacketArchive::open_readonly(&path)
                    .unwrap()
                    .count()
                    .unwrap(),
                frames
            );
            println!(
                "{backend} trial {}: {:.0} frames/s submitting, {:.0} frames/s including finish",
                trial + 1,
                frames as f64 / submitted,
                frames as f64 / elapsed
            );
        }
    }
}
