/* Linux benchmark. Run on the intended recorder filesystem.
 * cc -O3 benchmark-flight-recorder.c -o /tmp/packrat-recorder-bench -lsqlite3 -llmdb -luring
 * /tmp/packrat-recorder-bench
 */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <lmdb.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { FRAME_BYTES = 1440, FRAMES = 32768, BATCH = 256, RING_SLOTS = 4096 };
static unsigned char frames[BATCH][FRAME_BYTES];
static unsigned char received[BATCH][FRAME_BYTES];

static void check(int condition, const char *operation) {
    if (!condition) {
        fprintf(stderr, "%s failed\n", operation);
        exit(EXIT_FAILURE);
    }
}

static double seconds(void) {
    struct timespec time;
    check(clock_gettime(CLOCK_MONOTONIC, &time) == 0, "monotonic clock");
    return time.tv_sec + time.tv_nsec / 1e9;
}

static void rate(const char *label, double elapsed) {
    printf("%-25s %9.0f frames/s %7.2f us/frame\n",
           label, FRAMES / elapsed, elapsed * 1e6 / FRAMES);
}

static void sqlite_index(void) {
    const int payload = open("packets.bin", O_CREAT | O_EXCL | O_WRONLY, 0600);
    check(payload >= 0, "open payload");
    sqlite3 *db;
    sqlite3_stmt *insert;
    check(sqlite3_open_v2("index.sqlite", &db,
          SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK, "open SQLite");
    check(sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"
          "CREATE TABLE packet (id INTEGER PRIMARY KEY, offset INTEGER, size INTEGER);",
          NULL, NULL, NULL) == SQLITE_OK, "configure SQLite");
    check(sqlite3_prepare_v2(db, "INSERT INTO packet VALUES (?1,?2,?3)", -1, &insert, NULL)
          == SQLITE_OK, "prepare SQLite");
    const double start = seconds();
    for (int base = 0; base < FRAMES; base += BATCH) {
        check(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK, "begin SQLite");
        for (int i = 0; i < BATCH; i++) {
            const int frame = base + i;
            sqlite3_bind_int(insert, 1, frame);
            sqlite3_bind_int64(insert, 2, (sqlite3_int64)frame * FRAME_BYTES);
            sqlite3_bind_int(insert, 3, FRAME_BYTES);
            check(sqlite3_step(insert) == SQLITE_DONE, "insert SQLite");
            sqlite3_reset(insert);
        }
        check(write(payload, frames, sizeof frames) == sizeof frames, "append payload");
        check(fdatasync(payload) == 0, "sync payload");
        check(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "commit SQLite");
    }
    sqlite3_finalize(insert);
    check(sqlite3_close(db) == SQLITE_OK && close(payload) == 0, "close SQLite recorder");
    rate("SQLite WAL + raw file", seconds() - start);
    check(unlink("index.sqlite") == 0 && unlink("packets.bin") == 0, "remove SQLite files");
}

static void lmdb_blob(void) {
    MDB_env *env;
    check(mdb_env_create(&env) == MDB_SUCCESS, "create LMDB");
    check(mdb_env_set_mapsize(env, 256 * 1024 * 1024) == MDB_SUCCESS, "size LMDB");
    check(mdb_env_open(env, "frames.lmdb", MDB_NOSUBDIR, 0600) == MDB_SUCCESS, "open LMDB");
    const double start = seconds();
    for (int base = 0; base < FRAMES; base += BATCH) {
        MDB_txn *txn;
        MDB_dbi table;
        check(mdb_txn_begin(env, NULL, 0, &txn) == MDB_SUCCESS, "begin LMDB");
        check(mdb_dbi_open(txn, NULL, 0, &table) == MDB_SUCCESS, "open LMDB table");
        for (int i = 0; i < BATCH; i++) {
            uint64_t number = htobe64((uint64_t)(base + i));
            MDB_val key = {sizeof number, &number}, value = {FRAME_BYTES, frames[i]};
            check(mdb_put(txn, table, &key, &value, MDB_APPEND) == MDB_SUCCESS, "append LMDB");
        }
        check(mdb_txn_commit(txn) == MDB_SUCCESS, "commit LMDB");
    }
    mdb_env_close(env);
    rate("LMDB packet blobs", seconds() - start);
    check(unlink("frames.lmdb") == 0 && unlink("frames.lmdb-lock") == 0, "remove LMDB files");
}

static void uring_transfer(struct io_uring *ring, int fd, int slot, int writing, int batch_io) {
    const int requests = batch_io ? 1 : BATCH;
    const int length = batch_io ? sizeof frames : FRAME_BYTES;
    for (int i = 0; i < requests; i++) {
        struct io_uring_sqe *sqe = io_uring_get_sqe(ring);
        check(sqe != NULL, "get SQE");
        off_t offset = (off_t)(slot + i) * FRAME_BYTES;
        if (writing)
            io_uring_prep_write(sqe, fd, frames[i], length, offset);
        else
            io_uring_prep_read(sqe, fd, received[i], length, offset);
    }
    check(io_uring_submit(ring) == requests, "submit io_uring batch");
    for (int i = 0; i < requests; i++) {
        struct io_uring_cqe *cqe;
        check(io_uring_wait_cqe(ring, &cqe) == 0 && cqe->res == length, "complete ring I/O");
        io_uring_cqe_seen(ring, cqe);
    }
}

static void overflow(int use_uring, int batch_io) {
    int fd = open("overflow.bin", O_CREAT | O_EXCL | O_RDWR, 0600);
    check(fd >= 0 && unlink("overflow.bin") == 0, "open temporary ring");
    const size_t capacity = RING_SLOTS * FRAME_BYTES;
    check(posix_fallocate(fd, 0, capacity) == 0, "allocate ring");
    struct io_uring ring;
    unsigned char *map = NULL;
    if (use_uring) {
        int result = io_uring_queue_init(BATCH, &ring, 0);
        if (result < 0) {
            printf("io_uring unavailable: %s\n", strerror(-result));
            close(fd);
            return;
        }
    } else {
        map = mmap(NULL, capacity, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        check(map != MAP_FAILED, "map ring");
    }
    const double start = seconds();
    for (int base = 0; base < FRAMES; base += BATCH) {
        const int slot = base % RING_SLOTS;
        if (use_uring) {
            uring_transfer(&ring, fd, slot, 1, batch_io);
            uring_transfer(&ring, fd, slot, 0, batch_io);
        } else if (batch_io) {
            memcpy(map + slot * FRAME_BYTES, frames, sizeof frames);
            memcpy(received, map + slot * FRAME_BYTES, sizeof received);
        } else {
            for (int i = 0; i < BATCH; i++)
                memcpy(map + (slot + i) * FRAME_BYTES, frames[i], FRAME_BYTES);
            for (int i = 0; i < BATCH; i++)
                memcpy(received[i], map + (slot + i) * FRAME_BYTES, FRAME_BYTES);
        }
        check(memcmp(received, frames, sizeof frames) == 0, "verify ring round trip");
    }
    const char *label = use_uring
        ? (batch_io ? "io_uring batch R/W" : "io_uring frame R/W")
        : (batch_io ? "mmap batch R/W" : "mmap frame R/W");
    rate(label, seconds() - start);
    if (use_uring)
        io_uring_queue_exit(&ring);
    else
        check(munmap(map, capacity) == 0, "unmap ring");
    check(close(fd) == 0, "close ring");
}

int main(void) {
    char directory[] = "packrat-recorder-bench.XXXXXXXX";
    umask(077);
    check(mkdtemp(directory) != NULL && chdir(directory) == 0, "create benchmark directory");
    for (int frame = 0; frame < BATCH; frame++)
        for (int byte = 0; byte < FRAME_BYTES; byte++)
            frames[frame][byte] = (unsigned char)(frame + 53 * byte);
    sqlite_index();
    lmdb_blob();
    overflow(0, 0);
    overflow(1, 0);
    overflow(0, 1);
    overflow(1, 1);
    check(chdir("..") == 0 && rmdir(directory) == 0, "remove benchmark directory");
    return 0;
}
