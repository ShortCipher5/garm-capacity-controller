/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "prestate-guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdbool.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <linux/memfd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>

#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
static const char archive_bytes[] = "synthetic artifact, not a Debian package";

static const char status[] = "Package: fixture\nStatus: install ok installed\n";

static void
put(int dir, const char *name, const char *text)
{
    int f = openat(dir, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    assert(f >= 0);
    assert(write(f, text, strlen(text)) == (ssize_t)strlen(text));
    assert(close(f) == 0);
}

static uint64_t
now_boot(void)
{
    struct timespec t;
    assert(clock_gettime(CLOCK_BOOTTIME, &t) == 0 && t.tv_sec >= 0);
    return (uint64_t)t.tv_sec * 1000000000U + (uint64_t)t.tv_nsec;
}

static int
set_lock(int fd)
{
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    return fcntl(fd, F_SETLK, &lock);
}

static void
expect_contender(int fd, int blocked)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        int ret = set_lock(fd);
        _exit(blocked ? !(ret == -1 && (errno == EACCES || errno == EAGAIN)) : ret != 0);
    }
    int state;
    assert(waitpid(child, &state, 0) == child);
    assert(WIFEXITED(state) && WEXITSTATUS(state) == 0);
}

extern bool modstatdb_can_lock(void);
extern void garm_fixture_call_native_db_open(void);
extern void garm_fixture_call_native_trigger_start(void);
extern void garm_fixture_call_native_trigger_record(void);
extern void garm_fixture_call_native_trigger_awaiter(void);
extern void garm_fixture_call_native_trigger_file(void);
extern void garm_fixture_call_native_trigger_recovery(void);
extern void garm_fixture_call_native_trigger_registry(void);
extern void garm_fixture_call_native_trigger_interest(void);
extern void garm_fixture_call_native_trigger_run(void);

static void
expect_stage_abort(void (*call)(void))
{
    pid_t p = fork();
    assert(p >= 0);
    if (!p) {
        const struct rlimit limit = {0, 0};
        assert(setrlimit(RLIMIT_CORE, &limit) == 0);
        call();
        _exit(0);
    }
    int state;
    assert(waitpid(p, &state, 0) == p && WIFSIGNALED(state) && WTERMSIG(state) == SIGABRT);
}

static int
new_archive(const char *data, bool seal, bool readonly)
{
    int write_fd = memfd_create("synthetic-bridge-package", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    assert(write_fd >= 0 && write(write_fd, data, strlen(data)) == (ssize_t)strlen(data));
    if (seal)
        assert(fcntl(write_fd, F_ADD_SEALS, F_SEAL_EXEC | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    if (!readonly)
        return write_fd;
    char path[64];
    assert(snprintf(path, sizeof(path), "/proc/self/fd/%d", write_fd) > 0);
    int reader = open(path, O_RDONLY | O_CLOEXEC);
    assert(reader >= 0 && close(write_fd) == 0);
    assert(lseek(reader, 1, SEEK_SET) == 1);
    return reader;
}

struct continuation_fixture {
    struct garm_bridge_prestate *expected;
    struct garm_bridge_archive *archive;
    int calls;
    int result;
    int substitute;
};

static int
during_native_adoption(int archive, void *arg)
{
    struct continuation_fixture *c = arg;
    struct garm_bridge_prestate *e = c->expected;
    c->calls++;
    assert(archive == c->archive->fd && lseek(archive, 0, SEEK_CUR) == 1);
    char received[sizeof(archive_bytes) - 1];
    assert(pread(archive, received, sizeof(received), 0) == (ssize_t)sizeof(received));
    assert(memcmp(received, archive_bytes, sizeof(received)) == 0);
    assert(garm_bridge_dpkg_stage_current(e->db_lock, e->triggers_lock));
    assert(garm_bridge_trigger_stage_current(e->triggers_lock));
    assert(!garm_bridge_dpkg_stage_current(e->triggers_lock, e->db_lock));
    assert(!modstatdb_can_lock());
    expect_stage_abort(garm_fixture_call_native_db_open);
    expect_stage_abort(garm_fixture_call_native_trigger_start);
    expect_stage_abort(garm_fixture_call_native_trigger_record);
    expect_stage_abort(garm_fixture_call_native_trigger_awaiter);
    expect_stage_abort(garm_fixture_call_native_trigger_file);
    expect_stage_abort(garm_fixture_call_native_trigger_recovery);
    expect_stage_abort(garm_fixture_call_native_trigger_registry);
    expect_stage_abort(garm_fixture_call_native_trigger_interest);
    expect_stage_abort(garm_fixture_call_native_trigger_run);
    assert(garm_bridge_dpkg_stage_continue(e, c->archive, during_native_adoption, c) == EINVAL);
    expect_contender(e->db_lock, 1);
    expect_contender(e->triggers_lock, 1);
    pid_t child = fork();
    assert(child >= 0);
    if (!child)
        _exit(garm_bridge_dpkg_stage_current(e->db_lock, e->triggers_lock) != 0);
    int state;
    assert(waitpid(child, &state, 0) == child && WIFEXITED(state) && WEXITSTATUS(state) == 0);
    if (c->substitute >= 0)
        assert(dup3(c->substitute, archive, O_CLOEXEC) == archive);
    return c->result;
}

int
main(void)
{
    char folder[] = "./locked-fixture.XXXXXX";
    assert(mkdtemp(folder));
    int root = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root >= 0);
    assert(mkdirat(root, "triggers", 0700) == 0);
    assert(mkdirat(root, "updates", 0700) == 0);
    int triggers = openat(root, "triggers", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int updates = openat(root, "updates", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(triggers >= 0 && updates >= 0);
    put(root, "lock", "lock sentinel");
    put(triggers, "Lock", "trigger sentinel");
    put(triggers, "Unincorp", "");
    put(root, "status", status);
    struct stat identity;
    assert(fstat(root, &identity) == 0);
    struct garm_bridge_prestate e = {
        .db_dir = root, .db_lock = openat(root, "lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC),
        .triggers_dir = triggers, .triggers_lock = openat(triggers, "Lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC),
        .uid = getuid(), .db_device = (uint64_t)identity.st_dev, .db_inode = (uint64_t)identity.st_ino,
        .boot_deadline_ns = now_boot() + 10000000000U,
    };
    assert(e.db_lock >= 0 && e.triggers_lock >= 0);
    assert(EVP_Digest(status, strlen(status), e.status_sha256, NULL, EVP_sha256(), NULL) == 1);
    assert(garm_bridge_prestate_lock(&e) == 0);
    expect_contender(e.db_lock, 1);
    expect_contender(e.triggers_lock, 1);
    assert(garm_bridge_prestate_unlock(&e) == 0);
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);

    struct garm_bridge_archive archive = {
        .fd = new_archive(archive_bytes, true, true),
        .size = sizeof(archive_bytes) - 1,
    };
    assert(EVP_Digest(archive_bytes, archive.size, archive.sha256, NULL, EVP_sha256(), NULL) == 1);
    struct continuation_fixture c = {.expected = &e, .archive = &archive, .substitute = -1};
    assert(garm_bridge_dpkg_stage_continue(&e, &archive, during_native_adoption, &c) == 0);
    assert(c.calls == 1 && !garm_bridge_dpkg_stage_current(e.db_lock, e.triggers_lock));
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);
    c.result = ECANCELED;
    assert(garm_bridge_dpkg_stage_continue(&e, &archive, during_native_adoption, &c) == ECANCELED);
    assert(c.calls == 2 && !garm_bridge_trigger_stage_current(e.triggers_lock));
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);

    struct garm_bridge_archive invalid = archive;
    invalid.sha256[0] ^= 1;
    assert(garm_bridge_dpkg_stage_continue(&e, &invalid, during_native_adoption, &c) != 0);
    invalid = archive;
    invalid.size--;
    assert(garm_bridge_dpkg_stage_continue(&e, &invalid, during_native_adoption, &c) != 0);
    invalid = archive;
    invalid.fd = new_archive(archive_bytes, false, true);
    assert(garm_bridge_dpkg_stage_continue(&e, &invalid, during_native_adoption, &c) != 0);
    assert(close(invalid.fd) == 0);
    invalid.fd = new_archive(archive_bytes, true, false);
    assert(garm_bridge_dpkg_stage_continue(&e, &invalid, during_native_adoption, &c) != 0);
    assert(close(invalid.fd) == 0);
    invalid.fd = dup(e.db_lock);
    assert(invalid.fd >= 0);
    assert(garm_bridge_dpkg_stage_continue(&e, &invalid, during_native_adoption, &c) != 0);
    assert(close(invalid.fd) == 0);
    assert(c.calls == 2 && lseek(archive.fd, 0, SEEK_CUR) == 1);
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);

    /* Even an identically sealed replacement is not the same descriptor
     * custody. A deliberate fixture callback violation fails after return. */
    c.substitute = new_archive(archive_bytes, true, true);
    c.result = 0;
    assert(garm_bridge_dpkg_stage_continue(&e, &archive, during_native_adoption, &c) == ESTALE);
    assert(close(c.substitute) == 0);
    c.substitute = -1;
    assert(c.calls == 3 && !garm_bridge_dpkg_stage_current(e.db_lock, e.triggers_lock));
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);

    int ready[2], release[2];
    assert(pipe(ready) == 0 && pipe(release) == 0);
    pid_t writer = fork();
    assert(writer >= 0);
    if (!writer) {
        char token;
        assert(set_lock(e.triggers_lock) == 0);
        assert(write(ready[1], "1", 1) == 1);
        assert(read(release[0], &token, 1) == 1);
        _exit(0);
    }
    char token;
    assert(read(ready[0], &token, 1) == 1);
    assert(garm_bridge_prestate_lock(&e) != 0);
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 1);
    assert(write(release[1], "1", 1) == 1 && waitpid(writer, NULL, 0) == writer);
    close(ready[0]); close(ready[1]); close(release[0]); close(release[1]);

    e.boot_deadline_ns = now_boot() - 1;
    assert(garm_bridge_prestate_lock(&e) != 0);
    e.boot_deadline_ns = now_boot() + 10000000000U;
    put(root, "status", "modified");
    assert(garm_bridge_prestate_lock(&e) != 0);
    assert(garm_bridge_dpkg_stage_continue(&e, &archive, during_native_adoption, &c) != 0);
    assert(c.calls == 3);
    put(root, "status", status);
    put(triggers, "Unincorp", "deferred fixture");
    assert(garm_bridge_prestate_lock(&e) != 0);
    put(triggers, "Unincorp", "");
    put(updates, "0000", "pending fixture");
    assert(garm_bridge_prestate_lock(&e) != 0);
    assert(unlinkat(updates, "0000", 0) == 0);
    expect_contender(e.db_lock, 0);
    expect_contender(e.triggers_lock, 0);
    assert(renameat(root, "lock", root, "old-lock") == 0);
    put(root, "lock", "replacement");
    assert(garm_bridge_prestate_lock(&e) != 0);
    assert(unlinkat(root, "lock", 0) == 0 && renameat(root, "old-lock", root, "lock") == 0);
    assert(garm_bridge_prestate_lock(&e) == 0);
    assert(garm_bridge_prestate_unlock(&e) == 0);
    char sentinel[13];
    assert(pread(e.db_lock, sentinel, sizeof(sentinel), 0) == sizeof(sentinel));
    assert(memcmp(sentinel, "lock sentinel", sizeof(sentinel)) == 0);

    assert(close(archive.fd) == 0);
    close(e.db_lock);
    close(e.triggers_lock);
    assert(unlinkat(root, "lock", 0) == 0 && unlinkat(root, "status", 0) == 0);
    assert(unlinkat(triggers, "Lock", 0) == 0 && unlinkat(triggers, "Unincorp", 0) == 0);
    close(updates);
    close(triggers);
    assert(unlinkat(root, "updates", AT_REMOVEDIR) == 0 && unlinkat(root, "triggers", AT_REMOVEDIR) == 0);
    close(root);
    assert(rmdir(folder) == 0);
    puts("native prestate fixture: PASS");
}
