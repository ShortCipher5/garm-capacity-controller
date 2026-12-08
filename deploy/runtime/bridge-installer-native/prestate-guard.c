/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "prestate-guard.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

/* Absolute bound on the exact observed native status bytes, not a tunable
 * from a wire request. A future launcher supplies a bounded boot deadline.
 */
#define GARM_STATUS_MAX (64U * 1024U * 1024U)
/* Matches verifiedBridgePackageMaxSize and bridgeDPKGWorkerRequestSeals. */
#define GARM_ARCHIVE_MAX (64U * 1024U * 1024U)
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#define GARM_ARCHIVE_SEALS (F_SEAL_EXEC | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)

static bool
live(uint64_t deadline)
{
    struct timespec t;
    if (deadline == 0 || clock_gettime(CLOCK_BOOTTIME, &t) != 0 ||
        t.tv_sec < 0 || (uint64_t)t.tv_sec > UINT64_MAX / 1000000000U - 1)
        return false;
    return (uint64_t)t.tv_sec * 1000000000U + (uint64_t)t.tv_nsec < deadline;
}

static int
set_lock(int fd, short type)
{
    struct flock fl = {.l_type = type, .l_whence = SEEK_SET};
    return fcntl(fd, F_SETLK, &fl) == 0 ? 0 : errno;
}

static bool
same_times(struct timespec a, struct timespec b)
{
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static bool
same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
           a->st_gid == b->st_gid && a->st_nlink == b->st_nlink;
}

static bool
stable(const struct stat *a, const struct stat *b)
{
    return same(a, b) && a->st_size == b->st_size &&
           same_times(a->st_ctim, b->st_ctim) &&
           same_times(a->st_mtim, b->st_mtim);
}

static bool
owned(const struct stat *st, uid_t uid, bool dir)
{
    return st->st_uid == uid && !(st->st_mode & 0022) &&
           (dir ? S_ISDIR(st->st_mode) : (S_ISREG(st->st_mode) && st->st_nlink == 1));
}

static bool
matches(int parent, const char *name, int fd, uid_t uid, dev_t dev, bool dir, struct stat *held)
{
    struct stat named;
    return fstat(fd, held) == 0 &&
           fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           owned(held, uid, dir) && held->st_dev == dev && same(held, &named);
}

/* Opening or closing a duplicate lock inode would release process-owned fcntl
 * custody. All untrusted stat checks therefore happen before opening other
 * files, and names are checked again afterwards. Ancestor directory custody
 * is a separate launcher precondition (an untrusted actor cannot rename
 * entries in these directories). A root operator is outside that guarantee.
 */
static bool
identity(const struct garm_bridge_prestate *e, struct stat *root)
{
    struct stat db_lock, triggers, triggers_lock;
    return e && e->db_device && e->db_inode && fstat(e->db_dir, root) == 0 &&
           owned(root, e->uid, true) && (uint64_t)root->st_dev == e->db_device &&
           (uint64_t)root->st_ino == e->db_inode &&
           matches(e->db_dir, "lock", e->db_lock, e->uid, root->st_dev, false, &db_lock) &&
           matches(e->db_dir, "triggers", e->triggers_dir, e->uid, root->st_dev, true, &triggers) &&
           matches(e->triggers_dir, "Lock", e->triggers_lock, e->uid, root->st_dev, false, &triggers_lock) &&
           db_lock.st_ino != triggers_lock.st_ino;
}

static bool
unincorp_empty(const struct garm_bridge_prestate *e, dev_t device)
{
    struct stat st;
    return fstatat(e->triggers_dir, "Unincorp", &st, AT_SYMLINK_NOFOLLOW) == 0 &&
           st.st_dev == device && owned(&st, e->uid, false) && st.st_size == 0;
}

static bool
updates_empty(const struct garm_bridge_prestate *e, dev_t device)
{
    struct stat before, after, path_after;
    if (fstatat(e->db_dir, "updates", &before, AT_SYMLINK_NOFOLLOW) != 0 ||
        !owned(&before, e->uid, true) || before.st_dev != device)
        return false;
    int fd = openat(e->db_dir, "updates", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return false;
    }
    bool ok = matches(e->db_dir, "updates", fd, e->uid, device, true, &after) && stable(&before, &after);
    while (ok) {
        errno = 0;
        struct dirent *entry = readdir(d);
        if (!entry) {
            ok = errno == 0;
            break;
        }
        ok = live(e->boot_deadline_ns) &&
             (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."));
    }
    ok = ok && fstat(fd, &after) == 0 &&
         fstatat(e->db_dir, "updates", &path_after, AT_SYMLINK_NOFOLLOW) == 0 &&
         stable(&before, &after) && stable(&after, &path_after);
    return closedir(d) == 0 && ok;
}

static bool
status_matches(const struct garm_bridge_prestate *e, dev_t device, int fd)
{
    struct stat before, after, alias;
    if (!matches(e->db_dir, "status", fd, e->uid, device, false, &before) ||
        before.st_size <= 0 || before.st_size > GARM_STATUS_MAX)
        return false;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    bool ok = md && matches(e->db_dir, "status", fd, e->uid, device, false, &after) &&
              stable(&before, &after) && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1;
    unsigned char buffer[16384], digest[GARM_BRIDGE_SHA256_LEN];
    unsigned int len = 0;
    off_t at = 0;
    while (ok && at < before.st_size) {
        size_t count = (size_t)(before.st_size - at);
        if (count > sizeof(buffer))
            count = sizeof(buffer);
        if (!live(e->boot_deadline_ns)) {
            ok = false;
            break;
        }
        ssize_t n = pread(fd, buffer, count, at);
        ok = n == (ssize_t)count && EVP_DigestUpdate(md, buffer, count) == 1;
        at += (off_t)count;
    }
    ok = ok && EVP_DigestFinal_ex(md, digest, &len) == 1 && len == sizeof(digest) &&
         CRYPTO_memcmp(digest, e->status_sha256, sizeof(digest)) == 0 &&
         fstat(fd, &after) == 0 &&
         fstatat(e->db_dir, "status", &alias, AT_SYMLINK_NOFOLLOW) == 0 &&
         stable(&before, &after) && stable(&before, &alias);
    EVP_MD_CTX_free(md);
    return ok;
}

int
garm_bridge_prestate_lock(const struct garm_bridge_prestate *e)
{
    struct stat root;
    if (!identity(e, &root) || !live(e->boot_deadline_ns))
        return EINVAL;
    /* Open the status fd before taking locks. Verify its distinct inode once
     * before the locks are held; the open fd cannot be rebound to an alias. */
    int status = openat(e->db_dir, "status", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (status < 0)
        return errno;
    struct stat state, first, second;
    int err = EINVAL;
    if (!matches(e->db_dir, "status", status, e->uid, root.st_dev, false, &state) ||
        fstat(e->db_lock, &first) != 0 || fstat(e->triggers_lock, &second) != 0 ||
        state.st_ino == first.st_ino || state.st_ino == second.st_ino)
        goto close_status;
    err = set_lock(e->db_lock, F_WRLCK);
    if (err)
        goto close_status;
    err = set_lock(e->triggers_lock, F_WRLCK);
    if (err) {
        if (set_lock(e->db_lock, F_UNLCK) != 0)
            err = EIO;
        goto close_status;
    }
    bool valid = live(e->boot_deadline_ns) && identity(e, &root) &&
                 unincorp_empty(e, root.st_dev) && updates_empty(e, root.st_dev) &&
                 status_matches(e, root.st_dev, status) && identity(e, &root) &&
                 unincorp_empty(e, root.st_dev) && live(e->boot_deadline_ns);
    if (close(status) == 0 && valid && live(e->boot_deadline_ns))
        return 0;
    return garm_bridge_prestate_unlock(e) == 0 ? ESTALE : EIO;

close_status:
    if (close(status) < 0)
        return EIO;
    return err;
}

int
garm_bridge_prestate_unlock(const struct garm_bridge_prestate *e)
{
    int one = set_lock(e->triggers_lock, F_UNLCK);
    int two = set_lock(e->db_lock, F_UNLCK);
    return one ? one : two;
}

int
garm_bridge_prestate_identity_held(const struct garm_bridge_prestate *e)
{
    struct stat root;
    return identity(e, &root) && live(e->boot_deadline_ns) ? 0 : ESTALE;
}

static bool
same_inode(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static bool
archive_state(const struct garm_bridge_prestate *e, const struct garm_bridge_archive *a,
              struct stat *st)
{
    struct stat db, triggers;
    if (!e || !a || a->fd < 0 || a->size == 0 || a->size > GARM_ARCHIVE_MAX ||
        !live(e->boot_deadline_ns) || fstat(a->fd, st) != 0 || !S_ISREG(st->st_mode) ||
        st->st_size <= 0 || (uint64_t)st->st_size != a->size || st->st_nlink != 0 ||
        (st->st_mode & 0111) || st->st_uid != e->uid ||
        fstat(e->db_lock, &db) != 0 || fstat(e->triggers_lock, &triggers) != 0 ||
        same_inode(st, &db) || same_inode(st, &triggers))
        return false;
    int flags = fcntl(a->fd, F_GETFL);
    if (flags < 0 || (flags & (O_ACCMODE | O_PATH)) != O_RDONLY ||
        fcntl(a->fd, F_GET_SEALS) != GARM_ARCHIVE_SEALS)
        return false;
    return live(e->boot_deadline_ns);
}

int
garm_bridge_archive_identity_held(const struct garm_bridge_prestate *e,
                                  const struct garm_bridge_archive *a,
                                  const struct stat *identity)
{
    struct stat current;
    return identity && archive_state(e, a, &current) && stable(identity, &current) ? 0 : ESTALE;
}

int
garm_bridge_archive_verify(const struct garm_bridge_prestate *e,
                            const struct garm_bridge_archive *a,
                            struct stat *identity)
{
    struct stat first;
    if (!identity || !archive_state(e, a, &first))
        return EINVAL;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    bool ok = md && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1;
    unsigned char buffer[16384], digest[GARM_BRIDGE_SHA256_LEN];
    unsigned int len = 0;
    for (off_t at = 0; ok && at < first.st_size;) {
        size_t count = (size_t)(first.st_size - at);
        if (count > sizeof(buffer))
            count = sizeof(buffer);
        ok = live(e->boot_deadline_ns) && pread(a->fd, buffer, count, at) == (ssize_t)count &&
             EVP_DigestUpdate(md, buffer, count) == 1;
        at += (off_t)count;
    }
    ok = ok && EVP_DigestFinal_ex(md, digest, &len) == 1 && len == sizeof(digest) &&
         CRYPTO_memcmp(digest, a->sha256, sizeof(digest)) == 0 &&
         garm_bridge_archive_identity_held(e, a, &first) == 0;
    EVP_MD_CTX_free(md);
    if (!ok)
        return ESTALE;
    *identity = first;
    return 0;
}
