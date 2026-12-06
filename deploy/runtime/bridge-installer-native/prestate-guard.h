/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef GARM_BRIDGE_PRESTATE_GUARD_H
#define GARM_BRIDGE_PRESTATE_GUARD_H
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>

#define GARM_BRIDGE_SHA256_LEN 32

struct garm_bridge_prestate {
    int db_dir;
    int db_lock;
    int triggers_dir;
    int triggers_lock;
    uid_t uid;
    uint64_t db_device;
    uint64_t db_inode;
    uint64_t boot_deadline_ns;
    unsigned char status_sha256[GARM_BRIDGE_SHA256_LEN];
};

/* Acquire the exact traditional, whole-file POSIX write locks, check the
 * prestate, and retain both locks on success. Caller must start with no lock
 * ownership, keep both descriptors open and never open/close an alias in this
 * process. A failed check unlocks locks it acquired. A nonzero (positive errno)
 * result is always refusal. No output on stdin/stdout; no mutation except the
 * kernel lock table. Not an execution permit or installed launcher by itself.
 */
int garm_bridge_prestate_lock(const struct garm_bridge_prestate *);
int garm_bridge_prestate_unlock(const struct garm_bridge_prestate *);
/* Confirm the path/descriptor identity and boot bound at an in-process
 * ownership boundary. Does not independently prove a caller has locks. */
int garm_bridge_prestate_identity_held(const struct garm_bridge_prestate *);

/* Exact signed archive supplied by the future trusted launcher. The stage
 * borrows this descriptor, never opens a name or consumes its shared offset. */
struct garm_bridge_archive {
    int fd;
    uint64_t size;
    unsigned char sha256[GARM_BRIDGE_SHA256_LEN];
};
int garm_bridge_archive_verify(const struct garm_bridge_prestate *,
                               const struct garm_bridge_archive *,
                               struct stat *identity);
int garm_bridge_archive_identity_held(const struct garm_bridge_prestate *,
                                      const struct garm_bridge_archive *,
                                      const struct stat *identity);

/* Deliberately fixture-only: a statically linked, nonmutating continuation.
 * No stock install or trigger handler is exposed by this staged build. */
typedef int (*garm_bridge_stage_fixture)(int archive, void *);
int garm_bridge_dpkg_stage_continue(const struct garm_bridge_prestate *,
                                    const struct garm_bridge_archive *,
                                    garm_bridge_stage_fixture, void *);
int garm_bridge_dpkg_stage_current(int, int);
int garm_bridge_trigger_stage_adopt(int);
int garm_bridge_trigger_stage_current(int);
int garm_bridge_trigger_stage_release(int);
#endif
