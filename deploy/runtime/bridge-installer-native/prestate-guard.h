/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef GARM_BRIDGE_PRESTATE_GUARD_H
#define GARM_BRIDGE_PRESTATE_GUARD_H
#include <stdint.h>
#include <sys/types.h>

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
#endif
