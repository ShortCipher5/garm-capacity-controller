#!/bin/sh
# Read-only review of one pinned Debian source, and no installed dpkg runs.
set -eu
[ "$#" -eq 1 ] || { echo "usage: check-fixture.sh /path/to/dpkg_1.22.22.tar.xz" >&2; exit 2; }
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
archive=$(realpath -- "$1")
expected=d5ea9f132deec8030b50ab2a02ade2b49f0c7a195805a302c8301156fe833a57
sum=$(sha256sum < "$archive")
[ "${sum%% *}" = "$expected" ] || { echo "reviewed source checksum mismatch" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd -- "$tmp"
tar --no-same-owner --no-same-permissions -xJf "$archive"
cd dpkg-1.22.22
patch --batch --forward --fuzz=0 -p1 < "$here/dpkg-1.22.22-prestate-stage.patch"
cp -- "$here/prestate-guard.h" lib/dpkg/prestate-guard.h
# Compile the exact patched translation units with fixture-only config.
# Do not link an installer or run dpkg. No full build/installed manifest
# is claimed from these synthetic Platform macros.
cat > config.h <<'CONFIG'
#define _GNU_SOURCE 1
#define HAVE_C_VARARRAYS 1
#define HAVE_OFFSETOF 1
#define HAVE_VA_COPY 1
#define HAVE_STRERROR 1
#define HAVE_STRSIGNAL 1
#define HAVE_SCANDIR 1
#define HAVE_ALPHASORT 1
#define LIBDPKG_VOLATILE_API 1
#define PACKAGE "dpkg"
#define PACKAGE_VERSION "1.22.22-synthetic-only"
#define PACKAGE_RELEASE "synthetic-only"
#define ADMINDIR "/nonexistent/garm-synthetic"
CONFIG
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -c lib/dpkg/dbmodify.c -o ../dbmodify.o
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -Isrc/main -Isrc/common -c src/main/main.c -o ../main.o
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -c lib/dpkg/trigdeferred.c -o ../trigdeferred.o
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -c lib/dpkg/triglib.c -o ../triglib.o
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -c lib/dpkg/trignote.c -o ../trignote.o
cc -O2 -ffunction-sections -fdata-sections -DGARM_BRIDGE_PRESTATE_STAGE -I. -Ilib -Ilib/compat -Isrc/main -Isrc/common -c src/main/trigproc.c -o ../trigproc.o
cat > synthetic-native-entry.c <<'SOURCE'
#include <config.h>
#include <dpkg/dpkg-db.h>
#include <dpkg/trigdeferred.h>
#include <dpkg/triglib.h>
extern void trigproc_run_deferred(void);
void garm_fixture_call_native_db_open(void) { (void)modstatdb_open(msdbrw_write); }
void garm_fixture_call_native_trigger_start(void) { (void)trigdef_update_start(TDUF_WRITE); }
void garm_fixture_call_native_trigger_record(void) { (void)trig_note_pend(NULL, "fixture"); }
void garm_fixture_call_native_trigger_awaiter(void) { (void)trig_note_aw(NULL, NULL); }
void garm_fixture_call_native_trigger_file(void) { trig_file_activate_byname("/synthetic", NULL); }
void garm_fixture_call_native_trigger_recovery(void) { trig_incorporate(msdbrw_write); }
void garm_fixture_call_native_trigger_registry(void) { trig_file_interests_save(); }
void garm_fixture_call_native_trigger_interest(void) { trig_cicb_interest_add("synthetic", NULL, NULL, TRIG_NOAWAIT); }
void garm_fixture_call_native_trigger_run(void) { trigproc_run_deferred(); }
SOURCE
cc -I. -Ilib -Ilib/compat -c synthetic-native-entry.c -o ../synthetic-native-entry.o
cd ..
# Link only the isolated descriptor-adoption sections, not a package tool. No Debian installer, dpkg, or package
# tool executes; any file writes below are disposable synthetic fixtures.
cc -std=c11 -O2 -Wall -Wextra -Werror "$here/prestate-guard.c" "$here/prestate-guard-fixture.c" dbmodify.o trigdeferred.o triglib.o trignote.o trigproc.o synthetic-native-entry.o -Wl,--gc-sections -lcrypto -o guard-fixture
./guard-fixture
