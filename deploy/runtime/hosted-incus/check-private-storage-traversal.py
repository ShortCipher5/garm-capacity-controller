#!/usr/bin/env python3
"""Exercise the disposable smoke's real POSIX ACL encoding before VM startup."""

import ast
import os
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
source = (here / "probe-debian-vm-running-quota.sh").read_text()
script = source.split("<<'PY_STORAGE_ACL'\n", 1)[1].split("\nPY_STORAGE_ACL\n", 1)[0]
tree = ast.parse(script)
assert source.index("<<'PY_STORAGE_ACL'") < source.index('if inc start "$name"')
module = ast.Module(
    body=[node for node in tree.body if isinstance(node, ast.FunctionDef)
          and node.name in {"acl_for_execute", "mapped_id", "required_ancestors"}], type_ignores=[]
)
namespace = {"struct": struct}
exec(compile(module, "<disposable-storage-acl>", "exec"), namespace)
encode, mapped_id, ancestors = map(
    namespace.__getitem__, ("acl_for_execute", "mapped_id", "required_ancestors")
)
with tempfile.TemporaryDirectory(prefix="gcc-exact-incus-ancestry-") as base:
    root = Path(base)
    lex = root / "incus" / "containers"
    pool = "gccpool-exact123"
    name = "gcc-stopped-exact123"
    shared = root / "incus" / "storage-pools"
    backing = shared / pool / "containers"
    (backing / name).mkdir(parents=True)
    lex.mkdir(parents=True)
    (lex / name).symlink_to(backing / name, target_is_directory=True)
    assert ancestors(root, pool, name) == (root, root / "incus", lex, shared, backing.parent, backing)
    (lex / name).unlink()
    (lex / name).symlink_to(root, target_is_directory=True)
    try:
        ancestors(root, pool, name)
    except ValueError:
        pass
    else:
        raise AssertionError("unexpected volume path accepted")
mapping = [{"Isuid": True, "Isgid": False, "Nsid": 0, "Hostid": 100000, "Maprange": 65536},
           {"Isuid": False, "Isgid": True, "Nsid": 0, "Hostid": 200000, "Maprange": 65536}]
assert mapped_id(mapping, "Isuid") == 100000
assert mapped_id(mapping, "Isgid") == 200000
for bad in ([], mapping + [mapping[0]], [dict(mapping[0], Hostid=0)],
            [dict(mapping[0], Hostid=True)], [dict(mapping[0], Nsid=1)]):
    try:
        mapped_id(bad, "Isuid")
    except ValueError:
        pass
    else:
        raise AssertionError("unsafe UID accepted")
expected = encode(100000)
assert struct.unpack_from("<I", expected) == (2,)
assert list(struct.iter_unpack("<HHI", expected[4:])) == [
    (1, 7, 0xffffffff), (2, 1, 100000), (4, 0, 0xffffffff),
    (16, 1, 0xffffffff), (32, 0, 0xffffffff),
]
with tempfile.TemporaryDirectory(prefix="gcc-mapped-root-acl-") as d:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.setxattr(fd, "system.posix_acl_access", expected)
        assert os.getxattr(fd, "system.posix_acl_access") == expected
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o710
    finally:
        os.close(fd)
print("PASS: kernel accepts exact named-UID search-only ACL; bad UID maps rejected")

home = here

# Incus info may refuse to render a failed-start instance. Verify actual
# diagnostic helper against inert files and reject symlink/FIFO/hardlink paths.
runtime_probe = home / "probe-debian-vm-running-quota.sh"
if runtime_probe.exists():
    subprocess.run(("/bin/sh", "-n", str(runtime_probe)), check=True)
    runtime_source = runtime_probe.read_text()
    lxc_read = runtime_source.split("<<'PY_LXC_LOG'\n", 1)[1].split("\nPY_LXC_LOG\n", 1)[0]
    assert runtime_source.index("    private_lxc_log || :") < runtime_source.index('    exit "$rc"')
    with tempfile.TemporaryDirectory(prefix="gcc-lxc-log-test-") as fixture_root:
        root = Path(fixture_root) / "gcc-stopped-quota.Exact123"
        instance = "gcc-stopped-exact123"
        log_dir = root / "incus" / "logs" / instance
        root.mkdir(mode=0o700)
        log_dir.mkdir(parents=True, mode=0o700)
        path = log_dir / "lxc.log"
        marker = "boot error; private evidence"
        path.write_bytes(b"not in tail" + b"z" * 8192 + b"\n" + marker.encode() + b": " +
                         str(root).encode() + b" " + instance.encode() + b" gccpool-exact123 \x1b\n")

        def run_log(parent=root, name=instance):
            return subprocess.run((sys.executable, "-c", lxc_read, str(parent), name),
                                  text=True, capture_output=True, timeout=5)

        good = run_log()
        assert good.returncode == 0 and marker in good.stderr
        assert "<fixture-dir> <fixture-instance> <fixture-pool> ?" in good.stderr
        assert "\x1b" not in good.stderr and "not in tail" not in good.stderr
        assert run_log(name="../not-the-instance").returncode != 0
        outside = Path(fixture_root) / "outside"
        path.rename(outside)
        path.symlink_to(outside)
        assert run_log().returncode != 0
        path.unlink()
        os.link(outside, path)
        assert run_log().returncode != 0
        path.unlink()
        os.mkfifo(path)
        assert run_log().returncode != 0
        path.unlink()
        outside.rename(path)
        ancestor = Path(fixture_root) / "symlink-ancestor"
        ancestor.symlink_to(fixture_root, target_is_directory=True)
        assert run_log(parent=ancestor / root.name).returncode != 0
    print("PASS: pre-cleanup Incus LXC diagnostics preserve only bounded sanitized fixture-local evidence")
