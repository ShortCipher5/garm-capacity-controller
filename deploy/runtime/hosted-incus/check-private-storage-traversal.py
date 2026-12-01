#!/usr/bin/env python3
"""Exercise the disposable smoke's real POSIX ACL encoding before VM startup."""

import ast
import os
import stat
import struct
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
source = (here / "probe-debian-vm-running-quota.sh").read_text()
script = source.split("<<'PY_STORAGE_ACL'\n", 1)[1].split("\nPY_STORAGE_ACL\n", 1)[0]
tree = ast.parse(script)
assert source.index("<<'PY_STORAGE_ACL'") < source.index('if inc start "$name"')
module = ast.Module(
    body=[node for node in tree.body if isinstance(node, ast.FunctionDef)
          and node.name in {"acl_for_execute", "mapped_id"}], type_ignores=[]
)
namespace = {"struct": struct}
exec(compile(module, "<disposable-storage-acl>", "exec"), namespace)
encode, mapped_id = map(namespace.__getitem__, ("acl_for_execute", "mapped_id"))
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
