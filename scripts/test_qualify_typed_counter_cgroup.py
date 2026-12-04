"""Test pure delegation and result boundaries without touching a cgroup."""
import json
from pathlib import Path
import runpy
import unittest

tool = runpy.run_path(str(Path(__file__).with_name("qualify_typed_counter_cgroup.py")))
scoped_unit = tool["scoped_unit"]
exact_pass = tool["exact_pass"]
package, test = tool["PACKAGE"], tool["FULL_TEST"]


def event(action, *, target=test, pkg=package):
    return {"Action": action, "Package": pkg, **({"Test": target} if target else {})}


def encoded(*events):
    return ("\n".join(json.dumps(row) for row in events) + "\n").encode()


class Boundaries(unittest.TestCase):
    def test_exact_same_uid_unit_and_runner_only(self):
        prefix = "/user.slice/user-1001.slice/user@1001.service/app.slice/"
        unit = "gcc-typed-counter-0123456789abcdef.service"
        self.assertEqual(scoped_unit(prefix + unit + "/runner", 1001), (prefix + unit, unit))
        foreign = prefix.replace("1001", "1002")
        for path in (foreign + unit + "/runner", prefix + unit, prefix + unit + "/runner/extra",
                     prefix + unit + "/../runner", prefix + "other.service/runner", "/system.slice/x.service/runner"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                scoped_unit(path, 1001)

    def test_requires_exact_named_race_fixture_result(self):
        run, passed, pkg = event("run"), event("pass"), event("pass", target=None)
        exact_pass(encoded(run, passed, pkg))
        for stream in (
            encoded(run, event("skip"), pkg),
            encoded(run, passed, passed, pkg),
            encoded(event("run", target="unrelated"), event("pass", target="unrelated"), pkg),
            encoded(run, passed, event("pass", target=None, pkg="unexpected")),
            encoded(run, passed, event("fail", target=None)),
            encoded(run, passed),
            encoded(run, 123, passed, pkg),
        ):
            with self.subTest(stream=stream), self.assertRaises(ValueError):
                exact_pass(stream)


if __name__ == "__main__":
    unittest.main()
