import unittest
from capture_original_702 import canonical_id, dispatch, terminal


class OriginalOperation(unittest.TestCase):
    op = "11111111-1111-4111-8111-111111111111"
    resource = "/1.0/instances/a?project=alpha"

    def test_reject_nil_and_noncanonical_identity(self):
        self.assertEqual(canonical_id(self.op), self.op)
        for value in ("00000000-0000-0000-0000-000000000000", self.op.replace("-", "")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical_id(value)

    def test_reject_mismatched_dispatch(self):
        receipt = {"type": "async", "status_code": 100, "operation": "/1.0/operations/" + self.op,
                   "metadata": {"id": self.op}}
        self.assertEqual(dispatch(receipt, "alpha"), self.op)
        for uri in [receipt["operation"] + "?project=beta", "/1.0/operations/other", "https://other.invalid/"]:
            with self.assertRaises(ValueError):
                dispatch(dict(receipt, operation=uri), "alpha")

    def test_terminal_negatives(self):
        good = dict(id=self.op, description="Creating instance", status_code=200, status="Success",
                    err="", resources={"instances": [self.resource]}, created_at="2026-01-01T00:00:00Z",
                    updated_at="2026-01-01T00:00:00Z", metadata={"private": "unrelated"})
        good["class"] = "task"
        self.assertNotIn("metadata", terminal(good, self.op, "create", self.resource))
        for delta in [dict(id="other"), dict(description="Deleting instance"), dict(status_code=103),
                      dict(status="Running"), dict(err="failed"), dict(updated_at="2000-01-01T00:00:00Z"),
                      dict(resources={"instances": ["/1.0/instances/a"]}),
                      dict(resources={"instances": [self.resource, self.resource]})]:
            with self.assertRaises(ValueError):
                terminal(dict(good, **delta), self.op, "create", self.resource)
