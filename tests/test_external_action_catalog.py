import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

tool = Path(__file__).resolve().parents[1] / "tools/check-external-action-catalog.py"
spec = importlib.util.spec_from_file_location("check_catalog", tool)
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)


class CatalogTests(unittest.TestCase):
    platform = {"scope": "project", "namespace": "billing", "reservedNamespaces": ["iam", "dns"]}

    base = {"actions": {"iam:ListUsers": {}, "DNS:ListZones": {}, "kubernetes:ListNodes": {}}}

    @staticmethod
    def actions(*names):
        return {"actions": [{"name": n, "resourceType": "project"} for n in names]}

    def test_extension_and_repeat(self):
        old = self.actions("billing:ListInvoices")
        new = self.actions("billing:ExportInvoices", "billing:ListInvoices")
        self.assertEqual(catalog.check(self.platform, old, new, self.base), {
            "namespace": "billing", "newActions": ["billing:ExportInvoices"],
            "unchangedCount": 1, "applied": False})
        self.assertEqual(catalog.check(self.platform, new, new, self.base)["newActions"], [])

    def test_invalid_actions(self):
        for names in [("iam:CreateUser",), ("billing:*",), ("billing:List*",),
                      ("Billing:ListInvoices",), ("billing:LİstInvoices",),
                      ("billing:ListInvoices", "billing:listinvoices")]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                catalog.check(self.platform, self.actions(), self.actions(*names), self.base)

    def test_existing_name_cannot_be_removed_or_changed(self):
        old = self.actions("billing:ListInvoices")
        for replacement in [self.actions(), self.actions("billing:listInvoices")]:
            with self.assertRaises(ValueError):
                catalog.check(self.platform, old, replacement, self.base)

    def test_scope_not_defined_by_publisher(self):
        proposed = self.actions("billing:ListInvoices")
        proposed["actions"][0]["resourceType"] = "account"
        with self.assertRaises(ValueError):
            catalog.check(self.platform, self.actions(), proposed, self.base)

    def test_reserved_allocation(self):
        with self.assertRaises(ValueError):
            catalog.check(dict(self.platform, namespace="iam"), self.actions(), self.actions(), self.base)

    def test_collision_with_base_even_when_allocation_omits_reservation(self):
        for namespace in ("iam", "dns", "kubernetes"):
            with self.subTest(namespace=namespace), self.assertRaises(ValueError):
                catalog.check(dict(self.platform, namespace=namespace, reservedNamespaces=[]),
                              self.actions(), self.actions(), self.base)

    def test_missing_or_malformed_base_rejected(self):
        for base in ({}, {"actions": {}}, {"actions": {"missing-colon": {}}}):
            with self.subTest(base=base), self.assertRaises(ValueError):
                catalog.check(self.platform, self.actions(), self.actions(), base)

    def test_duplicate_keys_and_size_limit(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            for raw in [b'{"actions":[],"actions":[]}', b" " * (catalog.MAX_BYTES + 1)]:
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    catalog.read(path)


    def test_cli_checks_files_without_applying_changes(self):
        with tempfile.TemporaryDirectory() as d:
            paths = [Path(d) / name for name in ("platform.json", "active.json", "candidate.json", "base.json")]
            for path, data in zip(paths, (self.platform, self.actions(), self.actions("billing:ListInvoices"), self.base)):
                path.write_text(json.dumps(data), encoding="utf-8")
            args = [
                sys.executable, str(tool), "--platform-allocation", str(paths[0]),
                "--published-catalog", str(paths[1]), "--candidate-catalog", str(paths[2]),
                "--base-registry", str(paths[3]),
            ]
            result = subprocess.run(args, capture_output=True, text=True, check=True)
            self.assertFalse(json.loads(result.stdout)["applied"])
            self.assertEqual(json.loads(paths[1].read_text()), self.actions())
            paths[2].write_text(json.dumps(self.actions("dns:ListRecords")), encoding="utf-8")
            invalid = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 2)
            self.assertEqual(invalid.stdout, "")


if __name__ == "__main__":
    unittest.main()
