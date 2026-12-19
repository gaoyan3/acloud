from copy import deepcopy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

tool = Path(__file__).resolve().parents[1] / "tools/prepare-external-action-release.py"
spec = importlib.util.spec_from_file_location("prepare_external_release", tool)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.allocation = {
            "catalog": {"namespace": "billing", "scope": "project", "reservedNamespaces": []},
            "host": "billing.example.test", "upstream": "billing-fixture",
            "pathPrefix": "/projects/{projectId}/invoices",
        }
        self.published = {"generation": 4, "catalog": {"actions": []}, "occupiedRoutes": []}
        self.base = {"actions": {"iam:ListUsers": {}, "dns:ListZones": {}}}
        self.proposal = {"generation": 5, "catalog": {"actions": [
            {"name": "billing:ListInvoices", "resourceType": "project"}]}, "routes": [
                {"method": "GET", "path": f"/projects/{{projectId}}/invoices/{route}",
                 "action": "billing:ListInvoices"} for route in ("current", "list")]}

    def review(self):
        return release.review(self.allocation, self.published, self.base, self.proposal)

    def test_impact_binary_failure_has_actionable_sanitized_error(self):
        request = {"actions": ["billing:ListInvoices"], "policies": {}}
        response = subprocess.CompletedProcess([], 2, stdout=b"private-output", stderr=b"private-error")
        with patch.object(release.subprocess, "run", return_value=response) as run:
            with self.assertRaisesRegex(ValueError, "intended release and supports iam-action-impact") as error:
                release.run_impact(sys.executable, request)
            self.assertNotIn("private-", str(error.exception))
            self.assertEqual(run.call_args.args[0][1], "iam-action-impact")
        with patch.object(release.subprocess, "run", side_effect=subprocess.TimeoutExpired(
                cmd=["policy"], timeout=60, output=b"private-output", stderr=b"private-error")):
            with self.assertRaisesRegex(ValueError, "timed out; no review was produced") as error:
                release.run_impact(sys.executable, request)
            self.assertNotIn("private-", str(error.exception))

    def test_route_identities_and_digest(self):
        result = self.review()
        self.assertFalse(result["applied"])
        self.assertEqual(result["review"]["newActions"], ["billing:ListInvoices"])
        routes = result["review"]["preRewriteRoutes"]
        self.assertEqual({x["preRewritePath"].rsplit("/", 1)[-1] for x in routes}, {"list", "current"})
        self.assertEqual({x["action"] for x in routes}, {"billing:ListInvoices"})
        self.assertEqual({x["upstream"] for x in routes}, {"billing-fixture"})
        self.assertEqual(result, self.review())

    def test_platform_output_and_source_edits_invalidate_review(self):
        original = self.review()["reviewDigest"]
        self.allocation["upstream"] = "billing-canary"
        self.assertNotEqual(self.review()["reviewDigest"], original)
        self.allocation["upstream"] = "billing-fixture"
        self.base["actions"]["iam:GetUser"] = {}
        self.assertNotEqual(self.review()["reviewDigest"], original)

    def test_stale_generations(self):
        for stale in (True, 0, 4, 2**53):
            self.proposal["generation"] = stale
            with self.subTest(stale=stale), self.assertRaises(ValueError):
                self.review()

    def test_route_override_fields_are_not_allowed(self):
        attempts = {"host":"other.example.test", "upstream":"other-service", "rewrite":"/"}
        for key, value in attempts.items():
            self.proposal["routes"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.review()
            del self.proposal["routes"][0][key]

    def test_wrong_method_path_or_action(self):
        original = deepcopy(self.proposal["routes"][0])
        for key, value in (("method", "POST"), ("path", "/projects/{projectId}/invoice/list"),
                           ("path", "/projects/{projectId}/invoices/%6cist"),
                           ("path", "/projects/{projectId}/invoices/list/"),
                           ("action", "billing:listInvoices"), ("action", [])):
            self.proposal["routes"][0] = dict(original, **{key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.review()

    def test_duplicate_and_platform_occupied_routes(self):
        self.proposal["routes"].append(deepcopy(self.proposal["routes"][0]))
        with self.assertRaisesRegex(ValueError, "already assigned"):
            self.review()
        self.proposal["routes"].pop()
        self.published["occupiedRoutes"].append({"host": self.allocation["host"], "method": "GET",
                                                 "path": self.proposal["routes"][0]["path"]})
        with self.assertRaisesRegex(ValueError, "already assigned"):
            self.review()

    def test_no_platform_route_index_means_no_review(self):
        del self.published["occupiedRoutes"]
        with self.assertRaises(ValueError):
            self.review()


    def test_checked_in_example_cli_is_read_only(self):
        directory = tool.parents[1] / "docs/examples/gateway-registration/offline-review"
        filenames = ("allocation", "published", "base-registry", "candidate")
        paths = [directory / (f + ".json") for f in filenames]
        before = [path.read_bytes() for path in paths]
        args = [sys.executable, "-B", str(tool)]
        for label, path in zip(filenames, paths):
            args.extend(("--" + label, str(path)))
        first = subprocess.check_output(args)
        self.assertEqual(first, subprocess.check_output(args))
        self.assertEqual(before, [path.read_bytes() for path in paths])
        result = json.loads(first)
        self.assertFalse(result["applied"])
        self.assertEqual(len(result["review"]["preRewriteRoutes"]), 2)
        self.assertEqual(result["review"]["newActions"], ["billing:ListInvoices"])
        self.assertEqual(result["reviewDigest"], release.sha(result["review"]))
        self.assertEqual(len(result["review"]["inputDigests"]), 4)

    def test_nonstandard_numbers_do_not_produce_a_review_digest(self):
        self.base["extra"] = float("nan")
        with self.assertRaises(ValueError):
            self.review()


    def test_candidate_registry_keeps_base_and_adds_referenced_project_action(self):
        self.proposal["catalog"]["actions"].append(
            {"name": "billing:ReservedOnly", "resourceType": "project"})
        expected = self.review()["reviewDigest"]
        args = (self.allocation, self.published, self.base, self.proposal, expected)
        candidate = release.candidate_registry(*args)
        self.assertEqual(candidate, release.candidate_registry(*args))
        registry = candidate["registry"]
        self.assertEqual(set(registry["actions"]) - self.base["actions"].keys(),
                         {"billing:ListInvoices"})
        self.assertEqual(registry["actions"]["dns:ListZones"], self.base["actions"]["dns:ListZones"])
        self.assertEqual(registry["actions"]["billing:ListInvoices"], {
            "resource_types": {"project": "arn:acloud:billing::*:project/*"},
            "required_types": ["project"]})
        self.assertFalse(candidate["applied"])
        self.assertEqual(candidate["registryDigest"], release.sha(registry))
        self.assertNotIn("billing:ListInvoices", self.base["actions"])

    def test_candidate_registry_refuses_stale_review(self):
        before = self.review()["reviewDigest"]
        self.allocation["upstream"] = "changed-after-review"
        for digest in (before, None, "f" * 64, "Ｆ" * 64):
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, "review digest changed"):
                release.candidate_registry(self.allocation, self.published, self.base, self.proposal, digest)


if __name__ == "__main__":
    unittest.main()
