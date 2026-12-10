#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest
import aws_reference as r
import check_aws_release as g

class ReferenceTests(unittest.TestCase):
    def test_index_url_and_duplicates(self):
        row={"service":"s3","url":r.ROOT+"v1/s3/s3.json"}
        self.assertEqual(r.validate_index([row]),{"s3":row["url"]})
        for bad in ([row,row],[dict(row,url="https://example.org/secrets")],[dict(row,service="../x")]):
            with self.assertRaises(ValueError):r.validate_index(bad)
        with self.assertRaises(ValueError):r.decode(b'{"a":0,"a":1}')
    def test_missing_mapping_stays_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            src={"Name":"s3","Actions":[{"Name":"One"},{"Name":"Two","Resources":[]}],"Operations":[
                {"Name":"unmapped"},{"Name":"mapped","AuthorizedActions":[]}],"ConditionKeys":[]}
            file=folder/"s3.json"
            file.write_text(json.dumps(src))
            _,meta,normalized=r.service("s3",r.ROOT+"v1/s3/s3.json",folder,False)
            self.assertEqual(meta["operations_without_action_mapping"],1)
            self.assertIsNone(normalized["actions"]["one"]["resources"])
            self.assertEqual(normalized["actions"]["two"]["resources"],[])
            file.write_text(json.dumps(dict(src,Name="iam")))
            _,meta,normalized=r.service("s3",r.ROOT+"v1/s3/s3.json",folder,False)
            self.assertIn("error",meta)
            self.assertIsNone(normalized)
    def test_release_is_blocked(self):
        rows=json.loads((g.ROOT/"aws-policy-coverage.json").read_text())["capabilities"]
        denied=g.verify(rows)
        self.assertIn("aws_execution_parity",[v["id"] for v in denied])
        self.assertIn("acl",[v["id"] for v in denied])
        self.assertIn("ram",[v["id"] for v in denied])
        with self.assertRaises(ValueError):g.verify(rows[:-1])
if __name__=="__main__":
    unittest.main()

