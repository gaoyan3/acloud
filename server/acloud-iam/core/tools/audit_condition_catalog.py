#!/usr/bin/env python3
"""Check an explicit inventory against executed condition/reference records."""
import json,sys
from pathlib import Path
groups={
 "String":"StringEquals StringNotEquals StringEqualsIgnoreCase StringNotEqualsIgnoreCase StringLike StringNotLike",
 "Numeric":"NumericEquals NumericNotEquals NumericLessThan NumericLessThanEquals NumericGreaterThan NumericGreaterThanEquals",
 "Date":"DateEquals DateNotEquals DateLessThan DateLessThanEquals DateGreaterThan DateGreaterThanEquals",
 "Boolean":"Bool",
 "Binary":"BinaryEquals",
 "IP":"IpAddress NotIpAddress",
 "ARN":"ArnEquals ArnNotEquals ArnLike ArnNotLike",
 "Existence":"Null",
}
sources={
 "operators":"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html",
 "set operators":"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html",
 "key types":"https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html",
 "validation":"https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html",
}
report=json.loads(Path(sys.argv[1]).read_text())
kinds={"identity","resource","trust","boundary","session","scp","rcp","endpoint","gateway_endpoint","scope_down"}
results={}
for family,names in groups.items():
    results[family]={}
    for name in names.split():
        forms=[name] if name=="Null" else [prefix+name+suffix for prefix in ("","ForAnyValue:","ForAllValues:") for suffix in ("","IfExists")]
        for form in forms:
            records=[r for r in report["cases"] if r["group"] in {"condition","reference"} and r["operator"]==form]
            assert {r["kind"] for r in records}==kinds,(form,{r["kind"] for r in records})
            assert all(r["passed"] for r in records),form
        results[family][name]=forms
assert len([x for ops in results.values() for x in ops])==27
print(json.dumps({"sources":sources,"families":results,"local_policy_layers":sorted(kinds),
                  "live_aws_cross_checked":False,"base_operators":27,
                  "tested_spellings":sum(len(forms) for ops in results.values() for forms in ops.values()),
                  "all_matrix_assertions":len(report["cases"])},indent=2))
