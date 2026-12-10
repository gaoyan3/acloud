#!/usr/bin/env python3
"""Synthetic V3 IAM JSONL generator: every AWS statement binds to Alice."""
import argparse
import json

def main():
    p=argparse.ArgumentParser()
    p.add_argument("file")
    p.add_argument("--count",type=int,default=1_000_000)
    p.add_argument("--opaque",action="store_true")
    a=p.parse_args()
    assert a.count>=20 and a.count%10==0
    actions={f"docs:{x}":{"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]}
             for x in ["Get","TagRead","VarRead","Opaque"]}
    dump=lambda x:json.dumps(x,separators=(",",":"))
    with open(a.file,"w") as f:
        f.write(dump({"revision":7,"required_text":["selector"],"actions":actions})+"\n")
        for i in range(a.count):
            stripe=i%10
            action="docs:Get"
            resource=f"arn:jaco:docs:::bucket/item-{i}"
            effect="Deny" if i%7==0 else "Allow"
            if a.opaque or stripe==9:
                action="docs:Opaque"; resource="*"
                condition={"StringLike":{"selector":f"*opaque-{i}?"},"NumericGreaterThan":{"score":i}}
            elif stripe in (6,7):
                action="docs:TagRead";resource="*"
                condition={"StringEquals":{"selector":f"tag-{i}"},"IpAddress":{"sourceip":"192.0.2.0/24"}}
            elif stripe==8:
                action="docs:VarRead";resource=f"arn:jaco:docs:::bucket/home/${{aws:username}}/item-{i}"
                condition={"StringEquals":{"selector":f"var-{i}"},"Bool":{"approved":True}}
            else:
                ii=(i//10)%6
                condition=[
                    {"StringLike":{"selector":"pass-*"},"NumericLessThanEquals":{"score":100}},
                    {"ForAnyValue:StringEquals":{"groups":["ops","eng"]}},
                    {"DateGreaterThanEquals":{"stamp":"2025-01-01T00:00:00Z"}},
                    {"ArnLike":{"arn":"arn:aws:iam::*:role/*"},"BinaryEquals":{"bin":"aGk="}},
                    {"IpAddress":{"sourceip":["192.0.2.0/24","2001:db8::/32"]}},
                    {"StringNotEqualsIfExists":{"blocked":"yes"},"Bool":{"approved":True}},
                ][ii]
            f.write(dump({"kind":"identity","scope":"alice","policy":{"Version":"2012-10-17",
                "Statement":{"Effect":effect,"Action":action,"Resource":resource,"Condition":condition}}})+"\n")
if __name__=="__main__":
    main()

