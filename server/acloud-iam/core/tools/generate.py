#!/usr/bin/env python3
"""Synthetic JSONL generation; every statement is directly attached to Alice."""
import argparse
import json

def row(obj):
    return json.dumps(obj, separators=(",", ":"))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("output")
    p.add_argument("--count",type=int,default=1_000_000)
    p.add_argument("--revision",type=int,default=1)
    p.add_argument("--mode",choices=["mixed","opaque"],default="mixed")
    a=p.parse_args()
    assert a.count>=20 and a.count%20==0
    with open(a.output,"w",encoding="utf8") as f:
        f.write(row({"revision":a.revision,"attributes":{
            "key":{"kind":"text","required":True},
            "score":{"kind":"int","required":True},
            "flag":{"kind":"bool","required":True},
            "ip":{"kind":"ip"},
            "groups":{"kind":"text","multi":True},
            "stamp":{"kind":"text"},
            "arn":{"kind":"text"},
            "blob":{"kind":"text"},
        }})+"\n")
        for i in range(a.count):
            part=i%20
            bind={"tenant":"t1","principal":{"kind":"user","id":"alice"}}
            effect="deny" if i%7==0 else "allow"
            raw={"effect":effect,"action":"s3:GetObject","resource":"*"}
            if a.mode=="opaque" or part==19:
                raw.update(action="bench:opaque",when={"op":"any","args":[
                    {"op":"eq","key":"key","value":f"opaque-{i}"},
                    {"op":"all","args":[
                        {"op":"eq","key":"key","value":f"other-{i}"},
                        {"op":"not","arg":{"op":"eq","key":"flag","value":False}},
                    ]},
                ]})
            elif part<10:
                raw["resource"]=f"arn:aws:s3:::bench/item-{i}"
                if part%3==0:
                    condition=[
                        {"StringLike":{"key":"pass-*"},"Bool":{"flag":True}},
                        {"ForAnyValue:StringEquals":{"groups":["engineering","ops"]}},
                        {"DateGreaterThan":{"stamp":"2025-01-01T00:00:00Z"}},
                        {"ArnLike":{"arn":"arn:aws:iam::*:role/*"},"BinaryEquals":{"blob":"aGk="}},
                        {"IpAddress":{"ip":["192.0.2.0/24","2001:db8::/32"]}},
                    ][(i//20)%5]
                    f.write(row({**bind,"aws_policy":{"Version":"2012-10-17","Statement":{
                        "Effect":effect.title(),"Action":["s3:GetObject","S3:HeadObject"],
                        "Resource":raw["resource"],"Condition":condition,
                    }}})+"\n")
                    continue
                raw["when"]={"op":"all","args":[{"op":"prefix","key":"key","value":"pass-"},
                                                {"op":"exists","key":"ip"}]}
            elif part<15:
                raw.update(action="bench:tag",when={"op":"all","args":[
                    {"op":"in","key":"key","values":[f"t-{i}",f"u-{i}"]},
                    {"op":"eq","key":"flag","value":True},
                ]})
            else:
                raw.update(action="bench:range",when={"op":"all","args":[
                    {"op":"range","key":"score","min":i*8,"max":i*8+3},
                    {"op":"cidr","key":"ip","net":"192.0.2.0/24"},
                ]})
            f.write(row({**bind,**raw})+"\n")
if __name__=="__main__":
    main()

