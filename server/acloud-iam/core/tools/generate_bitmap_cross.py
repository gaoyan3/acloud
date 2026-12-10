#!/usr/bin/env python3
import json, sys
def emit(value):
    print(json.dumps(value,separators=(",",":")))
actions=[f"wide:op{i:02}" for i in range(16)]
emit({"revision":39,"actions":{a:{"resource_types":{"object":"arn:jaco:docs:::bucket/*"}}
                                for a in actions}})
for group in range(64):
    for threshold in range(128):
        for action in actions:
            emit({"kind":"identity","scope":"alice","policy":{"Version":"2012-10-17",
                  "Statement":{"Effect":"Deny","Action":action,"Resource":f"arn:jaco:docs:::bucket/g{group:02}/*",
                               "Condition":{"NumericGreaterThan":{"score":threshold}}}}})
