#!/usr/bin/env python3
"""Controlled loopback reproduction: the body arrives after the prior deadline."""
import http.client
import json
import os
import socket
import sys
import time

port=int(sys.argv[1])
token=os.environ["IAM_CHECK_TOKEN"]
request=json.dumps({"action":"docs:Fast-0000","revision_floor":10,
    "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":"111111111111",
              "identity_scopes":["alice"],"attributes":{"team":"ops"}},
    "checks":[{"action":"docs:Fast-0000","resource":"arn:jaco:docs:::bucket/item-00000",
               "resource_type":"object","resource_account":"111111111111"}]}).encode()
def slow(path,finish,expected):
    with socket.create_connection(("127.0.0.1",port),timeout=3) as sock:
        head=(f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
              f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
              f"Content-Length: {len(request)}\r\nConnection: close\r\n\r\n").encode()
        begin=time.perf_counter()
        sock.sendall(head+request[:1])
        if finish:
            time.sleep(.15)
            sock.sendall(request[1:])
        response=http.client.HTTPResponse(sock)
        response.begin()
        body=json.loads(response.read())
        assert response.status==expected and body["phase"]=="body_read",(response.status,body)
        print(json.dumps({"mode":"controlled_slow_body","route":path,"status":response.status,
                          "client_ms":round((time.perf_counter()-begin)*1000,3),**body}))
slow("/v1/iam/check-reference",True,503)
slow("/v1/iam/check",False,408)
conn=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
conn.request("POST","/v1/iam/check",body=request,headers={"Authorization":"Bearer "+token})
res=conn.getresponse();v=json.loads(res.read())
assert res.status==200 and v["decision"]=="explicit_deny" and v["evaluated"]==1
print(json.dumps({"mode":"normal_after_slow_body","status":res.status,**v}))
conn.close()

