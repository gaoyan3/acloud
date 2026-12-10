"""Reference caller for the existing trusted ingress, not another service.

Never cache the control-plane head on this strict path. Trusted ingress must
provide the actual caller/attachment context; the end user must not set it.
"""
from __future__ import annotations
import json, time, urllib.error, urllib.parse, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
DECISIONS = {"allow", "explicit_deny", "implicit_deny"}

def endpoint(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    if (p.scheme not in ("http", "https") or p.username is not None or not p.hostname
       or p.password is not None or p.query or p.fragment or p.path not in ("","/")):
        raise ValueError("expected a base http(s) URL")
    if p.scheme == "http" and p.hostname not in ("127.0.0.1","::1"):
        raise ValueError("cleartext is allowed only on loopback")
    return url.rstrip("/")

def call(base,path,token,body=None,timeout=2):
    data=None if body is None else json.dumps(body,separators=(",",":")).encode()
    req=urllib.request.Request(endpoint(base)+path,data,
        {"Authorization":"Bearer "+token,"Content-Type":"application/json","Cache-Control":"no-cache"})
    try:
        with OPENER.open(req,timeout=timeout) as r:
            return r.status,json.load(r)
    except urllib.error.HTTPError as e:
        try:return e.code,json.load(e)
        except (OSError,ValueError):return e.code,{}

def check(control, cluster_id, head_token, targets, check_token, request, timeout=1.0, minimum_revision=1):
    """One conservative authorization. No usable source or node => no allow."""
    deadline=time.monotonic()+timeout
    def remaining():
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError()
        return left
    try:
        status,head=call(control,"/v1/head",head_token,timeout=remaining())
        floor=head.get("revision") if isinstance(head,dict) else None
        if (status!=200 or head.get("cluster_id")!=cluster_id or type(floor) is not int
                or floor < minimum_revision or minimum_revision < 1):
            return 503,{"error":"trusted policy head unavailable"}
    except (OSError,ValueError,TypeError):
        return 503,{"error":"trusted policy head unavailable"}
    # Never trust a revision_floor from an end-user body. The optional
    # minimum_revision argument is a previously acknowledged trusted revision.
    query=dict(request, revision_floor=floor)
    for target in targets:
        try:
            code,result=call(target,"/v1/iam/check",check_token,query,remaining())
            if code!=200 or not isinstance(result,dict):continue
            v=result.get("revision")
            if type(v) is int and v>=floor and result.get("decision") in DECISIONS:
                return code,result
        except (OSError,ValueError,TypeError):
            continue
    return 503,{"error":"no Policy node can serve the required version","revision_floor":floor}

def check_async(targets, check_token, request, timeout=1.0):
    """Use an activated local snapshot; neither read nor attach a center floor.

    Fail over on transport unavailability, not on an actual indeterminate
    authorization. Caller context must come from the trusted ingress.
    """
    end=time.monotonic()+timeout
    query={k:v for k,v in request.items() if k!="revision_floor"}
    for target in targets:
        remaining=end-time.monotonic()
        if remaining<=0:break
        try:
            code,result=call(target,"/v1/iam/check",check_token,query,remaining)
        except (OSError,ValueError,TypeError):
            continue
        if (code==200 and isinstance(result,dict) and result.get("decision") in DECISIONS
                and type(result.get("revision")) is int and result["revision"]>=1):
            return code,result
        # The Policy node actually answered. Do not hide an uncertain
        # decision or a caller problem by trying a different policy state.
        return code,result
    return 503,{"error":"no Policy node reachable"}
