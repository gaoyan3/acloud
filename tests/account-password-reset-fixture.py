"""Private Account password-reset receipt against disposable MySQL only.

This deliberately exercises no IAM reset entry point and no session mutation.
"""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from secrets import token_hex

RESET="/internal/account/reset-password"
VERIFY="/internal/account/verify-password"
TARGET="account-reset-target"
OTHER="account-reset-other"


def post(port,path,payload,token=None):
    headers={"Content-Type":"application/json"}
    if token is not None:
        headers["Authorization"]="Bearer "+token
    connection=HTTPConnection("127.0.0.1",port,timeout=12)
    try:
        connection.request("POST",path,body=json.dumps(payload),headers=headers)
        response=connection.getresponse()
        raw=response.read()
        data=json.loads(raw) if response.getheader("Content-Type","").startswith("application/json") else None
        return response.status,data,response.getheader("Cache-Control")
    finally:
        connection.close()


def verify(account,disabled,password,token,grant_insert,receipts,restart_account):
    first,second,failed=(token_hex(16) for _ in range(3))
    new,later,uncommitted=(token_hex(16) for _ in range(3))

    def reset(op,pw,new_target=TARGET,wanted=201):
        status,body,cache=post(account,RESET,{"id":new_target,"password":pw,"operation_id":op},token)
        assert status==wanted,(status,wanted)
        assert cache=="no-store"
        if wanted in (200,201):
            assert body=={"id":new_target,"operation_id":op}
        else:
            assert body is not None and set(body)=={"error"}

    def accepted(pw,user=TARGET,expected=200):
        status,body,cache=post(account,VERIFY,{"username":user,"password":pw},token)
        assert status==expected,(status,expected)
        assert cache=="no-store"
        if expected==200:
            assert body=={"id":user}

    payload={"id":TARGET,"password":new,"operation_id":first}
    assert post(disabled,RESET,payload,token)[0]==404
    assert post(account,"/api/account/reset-password",payload,token)[0]==404
    assert post(account,RESET,payload)[0]==403
    assert post(account,RESET,payload,"not-the-account-service-token")[0]==403
    assert post(account,RESET,{**payload,"password_hash":"not-a-credential"},token)[0]==400
    reset("invalid",new,wanted=400)
    reset(first,"too-short",wanted=400)
    assert receipts()==[]

    # Fail the receipt INSERT after the UPDATE, using scoped MySQL grants
    # on this disposable fixture user. The password must roll back too.
    try:
        grant_insert(False)
        reset(failed,uncommitted,wanted=503)
        accepted(password)
        accepted(uncommitted,expected=401)
        assert receipts()==[]
    finally:
        grant_insert(True)

    # Same operation concurrently: one commit and one validated receipt.
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies=list(pool.map(lambda _:post(account,RESET,payload,token),range(2)))
    assert sorted(status for status,_,_ in replies)==[200,201]
    for _,body,cache in replies:
        assert body=={"id":TARGET,"operation_id":first} and cache=="no-store"
    assert receipts()==[(first,TARGET)]
    restart_account()
    reset(first,new,wanted=200)
    assert receipts()==[(first,TARGET)]
    accepted(password,expected=401)
    accepted(new)
    reset(first,later,wanted=409)
    reset(first,new,new_target=OTHER,wanted=409)
    reset(second,new,wanted=409)
    reset(second,later)
    reset(first,new,wanted=409)
    reset(second,later,wanted=200)
    assert receipts()==[(first,TARGET),(second,TARGET)]
    accepted(new,expected=401)
    accepted(later)
    accepted(password,OTHER)
    return {"default_route_status":404,"public_route_status":404,"missing_service_identity_status":403,
        "failed_receipt_rolled_back_credential":True,"concurrent_same_op_statuses":[200,201],
        "changed_payload_and_subject_rejected":True,"superseded_receipt_status":409,"receipt_survived_restart":True,
        "receipt_rows":2,"different_identity_unchanged":True,"iam_reset_endpoint_enabled":False}
