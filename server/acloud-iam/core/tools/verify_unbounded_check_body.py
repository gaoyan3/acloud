"""Check the previously enforced IAM check body wait/size no longer changes decisions."""
from pathlib import Path
from tempfile import TemporaryDirectory
import http.client, json, os, secrets, socket, subprocess, time
root=Path(__file__).resolve().parent.parent
token=secrets.token_hex(24)
with socket.socket() as sock:
    sock.bind(("127.0.0.1",0))
    port=sock.getsockname()[1]
with subprocess.Popen([root/"target/release/iam-gateway","iam-serve",root/"examples/iam-bundle.jsonl",f"127.0.0.1:{port}"],
                      env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_BODY_TIMEOUT_MS":"5"},
                      stderr=subprocess.DEVNULL) as proc:
    try:
        for _ in range(100):
            try:
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
                c.connect()
                break
            except OSError:
                assert proc.poll() is None
                time.sleep(.03)
        else: raise RuntimeError("server not ready")
        body=(root/"examples/iam-request.json").read_bytes()+b' '*100000
        c.putrequest("POST","/v1/iam/check")
        c.putheader("Authorization","Bearer "+token)
        c.putheader("Content-Length",str(len(body)))
        c.endheaders()
        c.send(body[:10])
        time.sleep(.65)
        c.send(body[10:])
        r=c.getresponse(); v=json.loads(r.read())
        assert (r.status,v["decision"])==(200,"allow"),v
        c.close()
        print(json.dumps({"body_bytes":len(body),"deliberate_pause_ms":650,"decision":v["decision"]}))
    finally:
        proc.terminate()
