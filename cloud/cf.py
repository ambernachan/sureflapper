#!/usr/bin/env python3
"""Deploy the cat-flap Worker + D1 to Cloudflare via the REST API (no Node/wrangler).

Credentials are read from cloud/.secrets/ (all gitignored) and NEVER printed:
  cf-token.txt       scoped API token
  account-id.txt     account id
  ingest-token.txt   device ingest shared secret
  viewer-emails.txt  (for the access stage) one email per line
Writes back to .secrets/: d1-id.txt, worker-url.txt

Usage:  python cf.py deploy     # d1 + worker + subdomain + test
        python cf.py access     # Cloudflare Access login (needs viewer-emails.txt)
        python cf.py <stage>     # d1 | worker | subdomain | test | access
"""
import base64, json, os, sys, urllib.error, urllib.request, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SEC = os.path.join(HERE, ".secrets")
API = "https://api.cloudflare.com/client/v4"
NAME = "sureflap-catflap"


def secret(fn, required=True):
    p = os.path.join(SEC, fn)
    if not os.path.exists(p):
        if required:
            sys.exit(f"missing {p}")
        return None
    return open(p).read().strip()


def save(fn, val):
    open(os.path.join(SEC, fn), "w").write(val + "\n")


TOKEN = secret("cf-token.txt")
ACCT = secret("account-id.txt")


def req(method, path, data=None, raw=None, ctype=None, auth=None):
    url = path if path.startswith("http") else f"{API}{path}"
    headers = {"Authorization": f"Bearer {auth if auth else TOKEN}"}
    body = None
    if raw is not None:
        body, headers["Content-Type"] = raw, ctype
    elif data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try:
            return e.code, json.loads(txt)
        except Exception:
            return e.code, {"success": False, "errors": [txt[:300]]}


def ok(d, what):
    if not d.get("success"):
        print(f"  ! {what}:", json.dumps(d.get("errors"))[:400])
        return False
    return True


def stage_d1():
    print("== D1 ==")
    _, d = req("POST", f"/accounts/{ACCT}/d1/database", {"name": "catflap"})
    dbid = d.get("result", {}).get("uuid") if d.get("success") else None
    if not dbid:
        _, l = req("GET", f"/accounts/{ACCT}/d1/database")
        dbid = next((x["uuid"] for x in (l.get("result") or []) if x.get("name") == "catflap"), None)
        if not dbid:
            return ok(d, "d1 create")
        print("  (already existed)")
    save("d1-id.txt", dbid)
    print("  db id saved")
    for stmt in [s.strip() for s in open(os.path.join(HERE, "schema.sql")).read().split(";") if s.strip()]:
        _, d = req("POST", f"/accounts/{ACCT}/d1/database/{dbid}/query", {"sql": stmt + ";"})
        if not d.get("success"):
            errs = json.dumps(d.get("errors"))
            if "duplicate column" in errs.lower():
                continue  # ALTER on a column that already exists -> fine
            print("  ! schema stmt:", errs[:200])
            return False
    print("  schema loaded")
    return True


def build_worker():
    code = open(os.path.join(HERE, "worker", "src", "index.js")).read()
    page = open(os.path.join(HERE, "page", "index.html"), "rb").read()
    cats = {}
    cdir = os.path.join(HERE, "private", "cats")
    if os.path.isdir(cdir):
        for fn in sorted(os.listdir(cdir)):
            if fn.lower().endswith((".jpg", ".jpeg")):
                cats[os.path.splitext(fn)[0]] = base64.b64encode(open(os.path.join(cdir, fn), "rb").read()).decode()
    code = code.replace('"__CATS_JSON__"', json.dumps(cats))
    return code.replace("__PAGE_B64__", base64.b64encode(page).decode())


def stage_worker():
    print("== Worker ==")
    dbid, ingest = secret("d1-id.txt"), secret("ingest-token.txt")
    code = build_worker()
    meta = {
        "main_module": "index.js",
        "compatibility_date": "2024-11-01",
        "bindings": [
            {"type": "d1", "name": "DB", "id": dbid},
            {"type": "secret_text", "name": "INGEST_SECRET", "text": ingest},
        ],
    }
    b = "----cf" + uuid.uuid4().hex

    def part(name, content, ctype, filename=None):
        disp = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
        return (f"--{b}\r\nContent-Disposition: {disp}\r\nContent-Type: {ctype}\r\n\r\n").encode() + content + b"\r\n"

    body = part("metadata", json.dumps(meta).encode(), "application/json")
    body += part("index.js", code.encode(), "application/javascript+module", "index.js")
    body += f"--{b}--\r\n".encode()
    _, d = req("PUT", f"/accounts/{ACCT}/workers/scripts/{NAME}", raw=body,
               ctype=f"multipart/form-data; boundary={b}")
    if not ok(d, "worker upload"):
        return False
    print(f"  uploaded ({len(code)} bytes, page bundled)")
    return True


def stage_subdomain():
    print("== Subdomain ==")
    _, d = req("GET", f"/accounts/{ACCT}/workers/subdomain")
    sub = (d.get("result") or {}).get("subdomain")
    if not sub:
        cand = "catflap-" + uuid.uuid4().hex[:8]
        _, d = req("PUT", f"/accounts/{ACCT}/workers/subdomain", {"subdomain": cand})
        if not ok(d, "register subdomain"):
            return False
        sub = (d.get("result") or {}).get("subdomain") or cand
        print(f"  registered '{sub}'")
    _, d = req("POST", f"/accounts/{ACCT}/workers/scripts/{NAME}/subdomain", {"enabled": True})
    ok(d, "enable script route")
    url = f"https://{NAME}.{sub}.workers.dev"
    save("worker-url.txt", url)
    print("  URL:", url)
    return True


def _http(method, url, headers, body=None):
    r = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def stage_test():
    print("== Test ==")
    url, ingest = secret("worker-url.txt"), secret("ingest-token.txt")
    s, b = _http("POST", url + "/ingest",
                 {"Authorization": f"Bearer {ingest}", "Content-Type": "application/json"},
                 json.dumps({"events": [{"pet": "TEST", "direction": "In", "ts": 1}]}).encode())
    print("  ingest:", s, b[:200])
    s, b = _http("GET", url + "/api/status", {})
    print("  status:", s, b[:300])
    s, b = _http("GET", url + "/api/events?limit=5", {})
    print("  events:", s, b[:300])
    return True


def stage_access():
    print("== Access ==")
    emails = secret("viewer-emails.txt", required=False)
    if not emails:
        print("  need cloud/.secrets/viewer-emails.txt (one email per line)")
        return False
    emails = [e.strip() for e in emails.replace(",", "\n").split() if e.strip()]
    host = secret("worker-url.txt").replace("https://", "")
    _, org = req("GET", f"/accounts/{ACCT}/access/organizations")
    if not (org.get("result")):
        team = "catflap-" + uuid.uuid4().hex[:6]
        _, o = req("POST", f"/accounts/{ACCT}/access/organizations",
                   {"name": "catflap", "auth_domain": f"{team}.cloudflareaccess.com"})
        ok(o, "zero-trust org")
    # ensure a login method exists (one-time email PIN)
    _, idp = req("GET", f"/accounts/{ACCT}/access/identity_providers")
    if not any(i.get("type") == "onetimepin" for i in (idp.get("result") or [])):
        _, r = req("POST", f"/accounts/{ACCT}/access/identity_providers",
                   {"type": "onetimepin", "name": "One-time PIN", "config": {}})
        ok(r, "one-time-PIN idp")
    # bypass app for /ingest FIRST (more specific path wins)
    _, byp = req("POST", f"/accounts/{ACCT}/access/apps",
                 {"name": "Cat Flap ingest", "domain": f"{host}/ingest",
                  "type": "self_hosted", "session_duration": "24h"})
    if byp.get("success"):
        req("POST", f"/accounts/{ACCT}/access/apps/{byp['result']['id']}/policies",
            {"name": "device", "decision": "bypass", "include": [{"everyone": {}}]})
        print("  /ingest bypass set")
    _, app = req("POST", f"/accounts/{ACCT}/access/apps",
                 {"name": "Cat Flap", "domain": host, "type": "self_hosted", "session_duration": "24h"})
    if not ok(app, "access app"):
        return False
    req("POST", f"/accounts/{ACCT}/access/apps/{app['result']['id']}/policies",
        {"name": "viewers", "decision": "allow", "include": [{"email": {"email": e}} for e in emails]})
    print("  login enabled for:", emails)
    return True


STAGES = {"d1": stage_d1, "worker": stage_worker, "subdomain": stage_subdomain,
          "test": stage_test, "access": stage_access}

if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "deploy"
    if arg == "deploy":
        for s in ["d1", "worker", "subdomain", "test"]:
            if not STAGES[s]():
                print("STOPPED at", s)
                break
    elif arg in STAGES:
        STAGES[arg]()
    else:
        sys.exit("stages: deploy | " + " | ".join(STAGES))
