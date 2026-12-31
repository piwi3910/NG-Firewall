#!/usr/bin/env python3
"""Attacks the web interface and API of a test firewall, from its own network.
Never point it at a firewall that people use: it tries to block sign-ins and to
fill the memory.

  test/security/attack.py ADDRESS[:PORT] PASSWORD [--from ADDRESS]

It signs in as admin with PASSWORD. The attacks come from the address --from, so
that the firewall blocks that one and no other."""
import argparse, collections, concurrent.futures, http.client, json, socket, ssl, sys, time, warnings

warnings.simplefilter("ignore", DeprecationWarning)  # old encryption is what this tries

a = argparse.ArgumentParser()
a.add_argument("address")
a.add_argument("password")
a.add_argument("--from", dest="source")
a = a.parse_args()
host, _, port = a.address.partition(":")
port = int(port or 443)
ctx = ssl._create_unverified_context()
failed = []


def ask(method, path, body=None, headers={}, source=None, timeout=60):
    c = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx, source_address=(source, 0) if source else None)
    c.putrequest(method, path, skip_host="Host" in headers)
    h = {"Content-Type": "application/json", **headers}
    if body is not None:
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        h.setdefault("Content-Length", str(len(body)))
    for k, v in h.items():
        c.putheader(k, v)
    c.endheaders()
    try:
        if body:
            c.send(body)
    except OSError:
        pass  # an answer before the end of a body is fine
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data, r.headers


def expect(what, ok, detail=""):
    print("ok    " if ok else "FAILED", what, detail if not ok else "", flush=True)
    if not ok:
        failed.append(what)


def tls(version, ciphers=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    c.set_ciphers("ALL:@SECLEVEL=0")
    c.minimum_version = c.maximum_version = version
    try:
        with socket.create_connection((host, port), 10) as s, c.wrap_socket(s):
            return True
    except OSError:
        return False


status, data, _ = ask("POST", "/api/v1/session", {"username": "admin", "password": a.password})
assert status == 200, data
token = json.loads(data)["token"]
me = {"Authorization": "Bearer " + token}
cookie = {"Cookie": "__Host-ngfw=" + token}

# What strangers can reach.
for path in ("/api/v1/config/running", "/api/v1/config/draft", "/api/v1/users", "/api/v1/audit", "/api/v1/metrics", "/api/v1/backup"):
    s = ask("GET", path)[0]
    expect(f"a stranger gets nothing from {path}", s in (401, 404), s)
for path in ("/../../../../etc/shadow", "/%2e%2e/%2e%2e/%2e%2e/etc/shadow", "/..%2f..%2f..%2fetc/shadow", "/assets/..%5c..%5cetc/shadow", "//etc/shadow", "/api/v1/../../etc/shadow"):
    s, data, _ = ask("GET", path)
    expect(f"no file of the system through {path}", b"root:" not in data, s)
for who in ("Forwarded", "X-Forwarded-For", "X-Real-IP", "Ngfw-Central-User"):
    s = ask("GET", "/api/v1/config/running", headers={who: "127.0.0.1", "Ngfw-Central-Rights": "255"})[0]
    expect(f"the header {who} gives no rights", s == 401, s)

# What another website can do with the browser of an administrator.
for h in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}):
    s = ask("DELETE", "/api/v1/config/draft", headers={**cookie, **h})[0]
    expect("another website cannot use a session: " + next(iter(h)), s == 403, s)
_, _, h = ask("GET", "/")
expect("no other website can show ours in a frame", "frame-ancestors 'none'" in h.get("Content-Security-Policy", ""), dict(h))
expect("scripts come only from the firewall", "default-src 'self'" in h.get("Content-Security-Policy", "") and "script-src" not in h["Content-Security-Policy"])

# Old encryption.
expect("TLS 1.0 is refused", not tls(ssl.TLSVersion.TLSv1))
expect("TLS 1.1 is refused", not tls(ssl.TLSVersion.TLSv1_1))
expect("TLS 1.3 works", tls(ssl.TLSVersion.TLSv1_3))

# Text that would write lines of its own into the files of other programs.
s, data, _ = ask("GET", "/api/v1/config/draft", headers=me)
draft = json.loads(data)
for name in ('x" drop; }', "x\ninclude /etc/shadow", "../../x", '/x" y;}'):
    c = json.loads(json.dumps(draft["config"]))
    c["zones"].append({"name": name, "interfaces": []})
    s, data, _ = ask("PUT", "/api/v1/config/draft", {"revision": draft["revision"], "config": c}, me)
    if s == 200:
        d = json.loads(data)
        draft["revision"] = d["revision"]
        expect(f"the name {name!r} is refused", bool(d["problems"]))
        s, data, _ = ask("PUT", "/api/v1/config/draft", {"revision": draft["revision"], "config": draft["config"]}, me)
        draft["revision"] = json.loads(data)["revision"]
    else:
        expect(f"the name {name!r} is refused", s in (400, 409, 422), s)

# Many at once. The firewall has to go on answering.
big = b'{"revision":0,"config":{"policies":[' + b",".join([b"{}"] * 2_000_000) + b"]}}"
with concurrent.futures.ThreadPoolExecutor(64) as pool:
    def flood(_):
        try:
            return ask("PUT", "/api/v1/config/draft", big, source=a.source)[0]
        except OSError:
            return 0  # cut off
    start = time.time()
    got = collections.Counter(pool.map(flood, range(100)))
    expect("large requests of strangers are refused", set(got) <= {0, 401, 413, 429}, got)
    expect("without costing time", time.time() - start < 60, f"{time.time() - start:.0f} seconds")

    slow = []
    for _ in range(500):
        try:
            s = socket.create_connection((host, port), 5, source_address=(a.source, 0) if a.source else None)
            slow.append(s)
        except OSError:
            break
    start = time.time()
    s = ask("GET", "/api/v1/status", headers=me)[0]
    expect(f"{len(slow)} idle connections keep nobody out", s == 200 and time.time() - start < 10, f"{s} after {time.time() - start:.0f} seconds")
    for s in slow:
        s.close()

    # Last, because it blocks this address.
    got = collections.Counter(pool.map(lambda n: ask("POST", "/api/v1/session", {"username": "admin", "password": f"guess {n}"}, source=a.source)[0], range(60)))
    expect("60 guesses at once give at most 5 answers", got[401] <= 5 and got[200] == 0 and sum(got.values()) == 60, got)
s = ask("GET", "/api/v1/status", headers=me)[0]
expect("who is signed in goes on working", s == 200, s)
sys.exit(f"{len(failed)} attacks worked" if failed else 0)
