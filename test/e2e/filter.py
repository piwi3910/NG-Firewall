#!/usr/bin/env python3
"""A small stand-in for Nexora, the DNS filter: its settings API and an engine
that blocks the names of block lists. Usage: filter.py DIRECTORY-OF-THE-FILTER

The installation test uses the real one."""
import base64, hashlib, http.server, ipaddress, json, os, socket, struct, sys, threading, time, urllib.parse, urllib.request
from cryptography.hazmat.primitives.serialization import load_pem_public_key

root = sys.argv[1]
config = {"resolver": {}, "allowlist": [], "upstreams": [], "filter_lists": [], "filter_categories": [], "policy_groups": [], "rewrites": [],
          "tsig_keys": [], "negative_trust_anchors": [], "rpz_zones": [], "catalog_zones": [], "zones": [], "odoh": {},
          "trust_anchors": [{"zone": ".", "ds": "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
                            {"zone": ".", "ds": "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"}]}
names, revision, engines, log = {}, 1, [], []
lock = threading.Lock()


def digest():
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()


def fetch():
    for l in config["filter_lists"]:
        if l["enabled"] and l["url"] not in names:
            names[l["url"]] = set(urllib.request.urlopen(l["url"], timeout=5).read().decode().split())


class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def answer(self, code, body, kind="application/json"):
        b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def user(self):
        text = self.headers.get("Authorization", "").removeprefix("Bearer ")
        raw = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        head, claims, signature = text.split(".")
        load_pem_public_key(open(f"{root}/keys/proxy.pub", "rb").read()).verify(raw(signature), f"{head}.{claims}".encode())
        c = json.loads(raw(claims))
        assert c["aud"] == "nexora" and c["iat"] - 30 < time.time() < c["exp"] <= c["iat"] + 300 and "Cookie" not in self.headers
        return c

    def do(self):
        global config, revision
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
        self.path = self.path.removeprefix("/dns-filter")  # Nexora also answers without it
        path = self.path.removeprefix("/api/v1")
        try:
            who = self.user()
        except Exception as e:
            return self.answer(401, {"code": "unauthenticated", "message": repr(e)})
        if path == self.path:
            return self.answer(200, f"<title>filter</title>{who['preferred_username']} {who['role']}", "text/html")
        if self.command != "GET" and who["role"] == "viewer":
            return self.answer(403, {"code": "forbidden", "message": "viewer"})
        with lock:
            if (self.command, path) == ("GET", "/dns-config?include_secrets=true"):
                assert who["role"] == "admin"
                return self.answer(200, {"digest": digest(), "version": 1, "config": config})
            if (self.command, path) == ("PUT", "/dns-config"):
                if body["if_digest"] != digest():
                    return self.answer(409, {"code": "config_changed", "message": "changed"})
                config = {**config, **body["config"]}
                fetch()
                return self.answer(200, {"digest": digest(), "version": 1, "applied": True, "changes": []})
            if self.command == "GET" and path.startswith("/query-log?"):
                want = urllib.parse.parse_qs(path.partition("?")[2])
                since, part, kind = want["from"][0][:19], want.get("name", [""])[0], want.get("filter")
                return self.answer(200, {"records": [r for r in reversed(log[-1000:]) if r["time"][:19] >= since and part in r["name"] and (not kind or r["filter"] in kind)], "next_cursor": None})
            at, _, query = path.partition("?")
            if self.command == "GET" and at == "/dashboard/series":
                blocked = sum(r["filter"] == "blocked" for r in log)
                return self.answer(200, {"step_seconds": 60, "points": [{"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "qps": len(log) / 60, "blocked_qps": blocked / 60, "cache_hit_ratio": 0, "cache_stale_ratio": 0, "p50_ms": 1}]})
            if self.command == "GET" and at == "/dashboard/top":
                return self.answer(200, {"domains": [], "blocked_domains": [], "clients": [], "categories": []})
            if (self.command, path) == ("GET", "/filter-lists"):
                return self.answer(200, [{"id": l["name"], "name": l["name"], "url": l["url"], "enabled": l["enabled"], "entry_count": len(names.get(l["url"], ())), "last_error": ""} for l in config["filter_lists"]])
            if self.command == "POST" and path.startswith("/filter-lists/") and path.endswith("/refresh"):
                return self.answer(200, {})
            if self.command == "GET" and path in ("/filter-categories", "/rpz-zones", "/catalog-zones"):
                return self.answer(200, [])
            if (self.command, path) == ("GET", "/zones"):
                return self.answer(200, [{"id": z["name"], "name": z["name"], "kind": z.get("kind", "primary"), "serial": 1} for z in config["zones"]])
            if (self.command, path) == ("GET", "/engines"):
                return self.answer(200, engines)
            if (self.command, path) == ("POST", "/join-tokens"):
                engines.append({"id": "1"})
                open(f"{root}/engine/state/identity", "w").close()
                return self.answer(201, {"token": "token"})
            if (self.command, path) == ("POST", "/zones"):
                config["zones"].append({"name": body["name"], "kind": body["kind"], "records": [f"{body['name']} 3600 NS {n}" for n in body["nameservers"]]})
                return self.answer(201, {"id": body["name"]})
            if self.command == "POST" and path.startswith("/zones/") and path.endswith("/records"):
                next(z for z in config["zones"] if z["name"] == path.split("/")[2])["records"].append("{name} {ttl} {type} {data}".format(**body))
                return self.answer(201, {"id": "1"})
            part = {"/resolver-settings": "resolver", "/resolution": "resolution", "/dnssec/settings": "dnssec", "/access-control": "access_control"}.get(path)
            if part:
                if self.command == "PUT":
                    config[part], revision = {k: v for k, v in body.items() if k != "revision"}, revision + 1
                return self.answer(200, {**config.get(part, {}), "revision": revision})
            for section, key in ("upstreams", "name"), ("forward_zones", "domain"):
                at, _, item = path.partition("?")[0][1:].partition("/")
                if at != section.replace("_", "-"):
                    continue
                if self.command == "POST":
                    config[section] = config.get(section, []) + [body]
                    return self.answer(201, body)
                if self.command == "DELETE":
                    config[section] = [x for x in config[section] if x[key] != item]
                    return self.answer(200, {})
                return self.answer(200, [{**x, "id": x[key], "revision": revision} for x in config.get(section, [])])
            if (self.command, path) == ("GET", "/allowlist"):
                return self.answer(200, {"domains": config["allowlist"], "revision": revision})
            if (self.command, path) == ("PUT", "/allowlist"):
                config["allowlist"], revision = body["domains"], revision + 1
                return self.answer(200, {"domains": config["allowlist"], "revision": revision})
        self.answer(404, {"code": "not_found", "message": path})

    do_GET = do_PUT = do_POST = do_DELETE = do


def ask(q, who, reply):
    if q[2] >> 3 & 15:
        return reply(q[:2] + bytes([q[2] | 0x80, 4]) + bytes(8))  # not a question
    name, i = [], 12
    while q[i]:
        name.append(q[i + 1:i + 1 + q[i]].decode("latin-1").lower())
        i += q[i] + 1
    parents = {".".join(name[n:]) for n in range(len(name))}
    print(who, ".".join(name), flush=True)
    kind = struct.unpack(">H", q[i + 1:i + 3])[0]
    def note(filtered, code):
        t = time.time()
        log.append({"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1e6):06}Z", "client": who, "name": ".".join(name),
                    "qtype": {1: "A", 28: "AAAA", 10: "NULL", 16: "TXT"}.get(kind, str(kind)), "rcode": {0: "NOERROR", 3: "NXDOMAIN"}.get(code, "SERVFAIL"), "filter": filtered})
    group = [g["filter_lists"] for g in config["policy_groups"] if any(ipaddress.ip_address(who) in ipaddress.ip_network(n) for n in g["cidrs"])]
    lists = [names.get(l["url"], set()) for l in config["filter_lists"] if l["enabled"] and (not group or l["name"] in group[0])]
    if any(parents & l for l in lists) and not parents & set(config["allowlist"]):
        note("blocked", 0)
        return reply(q[:2] + b"\x81\x80" + q[4:6] + struct.pack(">3H", 1, 0, 0) + q[12:i + 5] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(4))
    own = [r.split() for z in config["zones"] for r in z.get("records", [])]
    for n, _, k, data in (r for r in own if r[0].rstrip(".") == ".".join(name) and r[2] == "A" and kind == 1):
        note("allowed", 0)
        return reply(q[:2] + b"\x85\x80" + q[4:6] + struct.pack(">3H", 1, 0, 0) + q[12:i + 5] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(data))
    zones = [z for z in config.get("forward_zones", []) if z["domain"].rstrip(".") in parents]
    if zones or config["upstreams"]:
        to = max(zones, key=lambda z: len(z["domain"]))["addresses"][0] if zones else config["upstreams"][0]["address"]
        host, port = to.split(":")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(q, (host, int(port)))
        got = s.recv(4096)
        note("allowed", got[3] & 15)
        reply(got)


threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 5302), Api).serve_forever, daemon=True).start()
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
s.bind(("::", 5300))
while True:
    q, to, _, who = s.recvmsg(4096, 64)
    # The answer comes from the address that was asked. 0 lets the route choose the port.
    to = [(level, kind, x[:16] + bytes(4)) for level, kind, x in to if kind == socket.IPV6_PKTINFO]
    threading.Thread(target=ask, args=(q, who[0].removeprefix("::ffff:"), lambda b, who=who, to=to: s.sendmsg([b], to, 0, who)), daemon=True).start()
