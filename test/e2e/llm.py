#!/usr/bin/env python3
"""A small stand-in for Fast LLM Proxy, the AI gateway: its settings, usage and
chat requests. Usage: llm.py SECRETS-FILE [ADDRESS CERTIFICATES]

The address is where all services are that requests were on their way to.

It is used when the real one is not next to kvguardd."""
import hashlib, hmac, http.client, http.server, json, socket, ssl, sys, threading, time, urllib.request

secrets = json.load(open(sys.argv[1]))
settings, digest, seen = {"providers": [], "models": [], "callers": []}, None, {}


def signed(value):
    """What the firewall says about who asks, or nothing."""
    head, _, signature = (value or "").rpartition(".")
    good = hmac.new(secrets["caller"].encode(), head.encode(), hashlib.sha256).hexdigest()
    if not head.startswith("v1.") or not hmac.compare_digest(good, signature):
        return None
    claims = json.loads(bytes.fromhex(head[3:]))
    return claims if time.time() < claims["exp"] <= time.time() + 300 else None


class Base(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    def body(self): return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def answer(self, code, body, kind="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def error(self, code, text): self.answer(code, {"error": {"message": text}})


class Models(Base):
    def do_GET(self): self.answer(200, {}) if self.path == "/livez" else self.error(404, "no")

    def do_POST(self):
        ask, who = json.loads(self.body()), signed(self.headers.get("x-fastllm-caller"))
        if not who or "user" in who:
            return self.error(401, "who are you")
        caller = next((c for c in settings["callers"] if c["name"] == who["principal"]), None)
        if self.path == "/v1/mcp":
            return self.tools(ask, caller)
        if not caller or "origin" not in who and not any(m in ("*", ask["model"]) for m in caller["models"]):
            return self.error(403, "not allowed")
        if "origin" in who:
            return self.go_on(who, ask)
        used = seen.setdefault(caller["name"], [])
        used[:] = [t for t in used if t > time.time() - 60] + [time.time()]
        if len(used) > caller.get("requests_per_min", 1e9):
            return self.error(429, "too many")
        m = next(m for m in settings["models"] if m["name"] == ask["model"])
        for r in m.get("rules", []):
            if caller["name"] in (r.get("callers") or [caller["name"]]) and len(json.dumps(ask)) / 4 >= r["when"].get("min_prompt_tokens", 0):
                if "deny" in r:
                    return self.error(r["deny"]["status"], r["deny"]["message"])
                m = r
                break
        for t in m["targets"]:
            p = next(p for p in settings["providers"] if p["name"] == t["provider"])
            r = urllib.request.Request(p["api_base"] + "/chat/completions", json.dumps({**ask, "model": t["model"]}).encode(),
                                       {"Content-Type": "application/json", "Authorization": "Bearer " + p.get("upstream_api_key", "")})
            try:
                return self.answer(200, urllib.request.urlopen(r, timeout=5).read())
            except OSError:
                pass
        self.error(502, "nobody answers")


    def tools(self, ask, caller):
        servers = {t["name"]: t for t in settings.get("tool_servers", []) if t["name"] in caller.get("tool_servers", [])}
        def call(t, method, params):
            h = {"Content-Type": "application/json", "Authorization": "Bearer " + t.get("upstream_api_key", "")}
            send = lambda m: urllib.request.urlopen(urllib.request.Request(t["url"], json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": params}).encode(), h), timeout=5)
            h["Mcp-Session-Id"] = send("initialize").headers["Mcp-Session-Id"]
            return json.loads(send(method).read())["result"]
        if ask["method"] == "tools/list":
            return self.answer(200, {"id": ask["id"], "result": {"tools": [{**x, "name": f"{n}__{x['name']}"} for n, t in servers.items() for x in call(t, "tools/list", {})["tools"]]}})
        server, _, tool = ask["params"]["name"].partition("__")
        if server not in servers:
            return self.answer(200, {"id": ask["id"], "error": {"code": -32602, "message": "no"}})
        self.answer(200, {"id": ask["id"], "result": call(servers[server], "tools/call", {"name": tool})})

    def go_on(self, who, ask):
        if ask["model"] not in who.get("models", [ask["model"]]):
            return self.error(403, "not allowed")
        host = who["origin"].removeprefix("https://")
        c = http.client.HTTPSConnection(host, context=ssl.create_default_context(cafile=sys.argv[3]))
        c._create_connection = lambda _, *a: socket.create_connection((sys.argv[2], 443), 5)
        c.request("POST", self.path, json.dumps(ask), {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "x-fastllm-caller")})
        r = c.getresponse()
        self.answer(r.status, r.read())


class Admin(Base):
    def do_GET(self):
        who = signed(self.headers.get("x-fastllm-admin"))
        path, _, query = self.path.partition("?")
        if self.path == "/healthz":
            self.answer(200, {})
        elif not who or "user" not in who:
            self.error(401, "sign in")
        elif self.path == "/admin/settings":
            self.answer(200, {"digest": digest})
        elif path == "/admin/timeseries":
            n = sum(map(len, seen.values()))
            self.answer(200, [{"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "requests": n, "prompt_tokens": 3 * n, "completion_tokens": 4 * n, "unpriced_requests": n}])
        elif path == "/admin/usage":
            self.answer(200, [{"key": k, "requests": len(v), "prompt_tokens": 3 * len(v), "completion_tokens": 4 * len(v)} for k, v in seen.items()] if "group_by=principal" in query else [])
        elif path == "/admin/budgets":
            self.answer(200, [])
        elif path == "/admin/providers":
            self.answer(200, [{"id": p["name"], "name": p["name"]} for p in settings["providers"]])
        else:
            self.error(404, "no")

    def do_PUT(self):
        global settings, digest
        b, who = self.body(), signed(self.headers.get("x-fastllm-admin"))
        if not who or who.get("role") != "operator":
            return self.error(403, "no")
        settings, digest = json.loads(b), hashlib.sha256(b).hexdigest()
        self.answer(200, {"digest": digest})

    def do_POST(self):
        self.body()
        self.answer(200, {})


threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 5304), Models).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 5305), Admin).serve_forever()
