"""The DNS server of example.test, for proving names with a record.

It runs on the outside and answers the firewall and the certificate authority. The
records are added over HTTP, the way that the provider httpreq does it.
"""
import http.server, json, socketserver, struct, sys, threading

address, firewall = sys.argv[1:]
records = {}  # values by name


def name(s):
    return b"".join(bytes([len(p)]) + p.encode() for p in s.strip(".").split(".") if p) + b"\0"


def answers(q, kind):
    soa = name("ns.example.test") + name("admin.example.test") + struct.pack(">5I", 1, 60, 60, 600, 1)
    if q == "example.test" and kind == 6:
        return [(6, soa)], []
    if q == "example.test" and kind == 2:
        return [(2, name("ns.example.test"))], []
    if q == "ns.example.test" and kind == 1:
        return [(1, bytes(map(int, address.split("."))))], []
    if kind == 16 and q in records:
        return [(16, bytes([len(v)]) + v.encode()) for v in records[q]], []
    if kind == 1 and q.endswith("example.test") and not q.startswith("_"):
        return [(1, bytes(map(int, firewall.split("."))))], []
    return [], [(6, soa)] if q.endswith("example.test") else []


def reply(m):
    i, parts = 12, []
    while m[i]:
        parts.append(m[i + 1:i + 1 + m[i]].decode().lower())
        i += 1 + m[i]
    q, kind = ".".join(parts), struct.unpack(">H", m[i + 1:i + 3])[0]
    found, authority = answers(q, kind)
    rr = lambda owner, x: owner + struct.pack(">HHIH", x[0], 1, 1, len(x[1])) + x[1]
    # AA, and RA because it answers as a resolver too.
    head = m[:2] + struct.pack(">HHHHH", 0x8580, 1, len(found), len(authority), 0)
    return head + m[12:i + 5] + b"".join(rr(b"\xc0\x0c", x) for x in found) + b"".join(rr(name("example.test"), x) for x in authority)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(reply(self.request[0]), self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        r = reply(self.rfile.read(struct.unpack(">H", self.rfile.read(2))[0]))
        self.wfile.write(struct.pack(">H", len(r)) + r)


class Web(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        x = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        q = x["fqdn"].strip(".").lower()
        if self.path == "/present":
            records.setdefault(q, []).append(x["value"])
        else:
            records[q].remove(x["value"])
        self.send_response(200 if self.headers.get("Authorization") else 401)
        self.end_headers()

    def do_GET(self):  # what is left
        b = json.dumps(records).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


socketserver.ThreadingTCPServer.allow_reuse_address = True
for s in (socketserver.ThreadingUDPServer((address, 53), UDP), socketserver.ThreadingTCPServer((address, 53), TCP)):
    threading.Thread(target=s.serve_forever, daemon=True).start()
# The server class for HTTP would first look up the name of this machine.
socketserver.ThreadingTCPServer((address, 5380), Web).serve_forever()
