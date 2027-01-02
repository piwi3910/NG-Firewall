#!/usr/bin/env python3
"""Imitates the REST API of a MikroTik switch: fakeswitch.py PORT CERTIFICATE KEY [MAC=PORT...]

The arguments at the end are the devices that the switch sees at its ports.
GET /all tells everything that is set, without a password."""
import base64, http.server, json, socketserver, ssl, sys

port, cert, key, *seen = sys.argv[1:]
one = {
    "system/resource": {"version": "7.22 (stable)", "board-name": "CRS326-24G-2S+"},
    "system/identity": {"name": "office-switch"},
    "ip/neighbor/discovery-settings": {"protocol": "cdp,mndp", "discover-interface-list": "none", "mode": "tx-and-rx"},
    "ip/dns": {"servers": "8.8.8.8", "dynamic-servers": ""},
    "system/ntp/client": {"enabled": "false", "servers": ""},
    "system/clock": {"time-zone-name": "UTC"},
    "reboots": {"count": 0},
}
ports = [f"ether{n}" for n in range(1, 9)]
many = {
    "interface/bridge": [{".id": "*1", "name": "bridge", "mac-address": "02:AA:00:00:00:01", "vlan-filtering": "true", "dhcp-snooping": "false"}],
    "interface/bridge/port": [{".id": f"*{n + 1}", "interface": p, "bridge": "bridge", "pvid": "1"} for n, p in enumerate(ports)],
    "interface/bridge/vlan": [],
    "interface/bridge/host": [{"mac-address": m.upper(), "on-interface": p, "bridge": "bridge"} for m, p in (s.split("=") for s in seen)],
    "interface/bridge/filter": [],
    "interface": [{".id": f"*{n + 1}", "name": p, "type": "ether", "disabled": "false", "running": str(n < 4).lower()} for n, p in enumerate(ports)]
        + [{".id": "*20", "name": "lte1", "type": "lte", "disabled": "false", "running": "true"}],
    "interface/ethernet": [{"name": p, "running": str(n < 4).lower()} for n, p in enumerate(ports)],
    "ip/dhcp-server": [],
    "ip/firewall/nat": [],
    "ip/arp": [],
}
count = 0


class Switch(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, code, body=None):
        b = b"" if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def serve(self):
        global count
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "{}")
        if self.path == "/all":
            return self.reply(200, one | many)
        if self.headers.get("Authorization") != "Basic " + base64.b64encode(b"firewall:switch-password").decode():
            return self.reply(401, {"error": 401, "message": "Unauthorized"})
        menu = self.path.removeprefix("/rest/")
        if self.command == "GET" and menu in one | many:
            return self.reply(200, (one | many)[menu])
        if self.command == "POST" and menu == "system/reboot":
            one["reboots"]["count"] += 1
            return self.reply(200, [])
        if self.command == "POST" and menu.removesuffix("/set") in one:
            one[menu.removesuffix("/set")].update(body)
            return self.reply(200, [])
        if self.command == "PUT" and menu in many:
            count += 1
            many[menu].append({".id": f"*F{count}"} | body)
            return self.reply(201, many[menu][-1])
        menu, _, id = menu.rpartition("/")
        entry = next((e for e in many.get(menu, []) if e.get(".id") == id), None)
        if entry and self.command == "PATCH":
            entry.update(body)
            return self.reply(200, entry)
        if entry and self.command == "DELETE":
            many[menu].remove(entry)
            return self.reply(204)
        self.reply(400, {"error": 400, "message": "Bad Request", "detail": "no such command or directory"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = serve


class Server(socketserver.ThreadingTCPServer):
    # The one of http.server looks up its own name first, which takes long without DNS.
    allow_reuse_address = daemon_threads = True


server = Server(("", int(port)), Switch)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
