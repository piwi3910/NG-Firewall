#!/usr/bin/env python3
"""Starts every app of the catalogue the way the firewall does, and opens its
web page: with the memory it gets there, as root of a user namespace, without raw
sockets, and with empty directories that only this root may write.

    test/apps/run.py [app...]

Needs root, docker and python3-yaml. Starts a docker of its own. Set HTTPS_PROXY
where only a proxy leads to the internet.
"""
import json, os, re, secrets, shutil, socket, ssl, subprocess, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../..")
WORK = "/var/lib/kvguard-test-apps"
SOCKET = f"unix://{WORK}/docker.sock"
FIRST = 100000  # root of the containers
SECONDS = 180


def docker(*args, check=True):
    p = subprocess.run(["docker", "-H", SOCKET, *args], capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"docker {' '.join(args[:3])}: {p.stderr.strip()[-600:]}")
    return p.stdout.strip() if check else p.stdout + p.stderr


def opens(url):
    ctx = ssl._create_unverified_context()
    web = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    try:
        with web.open(url, timeout=10) as r:
            return r.status == 200 and len(r.read()) > 100
    except OSError:
        return False


def answers(place, pod):
    host, port = place.rsplit(":", 1)
    if host == "127.0.0.1":
        pid = docker("inspect", "-f", "{{.State.Pid}}", pod)
        return subprocess.run(["nsenter", "-t", pid, "-n", "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}"], capture_output=True).returncode == 0
    try:
        socket.create_connection((host, int(port)), 2).close()
        return True
    except OSError:
        return False


def run(app, number):
    values = {"secret": secrets.token_hex(16)}
    for i, p in enumerate(p for p in app["parts"] if not p.get("companion")):
        values["address" + ("/" + p["name"] if p.get("name") else "")] = f"10.213.{number}.{10 + i}"
    for s in app.get("settings", []):
        values[s["name"]] = "http://" + values["address"] if s["name"] == "DOMAIN" else "test-" + secrets.token_hex(8)
    fill = lambda t: re.sub(r"\{([\w/]+)\}", lambda m: values[m[1]], str(t))
    names, pod = [], ""
    # Parts first, because the main one can wait for them.
    for p in reversed(app["parts"]):
        part = p.get("name", "")
        name = app["name"] + ("-" + part if part else "")
        names.append(name)
        # The first one of a pod makes its network, and the others join it.
        shared = p.get("companion") or not part
        if shared and pod:
            network = ["--network", "container:" + pod]
        else:
            network = ["--network", "apps", "--ip", values["address" if shared else "address/" + part], "--sysctl", "net.ipv4.ping_group_range=0 65535"]
        if shared:
            pod = pod or name
        cmd = ["run", "-d", "--name", name, *network, "--cap-drop", "NET_RAW", "--memory", f"{p['memoryMb']}m", "--restart", "always"]
        for v in p.get("volumes", []):
            d = os.path.join(WORK, "volumes", name, v.strip("/").replace("/", "_"))
            os.makedirs(d)
            os.chown(d, FIRST, FIRST)
            cmd += ["-v", f"{d}:{v}"]
        for k, v in p.get("environment", {}).items():
            cmd += ["-e", f"{k}={fill(v)}"]
        if "user" in p:
            cmd += ["--user", str(p["user"])]
        start = time.time()
        while "waitFor" in p and not answers(fill(p["waitFor"]), pod):
            if time.time() - start > SECONDS:
                raise RuntimeError("nothing answers at " + fill(p["waitFor"]))
            time.sleep(1)
        docker(*cmd, p["image"], *p.get("arguments", []))
    start, url = time.time(), fill(app["web"])
    try:
        while not opens(url):
            if time.time() - start > SECONDS:
                raise RuntimeError(f"{url} does not open. The end of its log:\n" + "\n".join(docker("logs", "--tail", "25", n, check=False) for n in names))
            time.sleep(1)
        took = time.time() - start
        # It has to survive the first minute, and a restart with what it stored.
        time.sleep(20)
        stats = [json.loads(docker("stats", "--no-stream", "--format", "{{json .}}", n)) for n in names]
        again = [docker("inspect", "-f", "{{.RestartCount}} {{.State.OOMKilled}}", n) for n in names]
        docker("restart", "-t", "20", *names)
        start = time.time()
        while not opens(url):
            if time.time() - start > SECONDS:
                raise RuntimeError(f"{url} does not open after a restart")
            time.sleep(1)
        return f"opens after {took:.0f} s, and {time.time() - start:.0f} s after a restart. Memory: {', '.join(s['MemUsage'] for s in stats)}. Restarts, out of memory: {', '.join(again)}"
    finally:
        docker("rm", "-f", *names, check=False)


def main():
    with open(os.path.join(ROOT, "internal/catalog/apps.yaml")) as f:
        # Virtual machines are for test/machines/.
        apps = [a for a in yaml.safe_load(f) if "parts" in a]
    if sys.argv[1:]:
        apps = [a for a in apps if a["name"] in sys.argv[1:]]
    shutil.rmtree(WORK + "/volumes", ignore_errors=True)
    os.makedirs(WORK, exist_ok=True)
    for f in ("/etc/subuid", "/etc/subgid"):
        if "dockremap:" not in open(f).read():
            with open(f, "a") as out:
                out.write(f"dockremap:{FIRST}:65536\n")
    if subprocess.run(["id", "dockremap"], capture_output=True).returncode:
        subprocess.run(["useradd", "-r", "-s", "/usr/sbin/nologin", "dockremap"], check=True)
    with open(WORK + "/log", "w") as out:
        daemon = subprocess.Popen(["dockerd", "--userns-remap", "dockremap", "--data-root", WORK + "/data", "--exec-root", WORK + "/run", "--pidfile", WORK + "/pid",
                                   "-H", SOCKET, "--bridge", "none", "--iptables=false", "--ip6tables=false"], stdout=out, stderr=out)
    try:
        for _ in range(60):
            if subprocess.run(["docker", "-H", SOCKET, "info"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        if left := docker("ps", "-aq").split():
            docker("rm", "-f", *left)
        docker("network", "rm", "apps", check=False)
        docker("network", "create", "--subnet", "10.213.0.0/16", "--gateway", "10.213.255.1", "apps")
        # As on the firewall: traffic inside a bridge does not pass the rules, here
        # those that another docker made.
        subprocess.run(["sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=0"], check=False)

        def one(job):
            number, app = job
            try:
                for p in app["parts"]:
                    docker("pull", "-q", p["image"])
                return True, f"{app['name']}: {run(app, number)}"
            except (RuntimeError, OSError) as e:
                return False, f"{app['name']}: FAILED: {e}"
        bad = 0
        with ThreadPoolExecutor(3) as pool:
            for ok, text in pool.map(one, enumerate(apps)):
                bad += not ok
                print(text, flush=True)
        return bad
    finally:
        daemon.terminate()
        daemon.wait()


sys.exit(main())
