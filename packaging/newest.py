#!/usr/bin/env python3
"""Lets the modules use the newest versions of their programs, where these stay
compatible: the newest patch of K3s, the newest build of Debian, and the newest
commits of Nexora and Fast LLM Proxy whose checks passed. It changes the
Dockerfiles, which name what was released last, so that no release goes back. Builds of main, releases and
updates of modules run this, pull requests do not. When a server does not answer,
the version stays.

Suricata and PostgreSQL come from Debian, so every build has the newest."""
import json, os, re, sys, urllib.request

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "modules")


def get(url):
    headers = {"Accept": "application/json"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
        return json.load(r)


def image(repository, pattern):
    """The newest tag that fits, with its digest for all processors."""
    tags = get(f"https://hub.docker.com/v2/repositories/{repository}/tags?page_size=100&ordering=last_updated")["results"]
    fits = [t for t in tags if re.fullmatch(pattern, t["name"]) and t.get("digest") and {"amd64", "arm64"} <= {i["architecture"] for i in t["images"]}]
    best = max(fits, key=lambda t: [int(n) for n in re.findall(r"\d+", t["name"])])
    return best["name"], best["digest"]


def commit(repository, now):
    """The newest commit of main that is newer than now and passed its checks."""
    ahead = get(f"https://api.github.com/repos/{repository}/compare/{now}...main?per_page=100")
    for c in reversed(ahead["commits"]):
        runs = get(f"https://api.github.com/repos/{repository}/commits/{c['sha']}/check-runs?per_page=100")["check_runs"]
        if runs and all(r["status"] == "completed" and r["conclusion"] in ("success", "skipped", "neutral") for r in runs):
            return c["sha"]
    if ahead["commits"]:
        # Look at this one: an installed firewall can have a newer one already.
        print(f"::warning::{repository}: none of the {len(ahead['commits'])} commits after {now[:12]} has passed all its checks, so that one stays")
    return now


def change(file, pattern, newest):
    path = os.path.join(HERE, file)
    with open(path) as f:
        text = f.read()
    m = re.search(pattern, text)
    if not m:
        sys.exit(f"{file} has no {pattern}")
    try:
        new = newest(m)
    except (OSError, ValueError, KeyError) as e:
        print(f"{file}: {m[0]} stays, because its server did not help: {e!r}", file=sys.stderr)
        return
    if new != m[0]:
        with open(path, "w") as f:
            f.write(text.replace(m[0], new))
        print(f"{file}: {m[0]} -> {new}")


def k3s(m):
    name, digest = image("rancher/k3s", re.escape(m[1]) + r"\.\d+-k3s\d+")
    return f"rancher/k3s:{name}@{digest}"


def debian(m):
    return "debian:trixie@" + image("library/debian", "trixie")[1]


change("Dockerfile", r"rancher/k3s:(v\d+\.\d+)\.\S+", k3s)
change("Dockerfile", r"debian:trixie@sha256:[0-9a-f]{64}", debian)
for file, repository in ("dnsfilter/Dockerfile", "azrtydxb/nexora"), ("aigateway/Dockerfile", "azrtydxb/Fastllm-proxy"):
    change(file, re.escape(repository) + r"\.git#([0-9a-f]{40})", lambda m: f"{repository}.git#" + commit(repository, m[1]))
