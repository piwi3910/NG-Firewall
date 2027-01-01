#!/usr/bin/env python3
"""Brings the images in apps.yaml to the newest version that their tags allow,
and lists what changed. Run it before a release, read what the makers say about
the new versions, and start them with test/apps/run.py.

Of the systems, only those with a fixed file are here: Fedora and Home Assistant OS. The
addresses of the others always have the newest file of a version, and a new version
is for people to choose.
"""
import json, os, re, sys, urllib.request
import yaml

FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apps.yaml")
numbers = lambda tag: [int(n) for n in re.findall(r"\d+", tag)]


def tags(repository):
    """Yields the newest tags, with the digest for all processors."""
    url = f"https://hub.docker.com/v2/repositories/{repository}/tags?page_size=100&ordering=last_updated"
    for _ in range(5):
        with urllib.request.urlopen(url, timeout=30) as r:
            page = json.load(r)
        for t in page["results"]:
            if {"amd64", "arm64"} <= {i["architecture"] for i in t["images"]} and t.get("digest"):
                yield t["name"], t["digest"]
        url = page.get("next")
        if not url:
            return


def get(url):
    # GitHub answers few questions per hour without this.
    token = os.environ.get("GH_TOKEN") if url.startswith("https://api.github.com/") else None
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"} if token else {}), timeout=30) as r:
        return json.load(r)


def fedora():
    """The newest version, and per processor the image with its SHA-256."""
    files = [f for f in get("https://fedoraproject.org/releases.json") if f["variant"] == "Cloud" and "Generic" in f["link"] and f["link"].endswith(".qcow2") and f["version"].isdigit()]
    version = max((f["version"] for f in files), key=int)
    return version, {a: (f["link"], f["sha256"]) for f in files if f["version"] == version for a, b in {"amd64": "x86_64", "arm64": "aarch64"}.items() if f["arch"] == b}


def home_assistant():
    r = get("https://api.github.com/repos/home-assistant/operating-system/releases/latest")
    files = {f["name"]: f for f in r["assets"]}
    found = {a: files[f"haos_{b}-{r['tag_name']}.qcow2.xz"] for a, b in {"amd64": "ova", "arm64": "generic-aarch64"}.items()}
    return r["tag_name"], {a: (f["browser_download_url"], f["digest"].removeprefix("sha256:")) for a, f in found.items()}


def system(text, app, version, images):
    """Puts other images in the part of the text that is about the app."""
    start = text.index(f"- name: {app['name']}\n")
    end = text.find("\n- name: ", start)
    part = old = text[start : end if end > 0 else len(text)]
    now = app["system"]
    part = re.sub(r"(\n    version: ).*", lambda m: f"{m[1]}'{version}'", part)
    for a, (url, digest) in images.items():
        part = part.replace(now["images"][a]["url"], url).replace(now["images"][a]["sha256"], digest)
    if part != old:
        print(f"{app['name']}: {now['version']} -> {version}")
    return text.replace(old, part)


with open(FILE) as f:
    text = f.read()
for app in yaml.safe_load(text):
    if app["name"] in (own := {"fedora": fedora, "home-assistant-os": home_assistant}):
        text = system(text, app, *own[app["name"]]())
    for part in app.get("parts", []):
        image = part["image"]
        repository, tag, digest = re.fullmatch(r"docker\.io/([^:]+):([^@]+)@(sha256:[0-9a-f]{64})", image).groups()
        found = [t for t in tags(repository) if re.fullmatch(part["tags"], t[0])]
        if not found:
            sys.exit(f"{app['name']}: {repository} has no tag like {part['tags']}")
        new, now = max(found, key=lambda t: numbers(t[0]))
        if numbers(new) < numbers(tag):
            print(f"{app['name']}: {tag} is no longer among the newest tags", file=sys.stderr)
        elif (new, now) != (tag, digest):
            text = text.replace(image, f"docker.io/{repository}:{new}@{now}")
            print(f"{app['name']}: {repository} {tag} -> {new}")
with open(FILE, "w") as f:
    f.write(text)
