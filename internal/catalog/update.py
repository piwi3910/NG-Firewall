#!/usr/bin/env python3
"""Brings the images in apps.yaml to the newest version that their tags allow,
and lists what changed. Run it before a release, read what the makers say about
the new versions, and start them with test/apps/run.py.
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


with open(FILE) as f:
    text = f.read()
for app in yaml.safe_load(text):
    for part in app["parts"]:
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
