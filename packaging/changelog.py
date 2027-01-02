#!/usr/bin/env python3
"""Keeps CHANGELOG.md, which firewalls show after an update:

  packaging/changelog.py VERSION           adds what is new in VERSION, if the file does not say it yet
  packaging/changelog.py --print VERSION   prints that part, for the release on GitHub

Run it before a release and make the text better by hand. Every build runs it
too, so a version that nobody wrote about still says something: the message of
its tag, and the titles of the pull requests that came in since the version
before. Without an answer from GitHub, the pull requests are missing."""
import json, os, re, subprocess, sys, urllib.request
from datetime import datetime, timezone

REPO = "azrtydxb/Kuvryn-Guard"
URL = f"https://github.com/{REPO}"
FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "CHANGELOG.md")
RELEASE = re.compile(r"\d+\.\d+\.\d+")


def git(*args):
    return subprocess.run(["git", "-C", os.path.dirname(FILE), *args], check=True, capture_output=True, text=True).stdout.strip()


def numbers(version):
    return [int(n) for n in version.split(".")]


def part(text, version):
    """What the file says about a version, without its heading."""
    m = re.search(rf"^## \[{re.escape(version)}\].*?\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m and m[1].strip()


def pulls(commits):
    """The pull requests that came in with these commits, oldest first."""
    found, page = [], 1
    while page <= 5:
        headers = {"Accept": "application/json"}
        if os.environ.get("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        address = f"https://api.github.com/repos/{REPO}/pulls?state=closed&sort=updated&direction=desc&per_page=100&page={page}"
        with urllib.request.urlopen(urllib.request.Request(address, headers=headers), timeout=30) as r:
            some = json.load(r)
        found += [p for p in some if p["merged_at"] and (p["head"]["sha"] in commits or p["merge_commit_sha"] in commits)]
        if len(some) < 100:
            break
        page += 1
    # Those that only bring a release together say nothing new.
    return sorted((p["number"], p["title"]) for p in found if not re.match(r"Version \d", p["title"]))


def describe(version):
    tags = [t for t in git("tag").split() if RELEASE.fullmatch(t)]
    tagged = version in tags
    here = version if tagged else "HEAD"
    base = numbers(version) if RELEASE.fullmatch(version) else None
    before = [t for t in git("tag", "--merged", here).split() if RELEASE.fullmatch(t) and (base is None or numbers(t) < base)]
    last = max(before, key=numbers, default=None)
    day = git("log", "-1", "--format=%cs", here) if tagged else datetime.now(timezone.utc).strftime("%Y-%m-%d")
    link = f"{URL}/releases/tag/{version}" if base else f"{URL}/commits/{git('rev-parse', 'HEAD')}"
    lines = [f"## [{version}]({link}), {day}", ""]
    if tagged and git("cat-file", "-t", version) == "tag":
        # A tag without a real title says only its version there.
        said = re.sub(rf"\AVersion {re.escape(version)}\s*", "", git("tag", "-l", "--format=%(contents:subject)%0a%0a%(contents:body)", version))
        if said:
            lines += [said, ""]
    try:
        commits = set(git("rev-list", f"{last}..{here}" if last else here).split())
        changes = [f"- {title.replace('[', '(').replace(']', ')')} ([#{n}]({URL}/pull/{n}))" for n, title in pulls(commits)]
    except (OSError, ValueError) as e:
        print(f"::warning::GitHub does not say what changed: {e}", file=sys.stderr)
        changes = []
    if changes:
        lines += [*changes, ""]
    return "\n".join(lines)


def main():
    show = "--print" in sys.argv
    names = [a for a in sys.argv[1:] if a != "--print"]
    if len(names) != 1:
        sys.exit(__doc__)
    version = names[0]
    with open(FILE, encoding="utf-8") as f:
        text = f.read()
    if part(text, version) is None:
        new = describe(version)
        at = text.find("\n## ") + 1 or len(text)
        text = text[:at] + new + "\n" + text[at:]
        if not show:
            with open(FILE, "w", encoding="utf-8") as f:
                f.write(text)
    if show:
        print(part(text, version))


if __name__ == "__main__":
    main()
