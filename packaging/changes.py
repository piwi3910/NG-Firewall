#!/usr/bin/env python3
"""Lists what changed in a program of our own that a module runs, for the
changelog of the firewall:

  packaging/changes.py REPOSITORY COMMIT > FILE

It has the pull requests up to this commit, newest first, without those that
only matter to who builds the program. Without an answer from GitHub, it says so
and prints nothing, and the module has no list."""
import json, os, re, sys, urllib.request

# New versions of tools, work on tests, builds and documents, and the clusters
# that the programs also run in.
INSIDE = re.compile(r"(build|ci|docs|chore|test|tests|engine test|e2e|decisions|procoder|deploy|monitoring|kw|kwrollout|fix\(kwrollout\))(?!\w)[^:]{0,40}:|Bump |Release |Version \d", re.I)


def change(commit, repository):
    lines = [l for l in commit["commit"]["message"].split("\n") if l.strip()] or [""]
    title, number = lines[0], None
    if m := re.match(r"Merge pull request #(\d+) ", title):
        title, number = (lines[1] if len(lines) > 1 else ""), m[1]
    elif m := re.match(r"(.+?) \(#(\d+)\)$", title):
        # Only the last one is the pull request. Others are what it is about.
        title, number = re.sub(r"( \(#\d+\))+$", "", m[1]), m[2]
    if not number or not title or INSIDE.match(title):
        return None
    return {"text": title, "url": f"https://github.com/{repository}/pull/{number}", "time": commit["commit"]["committer"]["date"]}


def main():
    repository, sha = sys.argv[1:]
    headers = {"Accept": "application/json"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    try:
        address = f"https://api.github.com/repos/{repository}/commits?sha={sha}&per_page=100"
        with urllib.request.urlopen(urllib.request.Request(address, headers=headers), timeout=30) as r:
            commits = json.load(r)
        out = {
            "version": commits[0]["sha"][:12], "time": commits[0]["commit"]["committer"]["date"],
            "url": f"https://github.com/{repository}/commits/{commits[0]['sha']}",
            "changes": [c for c in (change(c, repository) for c in commits) if c],
        }
    except (OSError, ValueError, LookupError) as e:
        print(f"::warning::GitHub does not say what changed in {repository}: {e!r}", file=sys.stderr)
        return
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
