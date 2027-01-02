#!/usr/bin/env python3
"""Looks for known weaknesses in what a firewall installs: the packages of an
update and the container images inside them.

  test/security/known.py DIRECTORY [--govulncheck PROGRAM] [--tracker FILE]

DIRECTORY has the .deb files that iso/build-update.sh collects. It fails when a
fix exists that the packages lack. Weaknesses that Debian has not fixed yet are
only counted, because nobody can install a fix for them. What Go programs are made
of is only listed: most of them come from others, who have to build them again, and
the list has parts that the program never uses. The workflow Security fails for
weaknesses that our own programs reach."""
import argparse, collections, glob, json, os, shutil, subprocess, sys, tarfile, tempfile, urllib.request

RELEASE = "trixie"
TRACKER = "https://security-tracker.debian.org/tracker/data/json"


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def older(a, b):
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0


def source(fields):
    """The name and version of the source package, which the tracker uses."""
    name, _, version = fields.get("Source", fields["Package"]).partition(" ")
    return name, version.strip("()") or fields["Version"]


def fields(text):
    out, key = {}, None
    for line in text.splitlines():
        if line[:1] not in (" ", "\t") and ":" in line:
            key, _, value = line.partition(":")
            out[key] = value.strip()
    return out


def images(root):
    """Unpacks the container images in root. Returns their packages and files."""
    for archive in glob.glob(root + "/usr/share/kvguard/modules/*.tar"):
        where = tempfile.mkdtemp(dir=root)
        with tarfile.open(archive) as t:
            layers = json.load(t.extractfile("manifest.json"))[0]["Layers"]
            for layer in layers:
                with tarfile.open(fileobj=t.extractfile(layer)) as l:
                    l.extractall(where, members=[m for m in l if m.isfile() or m.isdir()], filter="data")
        os.remove(archive)
        for f in glob.glob(where + "/var/lib/dpkg/status.d/*"):
            yield os.path.basename(archive)[:-4], fields(open(f).read())


def go_programs(root):
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if os.path.islink(p) or os.path.getsize(p) < 100_000 or open(p, "rb").read(4) != b"\x7fELF":
                continue
            if subprocess.run(["go", "version", p], capture_output=True, text=True).stdout.count(": go"):
                yield p


def main():
    a = argparse.ArgumentParser()
    a.add_argument("directory")
    a.add_argument("--govulncheck")
    a.add_argument("--tracker")
    a = a.parse_args()
    tracker = json.load(open(a.tracker) if a.tracker else urllib.request.urlopen(TRACKER, timeout=300))
    ours, missing, unfixed, programs, seen = [], [], collections.Counter(), [], set()
    debs = glob.glob(a.directory + "/*.deb")
    if not debs:
        sys.exit("there are no packages in " + a.directory)
    for deb in debs:
        f = fields(run("dpkg-deb", "-f", deb))
        if f["Package"].startswith("kvguard"):
            ours.append(deb)
        else:
            seen.add(("the system", *source(f)))
    work = tempfile.mkdtemp()
    try:
        for deb in ours:
            root = os.path.join(work, os.path.basename(deb))
            run("dpkg-deb", "-x", deb, root)
            for image, f in images(root):
                seen.add((image, *source(f)))
            if a.govulncheck:
                programs += go_programs(root)
        for where, name, version in sorted(seen):
            for cve, x in tracker.get(name, {}).items():
                r = x.get("releases", {}).get(RELEASE)
                if not r:
                    continue
                if r["status"] == "resolved" and older(version, r["fixed_version"]):
                    missing.append(f"{where}: {name} {version} has {cve}, fixed in {r['fixed_version']}")
                elif r["status"] == "open":
                    unfixed[r.get("urgency", "unknown")] += 1
        for p in programs:
            out = run(a.govulncheck, "-mode=binary", "-format=json", p)
            ids, d, i = set(), json.JSONDecoder(), 0
            while i < len(out.rstrip()):
                x, i = d.raw_decode(out, i)
                while i < len(out) and out[i].isspace():
                    i += 1
                if f := x.get("finding"):
                    if f.get("fixed_version"):
                        ids.add(f"{f['osv']} ({f['trace'][0]['module']} {f['trace'][0].get('version', '')}, fixed in {f['fixed_version']})")
            name = os.path.relpath(p, work).split("/", 1)[1]
            print(f"{name}: {len(ids)} known weaknesses in the parts it is made of")
            for i in sorted(ids):
                print("  ", i)
    finally:
        shutil.rmtree(work)
    print(f"{len(seen)} packages of Debian. Not fixed by Debian yet, by urgency: {dict(unfixed) or 'none'}")
    print("\n".join(missing))
    sys.exit(1 if missing else 0)


main()
