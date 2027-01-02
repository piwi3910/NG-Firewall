"""Prints what a tar file from standard input has, in order and without times.
Files whose names match the pattern that can be given are left out."""
import hashlib
import re
import sys
import tarfile

# Every new database has a number of its own. Its version is that of PostgreSQL.
LEFT_OUT = r"^usr/share/kvguard/database/"

left_out = re.compile("|".join([LEFT_OUT, *sys.argv[1:]]))
out = []
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as t:
    for m in t:
        if left_out.search(m.name.removeprefix("./")):
            continue
        h = hashlib.sha256(t.extractfile(m).read()).hexdigest() if m.isreg() else ""
        out.append(f"{m.name} {m.type.decode()} {m.mode:o} {m.uid} {m.gid} {m.linkname} {h}")
print("\n".join(sorted(out)))
