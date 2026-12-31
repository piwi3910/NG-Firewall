"""Prints what a tar file from standard input has, in order and without times."""
import hashlib
import sys
import tarfile

out = []
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as t:
    for m in t:
        h = hashlib.sha256(t.extractfile(m).read()).hexdigest() if m.isreg() else ""
        out.append(f"{m.name} {m.type.decode()} {m.mode:o} {m.uid} {m.gid} {m.linkname} {h}")
print("\n".join(sorted(out)))
