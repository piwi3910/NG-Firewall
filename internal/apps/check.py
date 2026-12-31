#!/usr/bin/env python3
"""Asks DNS whether the domains in apps.txt exist. Those of domains.txt are kept
up to date by others. Needs dig and access to DNS."""
import concurrent.futures, os, re, subprocess, sys

# DNS denies these, although there are servers below them.
only_below = {"nvidiagrid.net"}

def status(domain):
    for server in ("@1.1.1.1", "@8.8.8.8", "@9.9.9.9"):
        out = subprocess.run(["dig", server, "+time=3", "+tries=2", "+noall", "+comments", domain, "A"], capture_output=True, text=True).stdout
        found = re.search(r"status: (\w+)", out)
        if found and found[1] in ("NOERROR", "NXDOMAIN"):
            return found[1]
    return "no answer"

domains = {}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "apps.txt")) as f:
    for line in f:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) > 4 and line[0] != "#":
            domains |= {d: parts[0] for d in parts[4].split(", ") if d}
with concurrent.futures.ThreadPoolExecutor(20) as pool:
    results = dict(zip(domains, pool.map(status, domains)))
gone = [d for d, s in results.items() if s == "NXDOMAIN" and d not in only_below]
for d in gone:
    print(f"{domains[d]}: {d} does not exist")
unsure = [d for d, s in results.items() if s == "no answer"]
if unsure:
    print("no answer for:", ", ".join(unsure))
print(f"{len(domains)} domains, {len(gone)} do not exist")
sys.exit(bool(gone))
