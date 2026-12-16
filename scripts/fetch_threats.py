"""Fetch the SANS Internet Storm Center (DShield) list of the most active
attacking networks and save a small JSON file for the website.

Data: SANS Technology Institute, Internet Storm Center, https://isc.sans.edu
Terms: attribution required, no resale, fetch at most once an hour.
"""
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

URL = "https://feeds.dshield.org/block.txt"
UA = "BastionSecOps-website/1.0 (+contact@bastionsecops.com)"


def main():
    req = urllib.request.Request(URL, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read().decode("utf-8", "replace")

    # Columns (tab delimited, documented in the file's comments):
    # start, end, subnet size, targets reporting scans, network name, country, email
    items = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        cols = [c.strip() for c in line.split("\t")]
        if len(cols) < 6 or not cols[3].replace(",", "").isdigit():
            continue
        targets = int(cols[3].replace(",", ""))
        cc = cols[5].upper()[:2]
        if len(cc) != 2 or targets <= 0:
            continue
        items.append({"cc": cc, "name": cols[4][:60], "attacks": targets})

    if not items:
        print("No rows parsed; keeping the previous file.", file=sys.stderr)
        print(text[:800], file=sys.stderr)
        sys.exit(1)

    items.sort(key=lambda i: i["attacks"], reverse=True)
    out = {
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "SANS Internet Storm Center (DShield): top 20 attacking /24 networks over the last three days; count = targets reporting scans",
        "items": items[:20],
    }
    os.makedirs("data", exist_ok=True)
    with open("data/threats.json", "w") as f:
        json.dump(out, f, indent=1)
    print(f"Saved {len(out['items'])} networks.")


if __name__ == "__main__":
    main()
