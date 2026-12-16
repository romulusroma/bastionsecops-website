"""Fetch the SANS Internet Storm Center (DShield) list of the most active
attacking networks and save a small JSON file for the website.

Data: SANS Technology Institute, Internet Storm Center, https://isc.sans.edu
Terms: attribution required, no resale, fetch at most once an hour.
"""
import json
import sys
import urllib.request
from datetime import datetime, timezone

URL = "https://feeds.dshield.org/block.txt"
UA = "BastionSecOps-website/1.0 (+contact@bastionsecops.com)"


def main():
    req = urllib.request.Request(URL, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read().decode("utf-8", "replace")

    header, items = None, []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        cols = [c.strip() for c in line.split("\t")]
        if header is None and any(c.lower() == "attacks" for c in cols):
            header = [c.lower() for c in cols]
            continue
        if header is None:
            continue
        row = dict(zip(header, cols))
        try:
            attacks = int(row.get("attacks", "0").replace(",", ""))
        except ValueError:
            continue
        cc = (row.get("country") or "").upper()[:2]
        name = (row.get("name") or "").strip()
        if not cc or attacks <= 0:
            continue
        items.append({"cc": cc, "name": name[:60], "attacks": attacks})

    if not items:
        print("No rows parsed; keeping the previous file.", file=sys.stderr)
        print(text[:800], file=sys.stderr)
        sys.exit(1)

    items.sort(key=lambda i: i["attacks"], reverse=True)
    out = {
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "SANS Internet Storm Center (DShield): most active attacking networks",
        "items": items[:20],
    }
    with open("data/threats.json", "w") as f:
        json.dump(out, f, indent=1)
    print(f"Saved {len(out['items'])} networks.")


if __name__ == "__main__":
    main()
