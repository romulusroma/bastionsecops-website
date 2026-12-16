"""Build the website's live threat feed from public data.

Attack data: SANS Technology Institute, Internet Storm Center (DShield), https://isc.sans.edu
  daily_sources = every source IP reported by DShield sensors in the last day,
  with target port, reports and number of targets. Unfiltered; may include
  research scanners and false positives. Attribution required, no resale,
  download at most once an hour.
IP geolocation: DB-IP Lite (https://db-ip.com), CC BY 4.0, attribution required.
"""
import bisect
import csv
import gzip
import io
import ipaddress
import json
import os
import sys
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

UA = "BastionSecOps-website/1.0 (+contact@bastionsecops.com)"
SOURCES = "https://feeds.dshield.org/feeds/daily_sources"
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "web", 81: "web",
         443: "HTTPS", 445: "SMB", 1433: "SQL Server", 2222: "SSH", 2323: "Telnet",
         3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5555: "Android debug",
         5900: "VNC", 6379: "Redis", 8000: "web", 8080: "web", 8443: "HTTPS",
         9200: "Elasticsearch", 34567: "DVR cameras", 37215: "Huawei routers"}


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=180).read()


def load_dbip():
    now = datetime.now(timezone.utc)
    months = [now.strftime("%Y-%m")]
    prev = (now.replace(day=1) - __import__("datetime").timedelta(days=1)).strftime("%Y-%m")
    months.append(prev)
    for m in months:
        try:
            raw = get(f"https://download.db-ip.com/free/dbip-country-lite-{m}.csv.gz")
            break
        except Exception as e:  # file for this month may not be out yet
            print(f"DB-IP {m}: {e}", file=sys.stderr)
    else:
        sys.exit("No DB-IP country file available.")
    starts, ends, ccs = [], [], []
    for row in csv.reader(io.StringIO(gzip.decompress(raw).decode())):
        if ":" in row[0]:
            continue
        starts.append(int(ipaddress.IPv4Address(row[0])))
        ends.append(int(ipaddress.IPv4Address(row[1])))
        ccs.append(row[2])
    return starts, ends, ccs


def main():
    starts, ends, ccs = load_dbip()

    def country(ip):
        n = int(ipaddress.IPv4Address(ip))
        i = bisect.bisect_right(starts, n) - 1
        return ccs[i] if i >= 0 and n <= ends[i] else None

    text = get(SOURCES).decode("utf-8", "replace")
    per_ip = defaultdict(lambda: [0, 0, defaultdict(int)])  # reports, targets, port->reports
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        c = line.split("\t")
        if len(c) < 5:
            continue
        try:
            ip = ".".join(str(int(o)) for o in c[0].split("."))
            port, reports, targets = int(c[1]), int(c[3]), int(c[4])
        except ValueError:
            continue
        rec = per_ip[ip]
        rec[0] += reports
        rec[1] = max(rec[1], targets)
        rec[2][port] += reports

    by_cc = defaultdict(lambda: {"reports": 0, "ips": 0, "top": []})
    for ip, (reports, targets, ports) in per_ip.items():
        try:
            cc = country(ip)
        except ValueError:
            continue
        if not cc or cc in ("ZZ",):
            continue
        g = by_cc[cc]
        g["reports"] += reports
        g["ips"] += 1
        port = max(ports, key=ports.get)
        g["top"].append((reports, ip, port))

    items = []
    for cc, g in by_cc.items():
        g["top"].sort(reverse=True)
        samples = [{"ip": ip, "port": p, "service": PORTS.get(p, f"port {p}"), "reports": r}
                   for r, ip, p in g["top"][:3]]
        items.append({"cc": cc, "reports": g["reports"], "ips": g["ips"], "samples": samples})
    items.sort(key=lambda i: i["reports"], reverse=True)
    if len(items) < 5:
        sys.exit("Too few countries parsed; keeping the previous file.")

    out = {
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window": "last 24 hours",
        "source": "SANS Internet Storm Center (DShield) daily_sources; IP geolocation by DB-IP Lite (CC BY 4.0)",
        "items": items[:30],
    }
    os.makedirs("data", exist_ok=True)
    with open("data/threats.json", "w") as f:
        json.dump(out, f, indent=1)
    print(f"Saved {len(out['items'])} countries from {len(per_ip)} source IPs.")
    for i in out["items"][:10]:
        print(i["cc"], i["reports"], i["ips"], i["samples"][0])


if __name__ == "__main__":
    main()
