#!/usr/bin/env python3
"""Convertit le JSON Nessus en lignes de log (une par vulnerabilite)."""
import sys, json, glob
from datetime import datetime

src = sys.argv[1] if len(sys.argv) > 1 else sorted(glob.glob("output/scan_*.json"))[-1]
out = "/var/log/nessus_vulns.log"
now = datetime.now().strftime("%b %d %H:%M:%S")

with open(src) as f, open(out, "a") as log:
    for v in json.load(f):
        cve = ",".join(v["cve"]) if v.get("cve") else "none"
        name = v["plugin_name"].replace('"', "'")
        log.write(f'{now} nessus-scanner nessus: host={v["host"]} cve={cve} '
                  f'cvss={v.get("cvss") or 0} severity={v["severity"]} '
                  f'plugin_id={v["plugin_id"]} plugin_name="{name}"\n')
print("Logs ecrits dans", out)
