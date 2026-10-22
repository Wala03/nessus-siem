#!/usr/bin/env python3
"""nessus_automation.py - Polling + export des resultats Nessus en JSON.
Le lancement du scan est manuel (API launch indisponible sur Essentials).
Usage : python nessus_automation.py SCAN_ID
"""
import os, sys, json, time
from datetime import datetime
import requests
import urllib3
from dotenv import load_dotenv

urllib3.disable_warnings()          # certificat auto-signe (lab)
load_dotenv()

URL = os.getenv("NESSUS_URL", "https://localhost:8834")
HEADERS = {"X-ApiKeys": f"accessKey={os.getenv('ACCESS_KEY')}; secretKey={os.getenv('SECRET_KEY')}"}
POLL_SECONDS = 30
SEVERITY = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}


def get(path):
    r = requests.get(f"{URL}{path}", headers=HEADERS, verify=False, timeout=60)
    r.raise_for_status()
    return r.json()


def wait_for_completion(scan_id):
    """Polling : interroge le statut jusqu'a 'completed'."""
    while True:
        status = get(f"/scans/{scan_id}")["info"]["status"]
        print(f"[{datetime.now():%H:%M:%S}] statut : {status}")
        if status == "completed":
            return
        if status in ("canceled", "aborted"):
            sys.exit(f"Scan termine de facon anormale : {status}")
        time.sleep(POLL_SECONDS)


def plugin_details(scan_id, host_id, plugin_id):
    try:
        d = get(f"/scans/{scan_id}/hosts/{host_id}/plugins/{plugin_id}")
    except requests.HTTPError:
        return {}
    info = d.get("info", {}).get("plugindescription", {})
    attrs = {a["attribute_name"]: a["attribute_value"]
             for a in info.get("pluginattributes", {}).get("risk_information", {}) and [] or []}
    pa = info.get("pluginattributes", {})
    ref = pa.get("ref_information", {}).get("ref", [])
    cves = [v for r in ref if r.get("name", "").lower() == "cve" for v in r.get("values", {}).get("value", [])]
    risk = pa.get("risk_information", {})
    return {
        "cve": cves,
        "cvss": risk.get("cvss3_base_score") or risk.get("cvss_base_score"),
        "description": pa.get("description", ""),
        "solution": pa.get("solution", ""),
    }


def export_results(scan_id):
    scan = get(f"/scans/{scan_id}")
    results = []
    for h in scan["hosts"]:
        host = get(f"/scans/{scan_id}/hosts/{h['host_id']}")
        for v in host["vulnerabilities"]:
            if v["severity"] == 0:          # on ignore les Info
                continue
            d = plugin_details(scan_id, h["host_id"], v["plugin_id"])
            results.append({
                "scan_name": scan["info"]["name"],
                "host": h["hostname"],
                "plugin_id": v["plugin_id"],
                "plugin_name": v["plugin_name"],
                "severity": SEVERITY[v["severity"]],
                **d,
            })
        print(f"  {h['hostname']} : {len(host['vulnerabilities'])} constats lus")
    os.makedirs("output", exist_ok=True)
    path = f"output/scan_{scan_id}_{datetime.now():%Y%m%d_%H%M}.json"
    with open(path, "w") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"{len(results)} vulnerabilites ecrites dans {path}")
    return path


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage : python nessus_automation.py SCAN_ID")
    sid = sys.argv[1]
    print("Lance le scan depuis l'interface Nessus si ce n'est pas deja fait.")
    wait_for_completion(sid)
    export_results(sid)
