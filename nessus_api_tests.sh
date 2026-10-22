#!/usr/bin/env bash
# nessus_api_tests.sh - Tests de l'API REST Nessus (Essentials)
# Usage : ./nessus_api_tests.sh [SCAN_ID] [HOST_ID] [PLUGIN_ID]
# Les cles API sont lues dans .env (jamais versionne)

set -euo pipefail

# --- Chargement des variables (.env) ---
set -a; source "$(dirname "$0")/.env"; set +a

AUTH="X-ApiKeys: accessKey=${ACCESS_KEY}; secretKey=${SECRET_KEY}"
SCAN_ID="${1:-31}"
HOST_ID="${2:-}"
PLUGIN_ID="${3:-}"

api_get() { curl -k -s -H "$AUTH" "${NESSUS_URL}$1"; }

# --- 1. Lister les scans ---
echo "=== 1. Liste des scans ==="
api_get "/scans" | python3 -c "
import sys, json
for s in json.load(sys.stdin)['scans']:
    print(s['id'], '|', s['name'], '|', s['status'])
"

# --- 2. Detail d'un scan : statut, hotes, vulnerabilites critiques ---
echo; echo "=== 2. Detail du scan ${SCAN_ID} ==="
api_get "/scans/${SCAN_ID}" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print('Statut :', d['info']['status'])
print('Hotes  :')
for h in d['hosts']:
    print('  host_id', h['host_id'], '-', h['hostname'])
print('Critiques :')
for v in d['vulnerabilities']:
    if v['severity'] == 4:
        print('  plugin', v['plugin_id'], '-', v['plugin_name'], '(x%d)' % v['count'])
"

# --- 3. Detail d'un plugin (CVE, CVSS, solution) ---
if [[ -n "$HOST_ID" && -n "$PLUGIN_ID" ]]; then
  echo; echo "=== 3. Plugin ${PLUGIN_ID} sur l'hote ${HOST_ID} ==="
  api_get "/scans/${SCAN_ID}/hosts/${HOST_ID}/plugins/${PLUGIN_ID}" | python3 -m json.tool
else
  echo; echo "=== 3. Plugin : passer HOST_ID et PLUGIN_ID en arguments ==="
fi

# --- 4. Polling du statut (sert de base au Jour 9) ---
echo; echo "=== 4. Statut courant (polling) ==="
api_get "/scans/${SCAN_ID}" | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['status'])"

# --- 5. Lancement d'un scan : NON DISPONIBLE sur Nessus Essentials ---
# curl -k -s -X POST -H "$AUTH" "${NESSUS_URL}/scans/${SCAN_ID}/launch"
# -> {"error":"API is not available"} : limite de la licence Essentials.
# Le scan est lance manuellement depuis l'interface web.
