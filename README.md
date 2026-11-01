# Pipeline de gestion des vulnérabilités : Nessus + SIEM Wazuh

Mini-projet de cybersécurité réalisé sur un lab de 5 machines virtuelles : scan de vulnérabilités avec **Nessus Essentials**, export automatisé via l'API REST, ingestion des résultats dans **Wazuh**, règles de corrélation par sévérité, dashboard de suivi dans le temps et remédiation vérifiée par un nouveau scan.

## Architecture du lab

```mermaid
flowchart LR
  subgraph NET["Réseau host-only VirtualBox 192.168.56.0/24"]
    K["Kali Linux 192.168.56.10<br/>Nessus Essentials + scripts<br/>agent Wazuh KALI-SCANNER"]
    M["Metasploitable2<br/>192.168.56.20<br/>cible Linux"]
    D["Ubuntu 22.04 + DVWA (Docker)<br/>192.168.56.21<br/>agent DVWA-UBUNTU"]
    W["Wazuh 4.14.9 all-in-one<br/>192.168.56.30<br/>manager + indexer + dashboard"]
    X["Windows 10<br/>192.168.56.40<br/>agent WIN10-TARGET"]
  end
  K -- "scan authentifié" --> M
  K -- "scan web authentifié" --> D
  K -- "scan authentifié" --> X
  K -- "logs Nessus (agent)" --> W
  D -- "agent" --> W
  X -- "agent" --> W
```

| VM | IP | Rôle |
|---|---|---|
| Kali Linux | 192.168.56.10 | Nessus Essentials, scripts Python, agent Wazuh |
| Metasploitable2 | 192.168.56.20 | Cible Linux volontairement vulnérable |
| Ubuntu 22.04 + DVWA | 192.168.56.21 | Cible web (DVWA dans Docker), agent Wazuh |
| Ubuntu Server 24.04 + Wazuh 4.14.9 | 192.168.56.30 | SIEM (manager, indexer, dashboard) |
| Windows 10 | 192.168.56.40 | Cible Windows, agent Wazuh |

## Fonctionnement du pipeline

1. **Scan** : Nessus scanne les cibles, avec et sans identifiants. Les scans authentifiés révèlent beaucoup plus de vulnérabilités (sur Windows : 0 Critical sans identifiants, 20 Critical avec).
2. **Export** : `scripts/nessus_automation.py` interroge l'API REST de Nessus (clés API), attend la fin du scan et exporte les résultats en JSON.
3. **Conversion** : `scripts/json_to_syslog.py` transforme chaque vulnérabilité en une ligne de log syslog, avec le champ `scan_date` tiré du nom du fichier.
4. **Ingestion** : l'agent Wazuh de Kali lit `/var/log/nessus_vulns.log` (`<localfile>` de type syslog).
5. **Détection** : un decoder extrait les champs, des règles personnalisées attribuent un niveau selon la sévérité.
6. **Suivi** : un dashboard compare les scans dans le temps.

Format d'une ligne de log :

```
Nov 01 12:50:35 nessus-scanner nessus: host=192.168.56.20 cve=CVE-2008-0166 cvss=10.0 severity=Critical plugin_id=32321 plugin_name="..." scan_date=20261101
```

## Règles Wazuh

Les fichiers sont dans `wazuh-rules/`.

| Règle | Condition | Niveau |
|---|---|---|
| 100100 | Toute vulnérabilité Nessus (base) | 5 |
| 100101 | Sévérité High | 10 |
| 100102 | Sévérité Critical (MITRE T1190) | 12 |

Installation sur la VM Wazuh :

```
sudo cp wazuh-rules/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo cp wazuh-rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

La commande `wazuh-analysisd -t` ne doit afficher aucune erreur. Un test avec `wazuh-logtest` permet de vérifier qu'une ligne `severity=Critical` déclenche la règle 100102 au niveau 12.

Bloc à ajouter dans la configuration de l'agent Wazuh sur Kali (`ossec.conf`) :

```
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nessus_vulns.log</location>
</localfile>
```

## Résultats

Scan authentifié de Metasploitable2 (`MS2-AUTH`), export JSON hors vulnérabilités de sévérité Info :

| Scan | Date | Vulnérabilités | Critical | High |
|---|---|---|---|---|
| Référence | 22/10/2026 | 269 | 26 | 93 |
| Contrôle | 30/10/2026 | 269 | 26 | 93 |
| Après remédiation | 01/11/2026 | 264 | 22 | 93 |

### Remédiation vérifiée

Trois vulnérabilités critiques ont été corrigées sur Metasploitable2 par des changements de configuration, puis vérifiées avec nmap et par un nouveau scan :

| Plugin Nessus | Vulnérabilité | Correction |
|---|---|---|
| 51988 | Bind Shell Backdoor (port 1524) | Ligne `ingreslock` commentée dans `/etc/inetd.conf`, rechargement de `xinetd` |
| 134862 | Apache Tomcat AJP (Ghostcat, port 8009) | Connecteur AJP commenté dans `server.xml`, redémarrage de Tomcat |
| 61708 | VNC avec mot de passe `password` | Nouveau mot de passe de 8 caractères, redémarrage du serveur VNC |

Dans le scan suivant, ces trois plugins ne sont plus présents. Deux autres constats Tomcat (plugins 171340 et 12085) ont aussi cessé d'être détectés, sans avoir été corrigés : Tomcat 5.5 est toujours en fin de vie.

<!-- Ajouter ici 2 ou 3 captures dans reports/ : dashboard à trois dates, alerte Critical dépliée, nmap avant/après -->
<!-- ![Dashboard de suivi](reports/dashboard-suivi.png) -->

## Installation et utilisation

Prérequis : Nessus Essentials installé sur Kali, un manager Wazuh joignable, Python 3.

```
git clone https://github.com/Wala03/nessus-siem.git
cd nessus-siem
python3 -m venv venv
source venv/bin/activate
pip install requests python-dotenv
cp .env.example .env
```

Renseigner ensuite `NESSUS_URL`, `ACCESS_KEY` et `SECRET_KEY` dans `.env` (clés générées dans Nessus). Le fichier `.env` est ignoré par Git et ne doit jamais être commité.

Les scripts se lancent **depuis la racine du projet** :

```
python scripts/nessus_automation.py SCAN_ID
python scripts/json_to_syslog.py output/scan_SCAN_ID_AAAAMMJJ_HHMM.json
```

`json_to_syslog.py` **ajoute** les lignes à la suite de `/var/log/nessus_vulns.log`. Ne vider ce fichier qu'en redémarrant ensuite l'agent Wazuh, sinon celui-ci reprend sa lecture au mauvais endroit et ignore une partie des lignes.

## Structure du dépôt

```
scripts/        scripts Python et shell (export API, conversion en logs, tests API)
wazuh-rules/    decoder et règles personnalisés Wazuh
reports/        captures et preuves avant/après
architecture/   schémas du lab
.env.example    modèle des variables d'environnement (sans valeurs secrètes)
```

## Limites

- **Nessus Essentials** n'autorise pas le lancement de scans par l'API : le scan est lancé manuellement, la récupération des résultats et l'ingestion restent automatisées.
- Lab isolé de 5 VM : l'échelle est très réduite par rapport à un vrai système d'information.
- Metasploitable2 est un système obsolète dont les dépôts n'existent plus : seules les corrections de configuration étaient possibles. Les mises à jour de paquets, Shellshock et Tomcat 5.5 restent un **risque résiduel assumé**.
- Les alertes sont horodatées à l'ingestion : le suivi dans le temps s'appuie donc sur le champ `scan_date`.

## Outils

Nessus Essentials, Wazuh 4.14.9, Kali Linux, Python, VirtualBox, DVWA, Metasploitable2, nmap.
