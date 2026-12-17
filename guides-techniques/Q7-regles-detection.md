# Q7 (12 pts) : règles de détection + Summiting the Pyramid

> Accès, règle d'or et pièges communs : voir [README](README.md).

Les règles sont dans `splunk/detections/`. Les coller dans Splunk (Search), vérifier qu'elles
tournent, puis **Save As → Alert** (planifiée, ex. toutes les 5 min).

| Règle | Fichier | Niveau STP |
| --- | --- | --- |
| Windows – accès mémoire LSASS (T1003.001) | `T1003.001-lsass-process-access.spl` | **5K** |
| Windows – Office lance PowerShell (T1566.001→T1059.001) | `T1059.001-office-spawns-interpreter.spl` (+ version `-tstats`) | 3U |
| Linux – capture réseau AF_PACKET (T1040) | `T1040-network-capture-afpacket.spl` | **5K** |
| Linux – fichier caché `/tmp/.h2g2` (T1564.001) | `T1564.001-hidden-file-tmp.spl` | 2K |
| Linux – SSH depuis le Windows (T1021.004) | `T1021.004-ssh-lateral-movement.spl` | 3A |

**À présenter en premier : LSASS (Windows) et AF_PACKET (Linux)** — ce sont les deux 5K.

## Summiting the Pyramid en 30 secondes
- **Axe robustesse (1→5)** : 1 = valeur éphémère (hash), 2 = facile à changer (nom de fichier,
  valeur exacte), 3 = propre à l'outil de l'attaquant, 4 = propre à un outil déjà présent,
  5 = **cœur de la technique** (impossible à faire sans).
- **Axe capteur** : A = applicatif, U = mode utilisateur, K = noyau. But : **en haut, côté K** (5K).

## Méthode (à dire pour chaque règle)
1. Comportement du rapport → 2. observable choisi + source → 3. niveau STP →
4. comment l'attaquant contourne → 5. ajustement pour monter le niveau → 6. faux positifs → 7. réponse.

## Fiches express

**LSASS (5K)**
- Observable : un processus ouvre lsass.exe avec le droit **lecture mémoire** (Sysmon EID 10, callback noyau).
- Ajustement : test du **bit** `PROCESS_VM_READ` (0x10) au lieu d'une liste de `GrantedAccess`
  → une liste se contourne en changeant le masque (niveau 2).
- FP : antivirus, EDR, outils de supervision (exclus par nom). Contournement : couper Sysmon, driver noyau.
- Réponse : isoler le poste, changer les mots de passe des comptes présents, chercher le SSH vers la Debian.

**Capture réseau (5K)**
- Observable : création d'une socket **AF_PACKET** (`socket(a0=17)`, auditd) : obligatoire pour sniffer,
  quel que soit l'outil (tcpdump renommé, sniffer maison…). Le nom `tcpdump` seul = niveau 3.
- FP : clients DHCP (exclus), admin réseau. Réponse : identifier la session (`auid`), vérifier si ça vise le port 502.

**Office → PowerShell (3U)**
- Observable : filiation parent/enfant (Sysmon EID 1). Contournable (WMI, COM, tâche planifiée).
- Amélioration : Sysmon EID 7 (PowerShell chargé dans Word) + Script Block 4104.

**Fichier caché /tmp (2K)**
- auditd voit **toutes** les écritures dans /tmp, la règle isole les noms en `.xxx`.
  Nom = facile à changer → 2. Mais `.h2g2` = signature exclusive du groupe → sévérité Critical.

## Bonus
- **tstats** : `T1059.001-office-spawns-interpreter-tstats.spl` (mettre `summariesonly=false` si le data model n'est pas accéléré).
- **Sigma** : `splunk/sigma/lsass_process_access.yml` → convertir sur sigconverter.io (backend splunk).
  Ajustements après conversion : ajouter index/sourcetype et `EventID=10`, ajouter l'agrégation (`stats`),
  remplacer la liste de `GrantedAccess` par le test binaire. *Sigma donne la logique, pas la robustesse.*
