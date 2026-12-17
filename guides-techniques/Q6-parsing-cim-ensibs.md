# Q6 (10 pts) : parsing, CIM, champ ENSIBS

> Accès, règle d'or et pièges communs : voir [README](README.md).

## À faire (sur splunk-2)
1. Installer les apps fournies par le prof (Windows + Linux) :
   ```bash
   sudo tar xzf TA_xxx.tgz -C /opt/splunk/etc/apps/
   sudo chown -R splunk:splunk /opt/splunk/etc/apps/
   ```
2. Copier notre app `splunk/apps/TA_ensibs_enrichment/` dans `/opt/splunk/etc/apps/`.
   ⚠️ Vérifier le **nom du sourcetype Windows** attendu par l'app fournie : s'il n'est pas
   `os_windows`, adapter `inputs.conf` **et** le stanza de notre `props.conf`.
3. Redémarrer : `sudo /opt/splunk/bin/splunk restart`
4. Contrôle : `sudo /opt/splunk/bin/splunk btool props list os_windows --debug`
5. **Rejouer un stimulus** (ex. lancer `notepad.exe`) : le champ indexé ne s'applique qu'aux nouveaux événements.

## Preuves à montrer
```
index=superinfra ENSIBS=True | stats count by EventID, Channel
```
→ une seule ligne : `EventID=1`, canal Sysmon.
```
index=superinfra ENSIBS=True NOT EventID=1 | stats count
```
→ **0**.

Champs CIM (montrer quelques-uns dans un événement) :
```
| tstats summariesonly=false count from datamodel=Endpoint.Processes by Processes.dest, Processes.process_name, Processes.parent_process_name
```

| Data model | Champs CIM | Source |
| --- | --- | --- |
| Endpoint.Processes | dest, user, process_name, parent_process_name, process | Sysmon 1, auditd execve |
| Endpoint.Filesystem | file_name, file_path | Sysmon 11, auditd PATH |
| Authentication | src, dest, user, action | 4624/4625, sshd, USER_AUTH / USER_START |
| Network_Traffic / IDS | src_ip, dest_ip, dest_port, signature | Sysmon 3, Suricata |

## Ce qu'on dit au prof
- Le parsing se fait **sur Splunk (indexeur)**, pas sur le UF.
- `transforms.conf` : une regex avec deux conditions (canal **Sysmon** ET `"EventID":1` suivi de `,` ou `}`)
  → exclut 10, 11, 12… ; `FORMAT = ENSIBS::True` + `WRITE_META = true` = champ écrit **à l'indexation**.
- `fields.conf` `INDEXED = true` : sinon Splunk ne sait pas chercher `ENSIBS=True`.
- `props.conf` : `SHOULD_LINEMERGE = false` + `LINE_BREAKER` = 1 ligne = 1 événement ; `KV_MODE = json`.
- Variante search-time possible (`EVAL-ENSIBS = ...`) : plus souple mais pas utilisable en `tstats`.

## Q6 bis — Pourquoi le JSON ?
- En JSON chaque champ arrive **déjà nommé** → `KV_MODE = json` et tous les champs existent,
  même ceux qu'on n'avait pas prévus.
- En texte brut : **une regex par champ et par Event ID** (des dizaines pour Sysmon),
  gérer les messages multilignes, tout réécrire à chaque version de Sysmon, et les champs
  non prévus sont **perdus**.
- Inconvénient honnête : JSON = plus verbeux → plus de volume. On compense en filtrant les Event ID.
