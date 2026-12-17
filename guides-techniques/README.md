# Guides techniques : Q3 à Q10

Binôme 2, Workzone 48. Un fichier par question. Tout ce qui est à déployer est déjà dans le dépôt ;
ces guides disent **où le copier, quoi vérifier, quoi montrer et quoi dire**.

Accès depuis le poste (entrée `192.168.1.148`) :

| Machine | IP | Accès |
| --- | --- | --- |
| winserver2022-2 | .30 | RDP `192.168.1.148:3390`, SSH `-p 2330` |
| DEBIAN-13-CLI-2 | .10 | `ssh -p 2310 lade@192.168.1.148` |
| ubuntu-2 (collecteur) | .20 | `ssh -p 2320 lade@192.168.1.148` |
| suricata-2 | .40 | `ssh -p 2340 lade@192.168.1.148` |
| plc-2 | .50 | `ssh -p 2350 lade@192.168.1.148` (rien à faire dessus) |
| splunk-2 | .90 | Web `http://192.168.1.148:8001`, SSH `-p 2390` |

**Règle d'or :** après chaque config → redémarrer le service → vérifier à l'étage
suivant avant de continuer. Dans le doute, redémarrer client **et** serveur.

**Avant tout :** `hostname` sur chaque Linux (doit être `DEBIAN-13-CLI-2`, `ubuntu-2`,
`suricata-2`, sinon les chemins `/syslog/<hôte>/` ne collent plus à `inputs.conf`)
et l'heure : `timedatectl` / `w32tm /query /status`.

## Sommaire

- [Q3-capteurs-sysmon-auditd](Q3-capteurs-sysmon-auditd.md)
- [Q4-collecte-nxlog-syslog-ng](Q4-collecte-nxlog-syslog-ng.md)
- [Q5-universal-forwarder](Q5-universal-forwarder.md)
- [Q6-parsing-cim-ensibs](Q6-parsing-cim-ensibs.md)
- [Q7-regles-detection](Q7-regles-detection.md)
- [Q8-stimuli-atomic-red-team](Q8-stimuli-atomic-red-team.md)
- [Q9-dashboard-ssh](Q9-dashboard-ssh.md)
- [Q10-ot-modbus-suricata](Q10-ot-modbus-suricata.md)
- [Q2bis-Q3bis-reponses-orales](Q2bis-Q3bis-reponses-orales.md)
- [Conclusion-etat-de-la-detection](Conclusion-etat-de-la-detection.md)
- [Configs-fusionnees](Configs-fusionnees.md)

## Pièges qui coûtent une heure

| Symptôme | Cause |
| --- | --- |
| Rien sur le collecteur | port 601 pas en écoute, `to_syslog_ietf()` / `Syslog_TLS` manquant |
| Tout sous le nom du collecteur | `host_segment` ou `keep-hostname(yes)` manquant |
| Le UF ne lit rien | droits : `sudo -u splunkfwd cat ...` |
| Pas de données dans Splunk | index non créé, ou port 9997 non activé |
| ENSIBS introuvable | app posée sur le collecteur au lieu de Splunk, `fields.conf` oublié, événements anciens |
| tstats = 0 | `summariesonly=true` sans accélération du data model |
| Dashboard refuse de s'enregistrer | `<` `>` non échappés dans le XML |
| Suricata ne voit rien | mauvaise interface / pas `up promisc on` |
