# TP Cyberdéfense — déploiement d'une chaîne de détection

Fichiers de configuration et règles de détection produits pour le TP
« Méthodologie et outils de supervision » (ENSIBS, Cyberdéfense).

L'objectif du TP est de construire une chaîne complète, du capteur jusqu'au
SIEM : télémétrie système (Sysmon, auditd), collecte centralisée (NXLog,
syslog-ng), indexation et parsing (Splunk), règles de détection mappées
MITRE ATT&CK, et détection réseau sur un périmètre OT (Suricata, Modbus).

## Architecture

    winserver2022-2  .30   Sysmon + NXLog        ─┐
    DEBIAN-13-CLI-2  .10   auditd + syslog-ng    ─┤  RFC 5424 / TCP 601
    suricata-2       .40   Suricata + syslog-ng  ─┘        │
                                                           ▼
                                       ubuntu-2 .20   collecteur syslog-ng
                                                      /syslog/<hôte>/*.log
                                                           │  Splunk UF
                                                           ▼  TCP 9997
                                       splunk-2 .90   Splunk Enterprise
                                                      parsing CIM, règles, dashboards

    plc-2 .50   automate simulé Modbus/TCP 502 ──(port miroir span-sonde-2)──▶ suricata-2

Configuration du binôme 2 (Workzone 48) : laboratoire isolé en `192.168.2.0/24`
(RFC 1918), passerelle vyos `192.168.2.254`, entrée `192.168.1.148`.

## Contenu

| Chemin | Rôle |
| --- | --- |
| `windows/sysmon/` | Overlay Sysmon : ProcessAccess sur LSASS, parents Office, TaskCache |
| `windows/nxlog/` | NXLog : journaux Windows et Sysmon en JSON, RFC 5424 vers le collecteur |
| `linux/auditd/` | Jeu de règles auditd mappé ATT&CK |
| `linux/syslog-ng/` | Client Debian, serveur collecteur, sonde Suricata |
| `linux/logrotate/` | Rotation des journaux centralisés |
| `splunk/forwarder/` | `inputs.conf` et `outputs.conf` de l'Universal Forwarder |
| `splunk/apps/` | Deux TA : enrichissement index-time, parsing EVE JSON |
| `splunk/detections/` | Règles SPL, une par technique |
| `splunk/sigma/` | Version Sigma de la règle LSASS |
| `splunk/dashboards/` | Dashboards Simple XML : supervision SSH, détection OT |
| `ot/modbus_client.py` | Client Modbus/TCP : trafic légitime puis trame UMAS 0x5A |
| `ot/suricata/` | Règle Suricata ciblant le code fonction 0x5A |

## Bases de configuration recommandées

Les configurations de ce dépôt sont des **compléments** ciblés sur les TTP
du TP, pas des configurations complètes. Elles se fusionnent avec une base
publique reconnue, recommandée en cours :

| Périmètre | Base | Usage |
| --- | --- | --- |
| Windows | [SwiftOnSecurity/sysmon-config](https://github.com/swiftonsecurity/sysmon-config) | Configuration Sysmon monolithique, commentée, bon point de départ |
| Windows | [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | Configuration Sysmon modulaire, règles mappées ATT&CK, assemblées à la carte |
| Linux | [Neo23x0/auditd](https://github.com/neo23x0/auditd) | Jeu de règles auditd, compromis couverture / volumétrie |

Ces bases excluent volontairement certains événements bruyants (ProcessAccess
côté Sysmon notamment). Les overlays de `windows/sysmon/` et `linux/auditd/`
réactivent explicitement ce dont les règles de détection ont besoin.

## Règles de détection

Chaque règle porte son niveau sur l'échelle
[Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
de MITRE : robustesse de l'observable de 1 à 5, profondeur du capteur
A (applicatif), U (mode utilisateur) ou K (mode noyau).

| Technique | Fichier | Niveau |
| --- | --- | --- |
| T1003.001 — LSASS Memory | `T1003.001-lsass-process-access.spl` | 5K |
| T1040 — Network Sniffing | `T1040-network-capture-afpacket.spl` | 5K |
| T1059.001 — PowerShell via Office | `T1059.001-office-spawns-interpreter.spl` | 3U |
| T1564.001 — Fichier caché | `T1564.001-hidden-file-tmp.spl` | 2K |
| T1021.004 — SSH latéral | `T1021.004-ssh-lateral-movement.spl` | 3A |

Deux choix méthodologiques sont volontaires et documentés dans les fichiers :

- La règle LSASS teste un **bit** de `GrantedAccess` (`PROCESS_VM_READ`)
  plutôt qu'une liste de valeurs. Une liste figée se contourne en demandant
  un autre masque, ce qui ferait retomber la règle au niveau 2.
- La règle de capture réseau cible la création d'une socket **AF_PACKET**
  plutôt que le nom `tcpdump`. Un binaire renommé ou un sniffer maison est
  quand même vu.

## Notes

- La configuration auditd journalise **toutes** les écritures dans `/tmp` ;
  c'est la requête SPL qui isole les fichiers cachés. Le capteur assure la
  visibilité, le SIEM assure la détection.
- `props.conf` et `transforms.conf` vont sur l'instance Splunk, pas sur
  l'Universal Forwarder, qui ne parse rien.
- Côté NXLog, `OutputType Syslog_TLS` n'active pas de chiffrement : elle
  active le framing « octet counting » (RFC 6587) attendu par la source
  `syslog()` de syslog-ng en TCP.

## Avertissement

Dépôt pédagogique, destiné à un laboratoire fermé. Le client Modbus doit être
utilisé uniquement contre l'automate simulé du laboratoire. Aucun support de
cours, énoncé ni rapport de menace n'est reproduit ici : seules figurent les
configurations et les règles écrites pour l'exercice.
