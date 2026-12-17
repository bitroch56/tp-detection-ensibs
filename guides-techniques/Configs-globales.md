# Configurations globales des capteurs

> Accès, règle d'or et pièges communs : voir [README](README.md).

Pour chaque outil, le dépôt a maintenant **deux versions** :

| Outil | Version ciblée (APT-H2G2) | Version globale | Où |
| --- | --- | --- | --- |
| Sysmon | `windows/sysmon/sysmonconfig-ensibs.xml` | `windows/sysmon/sysmonconfig-global.xml` | winserver2022-2 |
| NXLog | `windows/nxlog/nxlog.conf` | `windows/nxlog/nxlog-global.conf` | winserver2022-2 |
| auditd | `linux/auditd/custom.rules` | `linux/auditd/global.rules` | DEBIAN-13-CLI-2 **et** ubuntu-2 |
| Suricata | `ot/suricata/local.rules` | `ot/suricata/global.rules` (**en plus** de local.rules) | suricata-2 |

- **Ciblée** = seulement les TTP du rapport : faible volume, chaque règle se justifie.
- **Globale** = les familles de techniques ATT&CK courantes, dans l'esprit des bases publiques
  (SwiftOnSecurity / sysmon-modular, Neo23x0/auditd) : couvre aussi ce que le rapport ne dit pas,
  mais produit plus de volume.

**Compatibilité** : les noms du socle minimal sont les mêmes dans les deux versions
(groupes Sysmon `EID1 ProcessCreate`, `EID10 LSASS access`… ; clés auditd `tmp_write`,
`t1040_capture`, `t1040_afpacket`, `exec`). Les règles Splunk et les dashboards marchent
avec l'une ou l'autre, sans rien changer.

## Bascule (une version OU l'autre, pas les deux)

```powershell
# winserver2022-2 - Sysmon (remplace la config active)
.\Sysmon64.exe -c sysmonconfig-global.xml
.\Sysmon64.exe -c        # vérifier
```

```powershell
# winserver2022-2 - NXLog (après avoir lancé les prérequis auditpol / reg add listés en tête du fichier)
Copy-Item nxlog-global.conf "C:\Program Files\nxlog\conf\nxlog.conf"
Restart-Service nxlog
Get-Content "C:\Program Files\nxlog\data\nxlog.log" -Tail 20
```

```bash
# DEBIAN-13-CLI-2 et ubuntu-2 - auditd (même nom de fichier : remplace custom.rules)
sudo cp global.rules /etc/audit/rules.d/custom.rules
sudo augenrules --load
sudo auditctl -l | wc -l      # environ 140 règles
sudo auditctl -s              # lost=0 : sinon le tampon déborde
```

```bash
# suricata-2 - Suricata (s'ajoute à local.rules)
sudo cp global.rules /etc/suricata/rules/global.rules
# suricata.yaml > rule-files : ajouter - /etc/suricata/rules/global.rules
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl restart suricata
```

Retour à la version ciblée : même chose avec l'autre fichier.

## Ce que la version globale ajoute

### Sysmon
| Événement | Ciblée | Globale |
| --- | --- | --- |
| EID 1 processus | tout | tout |
| EID 3 réseau | ssh, PowerShell, ports 22/502 | + LOLBins (certutil, mshta, rundll32…), Office, outils d'accès distant, binaires dans `C:\Users\`, ports 3389, 5985, 4444… |
| EID 7 DLL | PowerShell dans Office | + PowerShell sans powershell.exe, comsvcs.dll (dump LSASS), DLL chargées depuis un dossier utilisateur (sideloading) |
| EID 10 accès processus | LSASS | + code injecté (`CallTrace` contenant `UNKNOWN`) |
| EID 11 fichiers | pièces jointes, Startup, scripts, `.dmp` | + tâches planifiées, pilotes, `.lnk .iso .js .hta .xll .one`, exécutables dans Temp, tickets `.kirbi`, `ntds.dit`, `SAM` |
| EID 12-14 registre | Run, tâches, services, WDigest | + IFEO, AppInit, paquets LSA, exclusions Defender, désactivation des logs PowerShell / Sysmon, macros Office, RDP |
| EID 22 DNS | désactivé | tout sauf les domaines Microsoft |
| EID 6 pilotes, 9 lecture disque brute, 17-18 pipes, 2 horodatage, 15 Mark of the Web, 26 suppression | désactivés | activés (filtrés) |

### NXLog
| Ciblée | Globale (en plus) |
| --- | --- |
| Sysmon, PowerShell 4104, 10 Event ID Security, 7045 | Kerberos (4768-4771), comptes et groupes (4720-4743), politique d'audit (4719), journal effacé (1102, 104), heure (4616), pare-feu (4946-4950), PowerShell 4103 + 400/800, **Defender** (détections, désactivation), **tâches planifiées**, **WMI**, **RDP**, **BITS**, OpenSSH |

Le bruit des comptes machine (`xxx$`) sur 4624/4634 est supprimé dès NXLog.

### auditd
| Ciblée | Globale (en plus) |
| --- | --- |
| tcpdump, AF_PACKET, /tmp, exec, sshd, cron, systemd, comptes, sudoers, auditd | modules noyau (rootkit), PAM, `ld.so.preload`, ptrace / lecture mémoire d'autres processus, setuid / chmod / chown, sudo / su / pkexec, lecture de `/etc/shadow`, exécution depuis `/tmp` et `/dev/shm`, profils shell, `rc.local`, MOTD, clés SSH de `lade`, pare-feu, ports mis en écoute, wget / curl / nc / socat / base64, compilation, outils de découverte (whoami, id, uname, ss…), heure, montages, sysctl, arrêt, apt / dpkg / pip, suppressions de fichiers, appels 32 bits |

Bruit exclu : renégociations de clés SSH, et tout ce que fait le Splunk UF sur le collecteur.

### Suricata
| Ciblée | Globale (en plus) |
| --- | --- |
| `sid 9000001` : code fonction 0x5A | client Modbus **non autorisé** (autre que .10), connexion à l'automate hors 22/502, scan de ports de l'automate, Modbus Diagnostics (redémarrage, mode écoute seule = déni de service), lecture de l'identification de l'automate (reconnaissance), commandes UMAS nommées (**STOP**, START, envoi ou lecture de programme), rafale d'exceptions (fuzzing) |

Et sans rien écrire : les règles ET Open et `modbus-events.rules` déjà dans `suricata.rules`
(à garder à jour avec `sudo suricata-update`).

## Tester rapidement la version globale

| Stimulus | Clé / événement attendu |
| --- | --- |
| `whoami` (Debian) | auditd `key=recon` |
| `cp /bin/ls /tmp/x && /tmp/x` | auditd `key=exec_from_tmp` |
| `sudo cat /etc/shadow` | auditd `key=shadow_read` (+ `priv_esc`) |
| `nc -l -p 4444` | auditd `key=susp_tools` puis `key=network_listen` |
| `sudo insmod` / `modprobe` d'un module | auditd `key=kernel_modules` |
| `certutil -urlcache -f http://192.168.2.20/x x` (Windows) | Sysmon EID 1 + EID 3 (`EID3 NetworkConnect`) |
| `Add-MpPreference -ExclusionPath C:\Temp` | Sysmon EID 13 (`EID12-14 Defense evasion`) + Defender 5007 |
| `schtasks /create /tn t /tr calc.exe /sc once /st 23:59` | Sysmon EID 11/13, Security 4698, TaskScheduler 106 |
| Modbus depuis le Windows vers .50:502 | Suricata `sid 9000010` |
| `nmap -p 1-1000 192.168.2.50` | Suricata `sid 9000011` et `9000012` |

## Ce qu'on dit au prof

- **Pourquoi deux versions ?** La version ciblée prouve qu'on sait relier chaque règle à une TTP
  du rapport. La globale montre ce qu'on ferait en production : partir large pour ne pas avoir
  d'angle mort sur ce que le rapport ne décrit pas, puis réduire le bruit avec les mesures.
- **Le prix** : plus de volume (licence Splunk, disque, CPU de l'hôte), donc **refaire la mesure
  de 10 min** (voir Q3) avec chaque version et comparer. Si c'est trop, on coupe d'abord ce qui est
  bavard et peu utilisé : suppressions de fichiers (auditd `delete`), DNS (Sysmon 22), chmod/chown.
- **Visibilité ≠ détection** : la version globale donne surtout de la **visibilité**. Sans règle
  Splunk derrière, les nouvelles clés sont « seulement visibles », et c'est ce qu'il faut écrire
  dans le tableau final de l'état de la détection.
- **Ordre des règles auditd** : la première règle qui correspond gagne. Les exclusions sont en tête,
  les règles précises ensuite, et la règle générique `exec` tout en bas. Sinon les clés précises
  n'apparaissent jamais.
- **Limites assumées** : exclure le Splunk UF crée un angle mort (un implant nommé comme lui) ;
  les règles Suricata supposent que .10 est le seul client Modbus légitime ; les commandes UMAS
  nommées dépendent de la position des octets (comme la règle 0x5A).
