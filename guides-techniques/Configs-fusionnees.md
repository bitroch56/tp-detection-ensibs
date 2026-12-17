# Configurations des capteurs : socle + étendu

> Accès, règle d'or et pièges communs : voir [README](README.md).

Chaque outil a **un seul fichier**, qui réunit deux niveaux marqués dans les commentaires :

- **[SOCLE]** : les règles liées au rapport APT-H2G2 et au socle minimal de l'énoncé.
  Chacune se justifie par une TTP, et c'est ce qu'on présente en premier à l'oral.
- **[ETENDU]** : une couverture large des techniques ATT&CK courantes, dans l'esprit des bases
  publiques (SwiftOnSecurity / sysmon-modular, Neo23x0/auditd). Elle couvre ce que le rapport
  ne décrit pas, mais produit plus de volume.

| Outil | Fichier | Destination |
| --- | --- | --- |
| Sysmon | `windows/sysmon/sysmonconfig-ensibs.xml` | winserver2022-2 |
| NXLog | `windows/nxlog/nxlog.conf` | `C:\Program Files\nxlog\conf\nxlog.conf` |
| auditd | `linux/auditd/custom.rules` | `/etc/audit/rules.d/custom.rules` sur DEBIAN-13-CLI-2 **et** ubuntu-2 |
| Suricata | `ot/suricata/local.rules` | `/etc/suricata/rules/local.rules` sur suricata-2 |

**Volumétrie minimale** : commenter les lignes et groupes `[ETENDU]`. Les règles Splunk, les
dashboards et l'enrichissement ENSIBS n'utilisent que des éléments `[SOCLE]` : ils marchent
dans les deux cas.

## Déploiement

```powershell
# winserver2022-2 - Sysmon
.\Sysmon64.exe -c sysmonconfig-ensibs.xml
.\Sysmon64.exe -c        # vérifier
```

```powershell
# winserver2022-2 - NXLog (lancer d'abord les prérequis auditpol / reg add listés en tête du fichier)
Copy-Item nxlog.conf "C:\Program Files\nxlog\conf\nxlog.conf"
Restart-Service nxlog
Get-Content "C:\Program Files\nxlog\data\nxlog.log" -Tail 20
```

```bash
# DEBIAN-13-CLI-2 et ubuntu-2 - auditd
sudo cp custom.rules /etc/audit/rules.d/custom.rules
sudo augenrules --load
sudo auditctl -l | wc -l      # environ 140 règles
sudo auditctl -s              # lost=0 : sinon le tampon déborde
```

```bash
# suricata-2 - Suricata (local.rules est déjà déclaré dans suricata.yaml)
sudo cp local.rules /etc/suricata/rules/local.rules
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl restart suricata
```

## Ce que contient chaque niveau

### Sysmon
| Événement | [SOCLE] | [ETENDU] |
| --- | --- | --- |
| EID 1 processus | tout | — |
| EID 3 réseau | ssh, PowerShell, ports 22/502 | outils Windows détournés (certutil, mshta, rundll32…), Office, outils d'accès distant, binaires dans `C:\Users\`, ports 3389, 5985, 4444… |
| EID 7 DLL | PowerShell chargé dans Office | PowerShell sans powershell.exe, comsvcs.dll (dump LSASS), DLL chargées depuis un dossier utilisateur |
| EID 8 thread distant | tout | — |
| EID 10 accès processus | LSASS (sauf masque 0x1000) | code injecté (`CallTrace` contenant `UNKNOWN`) |
| EID 11 fichiers | pièces jointes, Startup, `.ps1 .bat .vbs .hta`, `.dmp` | tâches planifiées, pilotes, `.lnk .iso .js .xll .one`…, exécutables dans Temp, `.kirbi`, `ntds.dit`, `SAM` |
| EID 12-14 registre | Run, TaskCache, services, Winlogon, WDigest | IFEO, AppInit, paquets LSA, exclusions Defender, désactivation des logs PowerShell / Sysmon, macros Office, RDP |
| EID 19-21 WMI, 25 tampering | tout | — |
| EID 2, 5, 6, 9, 15, 17-18, 22, 26 | — | horodatage, fin de processus, pilotes non Microsoft, lecture disque brute, Mark of the Web, pipes offensifs, **DNS**, suppressions |

### NXLog
| [SOCLE] | [ETENDU] |
| --- | --- |
| Sysmon, PowerShell 4104, Security 4624/4625/4648/4672/4688/4698/4702/4720/4732/1102, System 7045 | Kerberos (4768-4771), comptes et groupes, politique d'audit (4719), heure (4616), pare-feu, paquets LSA, PowerShell 4103 + 400/800, **Defender**, **tâches planifiées**, **WMI**, **RDP**, **BITS**, OpenSSH, filtre des comptes machine (`xxx$`) |

### auditd
| [SOCLE] | [ETENDU] |
| --- | --- |
| tcpdump (`t1040_capture`), AF_PACKET (`t1040_afpacket`), `/tmp` (`tmp_write`), SSH (natif + `sshd_config`, `ssh_keys`), auditd (`audit_*`), `passwd`, `shadow`, `sudoers`, `cron`, `systemd`, `exec` | modules noyau, PAM, `ld.so.preload`, ptrace / lecture mémoire, sudo / su / pkexec, chmod / chown, lecture de `/etc/shadow`, exécution depuis `/tmp` et `/dev/shm`, profils shell, `rc.local`, MOTD, pare-feu, ports mis en écoute, wget / curl / nc / socat / base64, compilation, découverte (whoami, id, uname, ss…), heure, montages, sysctl, arrêt, apt / dpkg / pip, suppressions de fichiers, appels 32 bits |

Bruit exclu `[ETENDU]` : renégociations de clés SSH, activité du Splunk UF sur le collecteur.

### Suricata
| [SOCLE] | [ETENDU] |
| --- | --- |
| `sid 9000001` : code fonction 0x5A | client Modbus non autorisé (autre que .10), connexion à l'automate hors 22/502, scan de ports de l'automate, Modbus Diagnostics (redémarrage, mode écoute seule), lecture de l'identification de l'automate, commandes UMAS nommées (**STOP**, START, envoi ou lecture de programme), rafale d'exceptions (fuzzing) |

Et sans rien écrire : ET Open et `modbus-events.rules`, déjà dans `suricata.rules` (`sudo suricata-update`).

## Tester la partie étendue

| Stimulus | Résultat attendu |
| --- | --- |
| `whoami` (Debian) | auditd `key=recon` |
| `cp /bin/ls /tmp/x && /tmp/x` | auditd `key=exec_from_tmp` |
| `sudo cat /etc/shadow` | auditd `key=priv_esc` puis `key=shadow_read` |
| `nc -l -p 4444` | auditd `key=susp_tools` puis `key=network_listen` |
| `certutil -urlcache -f http://192.168.2.20/x x` (Windows) | Sysmon EID 1 + EID 3 |
| `Add-MpPreference -ExclusionPath C:\Temp` | Sysmon EID 13 (`EID12-14 Defense evasion`) + Defender 5007 |
| `schtasks /create /tn t /tr calc.exe /sc once /st 23:59` | Sysmon EID 11/13, Security 4698, TaskScheduler 106 |
| Modbus depuis le Windows vers .50:502 | Suricata `sid 9000010` |
| `nmap -p 1-1000 192.168.2.50` | Suricata `sid 9000011` et `9000012` |

## Ce qu'on dit au prof

- **Deux niveaux dans un même fichier** : le `[SOCLE]` prouve qu'on relie chaque règle à une TTP
  du rapport ; l'`[ETENDU]` évite d'être aveugle sur ce que le rapport ne décrit pas, comme on
  le ferait en production en partant d'une base publique.
- **Le prix** : plus de volume (licence Splunk, disque, CPU de l'hôte). On mesure 10 min avec et
  sans `[ETENDU]` (voir Q3) et on compare. Si c'est trop, on coupe d'abord ce qui est bavard et peu
  utilisé : suppressions de fichiers (auditd `delete`), DNS (Sysmon 22), chmod/chown.
- **Visibilité ≠ détection** : l'`[ETENDU]` apporte surtout de la **visibilité**. Sans règle
  Splunk derrière, ces événements sont « seulement visibles » dans le tableau final de l'état de
  la détection.
- **Ordre des règles auditd** : la première règle qui correspond gagne. Exclusions en tête,
  règles précises ensuite, règle générique `exec` tout en bas, sinon les clés précises
  n'apparaissent jamais.
- **Limites assumées** : exclure le Splunk UF crée un angle mort (un implant nommé comme lui) ;
  les règles Suricata supposent que .10 est le seul client Modbus légitime ; les commandes UMAS
  nommées dépendent de la position des octets, comme la règle 0x5A.
