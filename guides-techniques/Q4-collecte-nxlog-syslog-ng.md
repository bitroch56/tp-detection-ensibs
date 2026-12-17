# Q4 (6 pts) : collecte vers le collecteur

> Accès, règle d'or et pièges communs : voir [README](README.md).

## À faire

| Machine | Fichier du dépôt | Destination |
| --- | --- | --- |
| ubuntu-2 (serveur) | `linux/syslog-ng/collecteur-ubuntu.conf` | `/etc/syslog-ng/syslog-ng.conf` |
| DEBIAN-13-CLI-2 (client) | `linux/syslog-ng/client-debian-13-cli.conf` | `/etc/syslog-ng/syslog-ng.conf` |
| winserver2022-2 | `windows/nxlog/nxlog.conf` | `C:\Program Files\nxlog\conf\nxlog.conf` |

Ordre : **serveur d'abord**, puis Debian, puis Windows.

```bash
# Sur ubuntu-2
sudo mkdir -p /syslog /var/lib/syslog-ng
sudo syslog-ng -s -f /etc/syslog-ng/syslog-ng.conf     # syntaxe OK = aucune sortie
sudo systemctl restart syslog-ng
ss -lntp | grep 601                                     # doit écouter
```

```bash
# Sur DEBIAN-13-CLI-2
sudo mkdir -p /var/lib/syslog-ng
sudo syslog-ng -s -f /etc/syslog-ng/syslog-ng.conf && sudo systemctl restart syslog-ng
logger "test-q4"                                        # message de test
```

```powershell
# Sur winserver2022-2 (PowerShell admin)
Restart-Service nxlog
Get-Content "C:\Program Files\nxlog\data\nxlog.log" -Tail 20
# Pré-requis des Event ID 4104 / 4688 : voir l'en-tête de nxlog.conf (reg add + auditpol)
```

Vérification sur le collecteur :

```bash
sudo ls -R /syslog/          # un dossier par machine
sudo tail -f /syslog/winserver2022-2/windows.log    # du JSON, une ligne par événement
sudo tail -f /syslog/DEBIAN-13-CLI-2/auditd.log
```

## Bonus (logrotate + archivage chiffré) sur ubuntu-2

```bash
sudo install -m 0755 gzip-gpg /usr/local/sbin/gzip-gpg
sudo cp syslog-collecteur /etc/logrotate.d/
sudo gpg --batch --passphrase '' --quick-gen-key archive-logs@ensibs default default never
sudo logrotate -f /etc/logrotate.d/syslog-collecteur
ls /syslog/*/    # fichiers .gz.gpg après 2 rotations (delaycompress)
```

## Preuve à montrer
`ls -R /syslog/` avec un dossier par machine + un `tail` qui défile quand on agit sur la machine.

## Ce qu'on dit au prof (simple)
- **RFC 5424 en TCP port 601**, sans TLS. Côté syslog-ng, `syslog()` = RFC 5424 (`network()` serait du 3164).
- **NXLog** : `to_syslog_ietf()` = format RFC 5424 ; `OutputType Syslog_TLS` = *octet counting*
  (longueur en préfixe), pas du chiffrement : sinon les messages multilignes cassent les trames.
  `$Message = to_json()` = message en JSON (demandé pour la Q6).
- **audit.log** lu en fichier avec `flags(no-parse)` (ce n'est pas du syslog) et `program-override("auditd")`.
- **Collecteur** : routage par **IP source** (`netmask`), plus fiable que le nom ; Windows et Suricata
  écrits en **JSON brut** (`template("${MSG}\n")`), Linux dans `/syslog/<hôte>/<programme>.log`.
  `flags(final)` évite les doublons.
- **Fiabilité** : `pm_buffer` (NXLog) et `disk-buffer` (syslog-ng) = pas de perte si le collecteur tombe.
- **NXLog filtré** par Event ID, en deux niveaux : `[SOCLE]` (Sysmon, PowerShell 4104, une dizaine
  d'Event ID Security/System liés au rapport) et `[ETENDU]` (Kerberos, comptes, Defender, tâches
  planifiées, WMI, RDP, BITS). Les comptes machine (`xxx$`) sont filtrés dès NXLog → volumétrie maîtrisée.
