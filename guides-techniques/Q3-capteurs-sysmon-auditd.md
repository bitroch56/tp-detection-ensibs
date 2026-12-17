# Q3 (5 pts) : capteurs Sysmon et auditd

> Accès, règle d'or et pièges communs : voir [README](README.md).

| Machine | Fichier du dépôt | Destination |
| --- | --- | --- |
| winserver2022-2 (.30) | `windows/sysmon/sysmonconfig-ensibs.xml` | dossier de Sysmon64.exe |
| DEBIAN-13-CLI-2 (.10) | `linux/auditd/custom.rules` | `/etc/audit/rules.d/custom.rules` |
| ubuntu-2 (.20) | `linux/auditd/custom.rules` (le même) | `/etc/audit/rules.d/custom.rules` |

⚠️ auditd est exigé sur **les deux** machines Linux, collecteur compris.

Déroulé conseillé (environ 1 h 30) : installer en parallèle (un sur Windows, un sur Linux) →
lancer **tout de suite** la mesure de volumétrie de 10 min → jouer les 5 tests du socle
avec une capture par événement → préparer les justifications.

## À faire : Windows (PowerShell admin)

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-ensibs.xml    # installation
.\Sysmon64.exe -c                                        # afficher la config active
.\Sysmon64.exe -c sysmonconfig-ensibs.xml                # recharger après modification
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-List Id,TimeCreated,Message
```

Complément PowerShell (Event ID 4104 = contenu des scripts, Sysmon ne le fournit pas) :

```powershell
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

**Valider toutes les règles Windows d'un coup** (PowerShell administrateur, sur winserver2022-2) :

```powershell
powershell -ExecutionPolicy Bypass -File .\test-regles-windows.ps1          # socle + étendu
powershell -ExecutionPolicy Bypass -File .\test-regles-windows.ps1 -Socle   # socle uniquement
```

Il vérifie l'état de Sysmon (service + pilote noyau), le Script Block Logging et l'audit 4688, puis joue
un stimulus inoffensif par règle : EID 1, PowerShell enfant d'un faux `winword.exe`, 4104, accès à LSASS
(handle ouvert puis refermé, **sans dump**), connexion SSH vers la Debian (EID 3), fichiers Downloads et `.dmp`
(EID 11), clé Run et tâche planifiée (EID 13, 4698), 4688 ; en étendu : DNS, tube PsExec, suppression,
clés ScriptBlockLogging / WDigest réécrites à l'identique. Termine par NXLog (service, connexion au collecteur
sur 601, erreurs). Defender peut signaler le test LSASS : c'est le comportement surveillé.

## À faire : Linux (sur les deux machines)

```bash
sudo apt install -y auditd audispd-plugins
sudo cp custom.rules /etc/audit/rules.d/custom.rules
sudo augenrules --load
sudo auditctl -l      # règles actives (vérifier l'ordre : tcpdump AVANT la règle exec générique)
sudo auditctl -s      # enabled=1, lost=0
```

**Valider toutes les règles d'un coup** (depuis une session SSH normale, puis `sudo`) :

```bash
sudo bash test-regles-auditd.sh            # socle + étendu
sudo bash test-regles-auditd.sh --socle    # socle minimal uniquement
```

Pour chaque clé : règle chargée ? stimulus inoffensif joué → événement présent ? Bilan OK / ECHEC / IGNORE,
plus l'état du démon (`lost 0`) et l'arrivée de l'événement dans `/syslog/` sur le collecteur.
Une capture de ce bilan est une bonne preuve pour l'oral et le rapport.

Ne **pas** mettre `-e 2` (règles verrouillées jusqu'au reboot) pendant le TP : à citer comme bonne pratique de prod.

## Ce que fait notre configuration (en une phrase par règle)

Les fichiers réunissent deux niveaux, marqués dans les commentaires : **[SOCLE]** (les règles
ci-dessous, liées au rapport) et **[ETENDU]** (couverture large, détaillée dans
[Configs-fusionnees.md](Configs-fusionnees.md)). Pour une volumétrie minimale, commenter les `[ETENDU]`.

**Sysmon**

| Groupe de règles | Ce qu'il journalise | Pourquoi (TTP) |
| --- | --- | --- |
| `EID1 ProcessCreate` | **tous** les processus | Office → PowerShell (T1059.001), et ENSIBS en Q6 |
| `EID3 NetworkConnect` | ssh.exe, PowerShell, ports 22 et 502 | SSH vers la Debian (T1021.004), Windows qui parle Modbus |
| `EID7 Office loads PowerShell` | PowerShell chargé **dans** Word/Excel | macro qui fait du PowerShell sans lancer powershell.exe |
| `EID10 LSASS access` | tout accès à lsass.exe, sauf le masque `0x1000` (bruit) | vol d'identifiants (T1003.001) |
| `EID11 FileCreate` | pièces jointes, Startup, scripts `.ps1 .bat .vbs .hta`, dumps `.dmp` | document piégé, persistance, dump LSASS |
| `EID12-14 Persistence` | clés Run, tâches planifiées, services, WDigest | persistance (T1547.001, T1053.005, T1543.003), mots de passe en clair (T1003.001) |
| DNS, pilotes, pipes, injection… | `[ETENDU]` uniquement | couverture large (voir Configs-fusionnees) |
| FileDelete (archivage), presse-papiers | **désactivés** | disque, données sensibles |

**auditd**

| Clé | Ce qu'elle journalise | Pourquoi (TTP) |
| --- | --- | --- |
| `t1040_capture` | exécution de tcpdump / dumpcap / tshark | capture réseau (T1040) |
| `t1040_afpacket` | création d'une socket AF_PACKET (`socket a0=17`) | capture réseau, **même outil renommé** |
| `tmp_write` | toute écriture dans /tmp par un vrai utilisateur | fichier caché `.h2g2` (T1564.001) |
| `exec` | commandes lancées par un vrai utilisateur (`auid>=1000`) | exécution (T1059) |
| `sshd_config`, `cron`, `systemd`, `passwd`, `shadow`, `sudoers` | modifications de ces fichiers | persistance, comptes, privilèges |
| `audit_tampering`, `audit_config` | toucher aux logs ou à la config d'audit | effacement de traces (T1070) |
| *(aucune)* | session SSH : `USER_AUTH` / `USER_START` sont **natifs** (PAM) | SSH latéral (T1021.004) |
| `recon`, `susp_tools`, `priv_esc`, `kernel_modules`, `exec_from_tmp`… | `[ETENDU]` : découverte, wget/nc, sudo, rootkits, exécution depuis /tmp… | couverture large (voir Configs-fusionnees) |

## Tests du socle minimal (à montrer au prof)

Pour chaque test : la commande + l'événement produit + la règle qui le génère.

| Comportement | Stimulus | Événement attendu | Règle |
| --- | --- | --- | --- |
| PowerShell lancé par Office | voir ci-dessous | Sysmon **EID 1**, `ParentImage=...winword.exe`, `Image=...powershell.exe` | `EID1 ProcessCreate` |
| Accès mémoire LSASS | voir ci-dessous | Sysmon **EID 10**, `TargetImage=...lsass.exe`, `GrantedAccess=0x1fffff` ou `0x1410` | `EID10 LSASS access` |
| Session SSH | `ssh lade@192.168.2.10` depuis le Windows | auditd **`USER_START`** (et `USER_AUTH`) `addr=192.168.2.30 terminal=ssh res=success` | aucune (natif) |
| Fichier caché /tmp | `touch /tmp/.h2g2` | auditd **`SYSCALL key=tmp_write`** + **`PATH name=/tmp/.h2g2 nametype=CREATE`** | `-F dir=/tmp -F perm=wa -k tmp_write` |
| tcpdump | `sudo tcpdump -i any -c 5` | **`SYSCALL execve key=t1040_capture`** + **`SYSCALL socket a0=0x11 key=t1040_afpacket`** | `-k t1040_capture`, `-k t1040_afpacket` |

**Office → PowerShell** (sans Office, on simule le parent en renommant cmd.exe) :

```powershell
New-Item -ItemType Directory C:\Temp -Force; Copy-Item C:\Windows\System32\cmd.exe C:\Temp\winword.exe
C:\Temp\winword.exe /c powershell.exe -nop -enc dwBoAG8AYQBtAGkA
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 10 | Where-Object Message -match 'powershell' | Select-Object -First 1 | Format-List Message
```

Si Word est installé : macro VBA `Shell "powershell.exe -NoProfile -Command whoami"` (le vrai parent).

**LSASS** (Defender peut bloquer le dump, mais l'EID 10 est produit **avant** le blocage) :

```powershell
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).Id C:\Temp\l.dmp full
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=10} -MaxEvents 3 | Format-List Message
Remove-Item C:\Temp\l.dmp -ErrorAction SilentlyContinue
```

**Linux** :

```bash
sudo ausearch -m USER_AUTH,USER_START -ts recent -i    # session SSH (pas de USER_LOGIN : sshd Debian compilé sans audit)
touch /tmp/.h2g2 && sudo ausearch -k tmp_write -i | tail -20
sudo tcpdump -i any -c 5 -w /tmp/x.pcap
sudo ausearch -k t1040_capture -i | tail -5
sudo ausearch -k t1040_afpacket -i | tail -5
```

**La démo qui fait gagner des points** (robustesse) :

```bash
sudo cp /usr/bin/tcpdump /tmp/nope && sudo /tmp/nope -i any -c 1
```

→ plus de `t1040_capture` (le nom a changé) mais **toujours** `t1040_afpacket`.

## Mapping MITRE demandé (technique → data component → capteur → règle)

Version courte ; pour chaque technique, citer la *Detection Strategy* (DETxxxx) de la fiche ATT&CK.
**C** couvert, **P** partiel, **N** non couvert.

| Technique | Data component | Capteur / événement | Règle | Couv. |
| --- | --- | --- | --- | --- |
| T1566.001 Phishing (DET0236) | File Creation | Sysmon 11 | `EID11 FileCreate` | C |
| | Application Log (messagerie) | — | pas de messagerie dans le labo | **N** |
| T1059.001 PowerShell (DET0455) | Process Creation | Sysmon 1 | `EID1` | C |
| | Module Load | Sysmon 7 | `EID7 Office loads PowerShell` | C |
| | Command Execution | PowerShell 4104 | ScriptBlockLogging | C |
| T1003.001 LSASS (DET0363) | Process Access | Sysmon 10 | `EID10 LSASS access` | C |
| | File Creation (`.dmp`) | Sysmon 11 | `EID11 FileCreate` (`.dmp`) | C |
| | Registry (WDigest) | Sysmon 13 | `EID12-14 Persistence` (`UseLogonCredential`) | C |
| T1021.004 SSH (DET0596) | Logon Session Creation | auditd `USER_START` / `USER_AUTH` | natif | C |
| | Network Traffic Flow | Sysmon 3 côté Windows, Suricata | `EID3` | P |
| T1564.001 Fichier caché (DET0032) | File Creation | auditd `PATH nametype=CREATE` | `tmp_write` | C (sous /tmp) |
| T1040 Sniffing (DET0314) | Process Creation | auditd execve | `t1040_capture` | C |
| | Command Execution | auditd `socket a0=17` | `t1040_afpacket` | C |
| | Mode promiscuité | auditd `ANOM_PROMISCUOUS` | natif | C |

Le mapping avait révélé deux trous sur LSASS, bouchés dans `sysmonconfig-ensibs.xml` :
le fichier `.dmp` écrit par un dump (ajouté à `EID11 FileCreate`) et la réactivation de
WDigest, qui garde les mots de passe en clair en mémoire (clé `UseLogonCredential`, ajoutée
à `EID12-14 Persistence`). Bon exemple à l'oral : **le mapping ATT&CK a servi à corriger la config**.

## Volumétrie (pour la Q3 bis)

Mesurer 10 min **au repos**, puis 10 min **pendant les tests** → une fourchette.

```powershell
# Windows
$e = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=(Get-Date).AddMinutes(-10)}; "{0} evts, {1} octets" -f $e.Count, ($e | ForEach-Object { $_.ToXml().Length } | Measure-Object -Sum).Sum
```

```bash
# Linux (sans vider le journal)
A=$(sudo stat -c %s /var/log/audit/audit.log); sleep 600; B=$(sudo stat -c %s /var/log/audit/audit.log); echo $((B-A)) octets
```

Calcul : `volume_10min × 52 560` (= 6 × 24 × 365). Exemple : 2 Mo / 10 min ≈ 105 Go / an.

| Machine | 10 min repos | 10 min tests | Estimation annuelle |
| --- | --- | --- | --- |
| winserver2022-2 (Sysmon) | | | |
| DEBIAN-13-CLI-2 (auditd) | | | |
| ubuntu-2 (auditd) | | | |

Biais à dire : un labo vide **sous-estime** (pas d'utilisateurs, pas de mises à jour), les tests **surestiment**.

## Ce qu'on dit au prof

- **Sysmon** = service + pilote noyau Microsoft qui journalise processus, réseau, accès mémoire,
  fichiers, registre, avec plus de détails que le journal Security (hash, ParentImage, GrantedAccess).
  **auditd** = le système d'audit du noyau Linux, piloté par des règles (appels système, fichiers surveillés).
- Les deux **ne détectent rien** : ils produisent des événements, filtrés par leur config.
- **Nos critères de choix** :
  1. le socle minimal de l'énoncé ;
  2. les TTP du rapport APT-H2G2, une règle par data component ATT&CK ;
  3. l'observable le plus **robuste** (socket AF_PACKET plutôt que le nom tcpdump) ;
  4. **le capteur voit large, Splunk trie** (tous les EID 1, toutes les écritures dans /tmp, tous les accès LSASS sauf 0x1000) ;
  5. couper le bruit inutile (démons système exclus via `auid>=1000`, comptes machine dans NXLog, domaines Microsoft dans le DNS Sysmon) ;
  6. **deux niveaux** : `[SOCLE]` défendable règle par règle, `[ETENDU]` pour ne pas être aveugle sur ce que le rapport ne décrit pas.
- **Base publique ou config maison ?**

  | | Base publique (SwiftOnSecurity, sysmon-modular, Neo23x0/auditd) | Notre config |
  | --- | --- | --- |
  | + | large, maintenue, éprouvée | socle justifié règle par règle, étendu activable / désactivable |
  | − | volume élevé, exclusions à savoir lire, rien de spécifique au rapport | angle mort hors TTP du rapport |
  | Piège | SwiftOnSecurity n'active pas ProcessAccess → **LSASS invisible** | oublier un data component |

  En prod : partir d'une base publique et **y ajouter** nos blocs (LSASS, ImageLoad Office, `t1040_*`, `tmp_write`).
- **Limites à annoncer soi-même** : `auid>=1000` ne voit pas un root connecté directement (OK si
  `PermitRootLogin no`) ; la simulation `winword.exe` renommé prouve la visibilité de la filiation,
  pas le vrai vecteur macro ; auditd ne filtre pas sur un motif de nom, d'où `tmp_write` large.

Réponse orale Q3 bis (visibilité ou détection) : voir [Q2bis-Q3bis-reponses-orales.md](Q2bis-Q3bis-reponses-orales.md).
