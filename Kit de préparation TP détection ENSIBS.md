# Kit de préparation TP détection ENSIBS

Dec 16, 2026 · @Francois

## Ce qui se prépare, ce qui ne se prépare pas

L’essentiel du TP est préparable : 7 questions sur 10 sont des fichiers de configuration que tu peux écrire et tester à froid. Le temps en séance doit servir à déboguer et à expliquer, pas à chercher la syntaxe de syslog-ng.

| Question | Préparable à l’avance | Pourquoi |
| --- | --- | --- |
| Q1 Analyse CTI | Non | Le rapport est sur papier en séance, et l’énoncé l’interdit explicitement |
| Q2 Schéma | Oui, à 100 % | Toute l’architecture est dans l’énoncé |
| Q3 Sysmon / auditd | Oui, à 90 % | Configs écrites d’avance, à ajuster selon les TTP du rapport |
| Q4 NXLog / syslog-ng | Oui, à 100 % | Adresses IP et ports connus |
| Q5 Splunk UF | Oui, à 100 % | inputs.conf et outputs.conf connus |
| Q6 Parsing ENSIBS | Oui, à 90 % | Les apps sont fournies en séance, mais props/transforms s’écrivent maintenant |
| Q7 Règles de détection | Oui, à 70 % | Le socle minimal de l’énoncé annonce déjà les comportements visés |
| Q8 Stimuli | Oui | Liste des tests Atomic Red Team à jouer |
| Q9 Dashboard | Oui | La requête SSH s’écrit d’avance |
| Q10 Modbus / Suricata | Oui, à 100 % | Client Python et règle Suricata écrits d’avance |

Une seule inconnue bloquante : tu ne sais pas encore quelles TTP le rapport contient. Mais l’énoncé les trahit déjà dans son « socle minimal » (Q3) : PowerShell lancé par une application bureautique, accès à la mémoire de LSASS, session SSH, fichier caché dans /tmp, exécution de tcpdump, et code fonction Modbus 0x5A. Prépare la détection de ces six comportements et tu couvres la colonne vertébrale du rapport.

Tous les exemples ci-dessous sont adaptés à ton équipe : **binôme 2, Workzone 48**. Sous-réseau `192.168.2.0/24`, machines suffixées `-2` (winserver2022-2, DEBIAN-13-CLI-2, ubuntu-2, suricata-2, plc-2, splunk-2), entrée depuis ton poste `192.168.1.148` : SSH en 23xx, RDP sur 3390, Splunk Web sur 8001.

## Q2 : le schéma, à dessiner ce soir

*Diagram: Trois flux syslog RFC 5424 convergent vers un collecteur unique (flux de journalisation · 4 sources, 1 collecteur, 1 SIEM)*

Aucun poste ne parle directement au SIEM : les trois sources émettent en RFC 5424 sur le port 601 vers le collecteur, qui range les journaux par machine émettrice puis les transmet à Splunk sur le port 9997 via l’Universal Forwarder. Le flux OT est le seul qui ne vienne pas d’un agent hôte : l’automate n’émet rien, c’est une copie de son trafic qui est analysée par la sonde.

Redessine-le toi-même sous Draw.io ou Excalidraw : c’est le livrable noté, et le refaire à la main est la meilleure façon de mémoriser l’architecture. Vérifie que ton schéma porte bien les sept éléments exigés par l’énoncé :

- [ ] Les agents installés sur chaque machine
- [ ] Le chemin de chaque journal, de sa génération jusqu’à Splunk
- [ ] Le rôle et l’adresse IP de chaque machine
- [ ] Le sous-réseau et la passerelle de ton binôme
- [ ] Les accès depuis ton poste : SSH, RDP, Splunk Web et leurs ports redirigés
- [ ] Les protocoles et la RFC choisie, avec les ports d’émission et d’écoute
- [ ] En bonus, le chemin des alertes Suricata jusqu’à Splunk

Un conseil qui rapporte : fais-le avant la Q4, puis **mets-le à jour après coup** si ta configuration réelle a dévié. L’annexe 1 précise que le schéma doit être cohérent avec ce qui est réellement déployé : un schéma plus beau que la réalité se repère en dix secondes à l’oral.

## Q3 Windows : Sysmon

Sysmon ne détecte rien : il produit la télémétrie. Toute la valeur est dans le fichier de configuration, et c’est là-dessus que tu seras noté.

**Installation** (winserver2022-2, PowerShell admin) :

```
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
.\Sysmon64.exe -c sysmonconfig.xml    # recharger une config modifiée
.\Sysmon64.exe -c                     # vérifier la config active
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
```

**Quelle config de base ?** L’énoncé autorise une config du net, mais exige de justifier. Les deux candidates :

| Config | Avantages | Inconvénients |
| --- | --- | --- |
| SwiftOnSecurity/sysmon-config | Très commentée, volumétrie maîtrisée, excellente pour apprendre | Logique d’exclusion : ce qui est exclu devient un angle mort exploitable |
| Olaf Hartong/sysmon-modular | Modulaire, chaque règle est mappée à une technique ATT&CK | Beaucoup plus verbeuse, faux positifs à trier, config générée donc moins lisible |

La bonne réponse à l’oral : partir d’une base publique pour ne pas réinventer l’eau tiède, puis **ajouter explicitement les règles liées aux TTP du rapport**, et savoir dire ce que la base exclut. Une config héritée qu’on ne sait pas lire est un risque, pas une économie.

**Les Event ID à connaître par cœur** (on te les demandera) :

| ID | Événement | Data component ATT&CK |
| --- | --- | --- |
| 1 | Process Create (avec CommandLine et ParentImage) | Process Creation, Command Execution |
| 3 | Network Connection | Network Traffic Flow |
| 7 | Image Load (DLL) | Module Load |
| 8 | CreateRemoteThread | Process Modification |
| 10 | Process Access | Process Access |
| 11 | File Create | File Creation |
| 12/13/14 | Registry (création, valeur, renommage) | Windows Registry Key Modification |
| 22 | DNS Query | Network Traffic Content |

**Socle minimal demandé — le mapping à préparer :**

| Comportement | Technique | Event ID | Règle Sysmon nécessaire |
| --- | --- | --- | --- |
| PowerShell lancé par une application bureautique | T1566.001 puis T1059.001 | 1 | ProcessCreate incluant powershell.exe et pwsh.exe, sans exclure les parents Office |
| Accès à la mémoire de LSASS | T1003.001 | 10 | ProcessAccess ciblant lsass.exe |

Le piège classique : la plupart des configs publiques **excluent** ProcessAccess ou ne gardent que quelques GrantedAccess. Ajoute explicitement :

```
<RuleGroup name="LSASS" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="image">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

Les GrantedAccess qui comptent pour un dump mémoire : `0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1f0fff`, `0x1fffff`. Tu filtreras dessus côté règle de détection, pas côté capteur.

**Politique d’audit Windows** (utile pour la Q7, à préparer aussi) :

```
auditpol /set /subcategory:"Création du processus" /success:enable
auditpol /get /category:*
```

Pour que l’EventID 4688 porte la ligne de commande, il faut en plus activer `ProcessCreationIncludeCmdLine_Enabled` dans `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`. À l’oral, sache dire pourquoi tu préfères quand même Sysmon 1 à 4688 : hash, ProcessGuid, ParentCommandLine, et une normalisation plus riche.

## Q3 Linux : auditd

À déployer sur **les deux** machines Linux : DEBIAN-13-CLI-2 et le collecteur ubuntu-2. L’énoncé l’exige pour les deux.

```
sudo apt install -y auditd audispd-plugins
sudo nano /etc/audit/rules.d/custom.rules
sudo augenrules --load
sudo auditctl -l        # règles actives
sudo auditctl -s        # état du démon, pertes de messages
sudo ausearch -k exec -i | tail
```

**Base publique à citer** : le jeu de règles Neo23x0/auditd (Florian Roth), conçu comme un compromis entre couverture et volumétrie, et le jeu Linux-Audit de Steve Grubb livré dans `/usr/share/audit/sample-rules/`. Même argumentaire qu’avec Sysmon : on part d’une base reconnue, on ajoute les règles liées aux TTP du rapport, et on sait dire ce que la base ne couvre pas.

**Le custom.rules minimal à préparer** — il couvre les trois comportements exigés :

```
## Purge et configuration de base
-D
-b 8192
--backlog_wait_time 60000
-f 1

## Exécution de processus par un utilisateur réel (T1059)
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=unset -k exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=unset -k exec

## Outils de capture réseau (T1040)
-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/tcpdump -k t1040_capture
-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/dumpcap -k t1040_capture
-w /usr/bin/tcpdump -p x -k t1040_capture

## Écritures dans /tmp (T1564.001 : fichiers cachés)
-w /tmp -p wa -k tmp_write

## Sessions et authentification (T1021.004, T1078)
-w /var/log/lastlog -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /etc/ssh/sshd_config -p rwxa -k sshd_config
-w /root/.ssh -p rwxa -k ssh_keys
-w /home -p wa -k home_write

## Persistance (T1053.003, T1543.002)
-w /etc/crontab -p wa -k cron
-w /etc/cron.d -p wa -k cron
-w /etc/systemd/system -p wa -k systemd

## Comptes et privilèges (T1136, T1548.003)
-w /etc/passwd -p wa -k passwd
-w /etc/shadow -p wa -k shadow
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d -p wa -k sudoers

## Effacement de traces (T1070.002)
-w /var/log/audit -p wa -k audit_tampering
```

**Deux points à comprendre, pas juste à copier :**

1. auditd ne sait pas filtrer sur un motif de nom de fichier. Pour le « fichier caché dans /tmp », le capteur journalise **toutes** les écritures dans /tmp (clé `tmp_write`) et c’est la règle Splunk qui isole les noms commençant par un point. C’est exactement la frontière visibilité / détection de la Q3 bis : le capteur voit, le SIEM décide.
2. Ne mets **pas** `-e 2` (mode immuable) tant que tu itères : les règles deviennent non modifiables jusqu’au redémarrage. À mentionner à l’oral comme bonne pratique de production, pas à activer en TP.

**Test de chaque comportement du socle :**

```
ssh lade@192.168.2.10                      # session SSH
touch /tmp/.cyclope && ls -la /tmp         # fichier caché
sudo tcpdump -i any -c 5 -w /tmp/.x.pcap   # capture réseau
sudo ausearch -k tmp_write -i | tail -20
sudo ausearch -k t1040_capture -i | tail -20
aureport --auth --summary
```

**Volumétrie annuelle** (demandée en Q3 bis) : laisse tourner 10 minutes en charge normale, puis

```
sudo truncate -s 0 /var/log/audit/audit.log   # à froid, début de mesure
sleep 600
stat -c %s /var/log/audit/audit.log
```

Extrapole : `taille_10min × 6 × 24 × 365`. Les critères à citer pour juger la volumétrie acceptable : coût de licence Splunk (facturé à l’ingestion), capacité disque et durée de rétention exigée, bande passante du lien vers le collecteur, performance de recherche, et surtout le ratio signal sur bruit — un événement qu’aucune règle n’exploite coûte cher et ne rapporte rien.

## Q4 : NXLog et syslog-ng

Trois fichiers à écrire, tous préparables mot pour mot. Cible : RFC 5424, TCP, port 601, sans TLS.

### NXLog sur winserver2022-2

`C:\Program Files\nxlog\conf\nxlog.conf` :

```
define ROOT C:\Program Files\nxlog
Moduledir %ROOT%\modules
CacheDir   %ROOT%\data
Pidfile    %ROOT%\data\nxlog.pid
SpoolDir   %ROOT%\data
LogFile    %ROOT%\data\nxlog.log

<Extension json>
    Module  xm_json
</Extension>

<Extension syslog>
    Module  xm_syslog
</Extension>

<Input eventlog>
    Module  im_msvistalog
    <QueryXML>
      <QueryList>
        <Query Id='0'>
          <Select Path='Application'>*</Select>
          <Select Path='Security'>*</Select>
          <Select Path='System'>*</Select>
          <Select Path='Microsoft-Windows-Sysmon/Operational'>*</Select>
        </Query>
      </QueryList>
    </QueryXML>
    <Exec>
      convert_fields("auto", "utf-8");
      $Message = to_json();
    </Exec>
</Input>

<Processor buffer>
    Module     pm_buffer
    MaxSize    1024
    Type       Mem
    WarnLimit  512
</Processor>

<Output collecteur>
    Module      om_tcp
    Host        192.168.2.20
    Port        601
    OutputType  Syslog_TLS
    Exec        to_syslog_ietf();
    Reconnect   5
</Output>

<Route r_eventlog>
    Path  eventlog => buffer => collecteur
</Route>
```

Deux lignes méritent une explication à l’oral, parce qu’elles sont la cause n° 1 des logs qui n’arrivent pas :

- `to_syslog_ietf()` produit le format RFC 5424. Sans elle, NXLog envoie du RFC 3164 et le collecteur refuse ou mal-parse.
- `OutputType Syslog_TLS` n’a rien à voir avec le chiffrement ici : malgré son nom, elle active l’**octet counting** de la RFC 6587, c’est-à-dire le préfixe de longueur attendu par la source `syslog()` de syslog-ng en TCP. Sans elle, les trames sont coupées n’importe où dès qu’un message contient un retour à la ligne, ce qui est systématique avec les messages Sysmon.
- `$Message = to_json()` : le champ message devient du JSON. C’est ce qui rendra la Q6 triviale côté Splunk.

### syslog-ng client sur DEBIAN-13-CLI-2

`/etc/syslog-ng/syslog-ng.conf` :

```
@version: 4.13
@include "scl.conf"

options {
    keep-hostname(yes);
    chain-hostnames(no);
    use-dns(no);
    time-reopen(10);
    flush-lines(1);
};

source s_local {
    system();
    internal();
};

source s_audit {
    file("/var/log/audit/audit.log"
         program-override("auditd")
         flags(no-parse));
};

destination d_collecteur {
    syslog("192.168.2.20" transport("tcp") port(601)
           disk-buffer(mem-buf-size(2000000) disk-buf-size(104857600) reliable(yes) dir("/var/lib/syslog-ng")));
};

log { source(s_local); destination(d_collecteur); };
log { source(s_audit);  destination(d_collecteur); };
```

`flags(no-parse)` est indispensable : les lignes d’audit.log ne sont pas au format syslog, donc syslog-ng ne doit pas essayer de les découper. `program-override("auditd")` leur donne un APP-NAME exploitable côté collecteur. Le `disk-buffer` est le pendant du `pm_buffer` de NXLog : c’est un point bonus facile.

### syslog-ng serveur sur le collecteur ubuntu-2

```
@version: 4.13
@include "scl.conf"

source s_net_601 {
    syslog(ip(0.0.0.0) port(601) transport("tcp"));
};

filter f_windows { host("winserver2022-2" type(string) flags(ignore-case)); };

destination d_windows {
    file("/syslog/${HOST}/windows.log"
         create-dirs(yes) dir-perm(0755) perm(0644)
         template("${MSG}\n"));
};

destination d_linux {
    file("/syslog/${HOST}/${PROGRAM}.log"
         create-dirs(yes) dir-perm(0755) perm(0644)
         template("${ISODATE} ${HOST} ${PROGRAM}: ${MSG}\n"));
};

log { source(s_net_601); filter(f_windows); destination(d_windows); flags(final); };
log { source(s_net_601); destination(d_linux); };
```

Le `template("${MSG}\n")` côté Windows est volontaire : le fichier ne contient alors **que** du JSON pur, une ligne par événement. Splunk le parsera sans aucune regex. Le `flags(final)` évite qu’un événement Windows parte aussi dans la destination Linux.

### Vérifications à enchainer

```
syslog-ng --version                                  # doit dire 4.13.0
sudo syslog-ng -s -f /etc/syslog-ng/syslog-ng.conf   # contrôle de syntaxe
sudo systemctl restart syslog-ng
ss -lntp | grep 601                                  # collecteur en écoute
sudo tree /syslog/                                   # un dossier par machine
sudo tail -f /syslog/winserver2022-2/windows.log
timedatectl                                          # Linux : heure correcte ?
w32tm /query /status                                 # Windows : idem
```

### Logrotate sur le collecteur (points bonus)

`/etc/logrotate.d/syslog-collecteur` :

```
/syslog/*/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    dateext
}
```

`copytruncate` évite de casser les descripteurs de fichiers ouverts par syslog-ng et par l’Universal Forwarder. Pour l’archivage chiffré demandé en bonus, un `postrotate` avec `gpg --encrypt` ou `age` sur le fichier compressé suffit à marquer le point.

## Q5 : Splunk Universal Forwarder

Trois actions : créer l’index, ouvrir le port de réception, configurer le forwarder.

**Côté Splunk (192.168.2.90, interface web)**

1. Settings puis Indexes puis New Index : nom en minuscules, par exemple `superinfra`. Un index par domaine fonctionnel est plus propre : `infra_windows`, `infra_linux`, `nids`.
2. Settings puis Forwarding and receiving puis Configure receiving puis New : port `9997`.

**Côté collecteur**, `/opt/splunkforwarder/etc/system/local/inputs.conf` :

```
[default]
host = ubuntu-2

# Journaux Windows reçus via NXLog, déjà en JSON
[monitor:///syslog/winserver2022-2/windows.log]
disabled = false
sourcetype = os_windows
index = superinfra
host_segment = 2

# Journaux Linux reçus via syslog-ng
[monitor:///syslog/DEBIAN-13-CLI-2/*.log]
disabled = false
sourcetype = os_linux
index = superinfra
host_segment = 2

# Journaux locaux du collecteur lui-même
[monitor:///var/log/audit/audit.log]
disabled = false
sourcetype = os_linux
index = superinfra

[monitor:///var/log/syslog]
disabled = false
sourcetype = os_linux
index = superinfra
```

`host_segment = 2` est le détail qui fait gagner des points : il dit à Splunk de prendre le deuxième segment du chemin (`/syslog/**winserver2022-2**/windows.log`) comme valeur du champ `host`. Sans lui, tous les événements arrivent sous le nom du collecteur et la Q5 (« identifiés par leur machine d’origine ») tombe à l’eau.

`/opt/splunkforwarder/etc/system/local/outputs.conf` :

```
[tcpout]
defaultGroup = default-autolb-group

[tcpout:default-autolb-group]
server = 192.168.2.90:9997

[tcpout-server://192.168.2.90:9997]
```

**Commandes de vérification** (le UF tourne sous le compte `splunkfwd`) :

```
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk restart
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk list forward-server -auth admin:Ensibs-UF-2026
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk list monitor -auth admin:Ensibs-UF-2026
sudo tail -f /opt/splunkforwarder/var/log/splunk/splunkd.log
```

Le compte `splunkfwd` doit pouvoir lire `/syslog/` et `/var/log/audit/`. C’est la deuxième cause classique de panne : des fichiers créés en `0600` par root, invisibles pour le forwarder. Vérifie avec `sudo -u splunkfwd cat /syslog/winserver2022-2/windows.log | head`.

**Preuve à montrer à l’intervenant**, dans Splunk :

```
index=superinfra | stats count by host, sourcetype, source
```

Trois lignes au minimum : winserver2022-2 en `os_windows`, DEBIAN-13-CLI-2 et ubuntu-2 en `os_linux`.

## Q6 : parsing, CIM et enrichissement ENSIBS

Le point à comprendre avant de toucher au clavier : **le parsing n’a pas lieu sur l’Universal Forwarder**. Le UF ne fait que transporter. `props.conf` et `transforms.conf` doivent donc être déposés sur la machine Splunk, dans `/opt/splunk/etc/apps/<ton_app>/local/`. Une erreur courante est de les mettre sur le collecteur : rien ne se passe, et on cherche pendant une heure.

**Installation des apps fournies**

```
sudo tar xzf TA_xxx.tgz -C /opt/splunk/etc/apps/
sudo chown -R splunk:splunk /opt/splunk/etc/apps/TA_xxx
sudo /opt/splunk/bin/splunk restart
/opt/splunk/bin/splunk btool props list --debug | grep -i sysmon
```

Le `btool` est ton meilleur ami : il montre quel fichier gagne quand plusieurs apps déclarent le même sourcetype.

**L’enrichissement ENSIBS=True, en champ indexé**

`transforms.conf` :

```
[set_ensibs_sysmon1]
SOURCE_KEY = _raw
REGEX = (?=.*Microsoft-Windows-Sysmon)(?=.*"EventID"\s*:\s*1\s*,)
FORMAT = ENSIBS::True
WRITE_META = true
```

`props.conf` :

```
[os_windows]
TRANSFORMS-ensibs = set_ensibs_sysmon1
```

`fields.conf` :

```
[ENSIBS]
INDEXED = true
```

Trois choses à savoir expliquer :

- `WRITE_META = true` écrit le champ dans les métadonnées de l’événement à l’indexation. Sans `fields.conf` qui déclare `INDEXED = true`, Splunk ne saura pas que ce champ est indexé et la recherche `ENSIBS=True` ne remontera rien.
- Les deux lookahead `(?=...)` garantissent les deux conditions à la fois : source Sysmon **et** EventID exactement 1. La virgule finale dans `"EventID":1,` est ce qui évite de capturer les EventID 10, 11 et 12.
- Un champ indexé ne s’applique qu’aux **nouveaux** événements. Après le redémarrage, rejoue un stimulus pour avoir de la matière à montrer. Les événements déjà indexés ne porteront jamais le champ.

Variante à connaître pour la discussion : la même chose en search-time s’écrirait `EVAL-ENSIBS = if(EventCode==1, "True", null())` dans `props.conf`, sans `transforms.conf` ni redémarrage. Plus souple, mais non interrogeable via `tstats` et recalculé à chaque recherche. L’énoncé demande explicitement props + transforms, donc fais la version indexée et cite la variante.

**Preuve à montrer**

```
index=superinfra ENSIBS=True | stats count by EventCode, host
index=superinfra ENSIBS=True EventCode!=1 | stats count
```

La seconde doit renvoyer zéro. C’est exactement ce que l’intervenant va demander.

**Champs CIM à repérer** (ils servent pour la Q7 bonus en `tstats`) :

| Data model | Champs normalisés | Sources |
| --- | --- | --- |
| Endpoint.Processes | dest, user, process\_name, process, parent\_process\_name, parent\_process, process\_id, process\_guid, process\_hash | Sysmon 1, auditd execve |
| Endpoint.Filesystem | dest, user, file\_name, file\_path, action | Sysmon 11, auditd PATH |
| Endpoint.Registry | dest, registry\_path, registry\_key\_name, registry\_value\_name | Sysmon 12, 13, 14 |
| Authentication | src, dest, user, action, app, signature | Security 4624, 4625, auditd USER\_LOGIN |
| Network\_Traffic | src\_ip, dest\_ip, dest\_port, transport, app | Sysmon 3, Suricata |

Pour vérifier qu’un data model se remplit bien :

```
| tstats count from datamodel=Endpoint.Processes by Processes.dest, Processes.process_name
```

Si ça renvoie zéro alors que les événements sont là, c’est que le sourcetype n’est pas tagué correctement (`eventtypes.conf` et `tags.conf` de l’app) ou que l’accélération du data model n’est pas activée dans Settings puis Data models.

## Q7 : règles de détection et Summiting the Pyramid

C'est la question la mieux dotée (12 points) et celle où la méthode compte plus que la requête. Apprends la grille avant d'écrire du SPL.

**La grille STP, deux axes**

Robustesse de l'observable, du plus fragile au plus solide :

| Niveau | Nom | Exemple sur LSASS |
| --- | --- | --- |
| 1 | Ephemeral Values | hash du binaire de dump, nom du fichier de sortie |
| 2 | Easily Evaded Values | valeur précise de GrantedAccess, nom `mimikatz.exe` |
| 3 | Core to Adversary-Brought Tool | signature propre à l'outil apporté par l'attaquant |
| 4 | Core to Pre-Existing Tool | usage détourné d'un binaire natif, par exemple comsvcs.dll |
| 5 | Core to Technique | ouverture d'un handle en lecture mémoire sur lsass.exe, quelle que soit l'implémentation |

Profondeur du capteur : **A** pour les journaux applicatifs, **U** pour le mode utilisateur, **K** pour le mode noyau. Plus on descend, plus c'est dur à contourner ou à désactiver. La cible annoncée en cours : **en haut à droite**, donc 5K.

### Règle Windows : accès à la mémoire de LSASS (T1003.001)

```
index=superinfra sourcetype=os_windows EventCode=10 TargetImage="*\\lsass.exe"
| eval ga = tonumber(replace(GrantedAccess, "0x", ""), 16)
| where bit_and(ga, 16) > 0 OR bit_and(ga, 1040) > 0
| search NOT SourceImage IN ("*\\MsMpEng.exe", "*\\wmiprvse.exe", "*\\taskmgr.exe", "*\\lsass.exe")
| stats count, min(_time) AS firstTime, max(_time) AS lastTime,
        values(GrantedAccess) AS granted, values(CallTrace) AS call_trace
        by host, SourceImage, SourceProcessId, TargetImage, User
| eval incident_name = "Accès à la mémoire de LSASS"
| eval incident_severity = "Critical"
| eval rule_tags = "attack.credential_access,attack.t1003,attack.t1003.001"
| convert ctime(firstTime) ctime(lastTime)
```

Fiche de règle :

- Comportement visé : un processus ouvre un handle sur lsass.exe avec un droit de lecture mémoire.
- Niveau STP : **5K**. L'observable est l'ouverture du handle elle-même, invariante quelle que soit l'implémentation (mimikatz, comsvcs.dll, procdump, Task Manager, code maison), et Sysmon EventID 10 s'appuie sur un callback noyau.
- L'ajustement qui fait gagner des points : filtrer sur une **liste de valeurs** de GrantedAccess ferait retomber la règle au niveau 2, parce que l'attaquant peut demander un masque différent. Le test binaire `bit_and` sur `PROCESS_VM_READ` (0x0010) rend la règle insensible à ce contournement. C'est exactement l'exercice demandé : évaluer, puis améliorer le score.
- Faux positifs attendus : antivirus, outils de supervision, Task Manager lancé par un administrateur, agents de sauvegarde. D'où la liste d'exclusion, à documenter et non à élargir.
- Contournement résiduel : désactiver Sysmon, utiliser un driver signé, ou lire le dump depuis une copie shadow. À inscrire au registre des risques résiduels.
- Réponse prévue : isolement du poste, rotation des secrets des comptes présents en mémoire, recherche de mouvement latéral.

### Règle Windows secondaire : bureautique qui lance un interpréteur (T1566.001 vers T1059.001)

```
index=superinfra sourcetype=os_windows EventCode=1
  ParentImage IN ("*\\winword.exe", "*\\excel.exe", "*\\powerpnt.exe", "*\\outlook.exe")
  Image IN ("*\\powershell.exe", "*\\pwsh.exe", "*\\cmd.exe", "*\\wscript.exe", "*\\mshta.exe", "*\\rundll32.exe")
| stats count, values(CommandLine) AS cmd, min(_time) AS firstTime
        by host, User, ParentImage, Image
| eval incident_name = "Interpréteur lancé par une application bureautique"
| eval rule_tags = "attack.execution,attack.t1059.001,attack.initial_access,attack.t1566.001"
```

Niveau STP honnête : **3U**, pas 5. La filiation parent-enfant est contournable (lancement via COM, WMI, tâche planifiée intermédiaire, process hollowing). Dis-le toi-même à l'oral avant qu'on te le demande, et propose l'amélioration : compléter par l'EventID 7 sur le chargement de `clr.dll` ou `amsi.dll` dans un processus Office, ou par les journaux PowerShell Script Block (EventID 4104), qui captent la charge quel que soit le parent.

### Règle Linux : fichier caché créé dans /tmp (T1564.001)

```
index=superinfra sourcetype=os_linux type=PATH
| rex field=_raw "name=\"(?<file_path>[^\"]+)\""
| where match(file_path, "^/tmp/\.[^/]+$")
| rex field=_raw "auid=(?<auid>\d+)"
| stats count, values(file_path) AS files, min(_time) AS firstTime by host, auid
| eval incident_name = "Fichier caché créé dans /tmp"
| eval rule_tags = "attack.defense_evasion,attack.t1564.001"
```

Niveau STP : **2K**. Le nom de fichier est un observable fragile (l'attaquant peut écrire ailleurs ou sans point), même si la source est un appel système capté par le noyau. Assume-le, c'est une règle de contexte, pas une règle de vérité.

### Règle Linux à préférer : capture réseau (T1040)

La version naïve cherche le nom `tcpdump`, donc niveau 3 ou 4. La version forte cherche la **création d'une socket AF\_PACKET**, obligatoire pour toute capture en mode promiscuité, quel que soit l'outil. Côté auditd :

```
-a always,exit -F arch=b64 -S socket -F a0=17 -k t1040_afpacket
```

Côté Splunk :

```
index=superinfra sourcetype=os_linux type=SYSCALL key="t1040_afpacket"
| rex field=_raw "comm=\"(?<process_name>[^\"]+)\""
| rex field=_raw "exe=\"(?<process_path>[^\"]+)\""
| stats count, values(process_path) AS paths, min(_time) AS firstTime by host, process_name, auid
| eval incident_name = "Capture réseau (socket AF_PACKET)"
| eval rule_tags = "attack.discovery,attack.credential_access,attack.t1040"
```

`a0=17` est la valeur de `AF_PACKET`, le premier argument de l'appel `socket()`. Un attaquant qui renomme son binaire, qui compile son propre sniffer ou qui utilise `tshark` est quand même vu. Niveau **5K**. C'est la règle à présenter en premier à l'oral : elle prouve que tu as compris la méthode, pas seulement la syntaxe.

### Bonus tstats

Une fois le CIM en place, la même logique en accéléré :

```
| tstats summariesonly=true allow_old_summaries=true count,
         min(_time) AS firstTime, max(_time) AS lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("winword.exe","excel.exe","outlook.exe")
        AND Processes.process_name IN ("powershell.exe","pwsh.exe","cmd.exe")
  by Processes.dest, Processes.user, Processes.parent_process_name, Processes.process_name, Processes.process
| `drop_dm_object_name(Processes)`
| eval incident_name = "Interpréteur lancé par une application bureautique"
```

`summariesonly=true` ne lit que les résumés accélérés : très rapide, mais renvoie zéro tant que l'accélération du data model n'est pas activée et terminée. Mets-la à `false` pour tester, puis à `true` pour la démo.

### Bonus Sigma

```
title: Acces memoire LSASS
id: 7a1c2b40-0000-4000-8000-ensibs000001
status: experimental
description: Un processus ouvre un handle en lecture memoire sur lsass.exe
references:
  - https://attack.mitre.org/techniques/T1003/001/
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  filter:
    SourceImage|endswith:
      - '\MsMpEng.exe'
      - '\wmiprvse.exe'
  condition: selection and not filter
falsepositives:
  - Antivirus et outils de supervision
level: high
tags:
  - attack.credential_access
  - attack.t1003.001
```

Convertis-la sur sigconverter.io en backend `splunk`, puis explique les ajustements nécessaires : la sortie ne connaît ni ton index ni ton sourcetype, elle ne sait pas que `EventCode=10` est requis, elle ne fait aucune agrégation, et elle garde la liste figée de GrantedAccess là où ta version utilise `bit_and`. Autrement dit : Sigma donne la logique, pas la performance ni la robustesse.

## Q8 et Q9 : stimuli et dashboard

### Atomic Red Team (Q8)

Sur winserver2022-2, en PowerShell administrateur :

```
Install-Module -Name invoke-atomicredteam -Scope CurrentUser -Force
Import-Module invoke-atomicredteam

Invoke-AtomicTest T1003.001 -ShowDetailsBrief
Invoke-AtomicTest T1003.001 -TestNumbers 1 -CheckPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 1
Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup
```

Le `-Cleanup` fait partie de la démonstration : un purple teamer rend la machine dans l'état où il l'a trouvée. À montrer à l'intervenant.

La liste des tests à préparer, un par règle :

| Technique | Test | Règle qui doit se déclencher |
| --- | --- | --- |
| T1003.001 | Dump de la mémoire LSASS | Règle LSASS, Sysmon 10 |
| T1059.001 | PowerShell encodé ou téléchargement en mémoire | Règle interpréteur, Sysmon 1 |
| T1053.005 | Création d'une tâche planifiée | Sysmon 1 et registre TaskCache |
| T1016 et T1049 | Découverte réseau | Sysmon 1 |

Pour simuler le comportement « bureautique lance PowerShell », aucun atomic ne le fait directement et proprement. Le plus simple est de le forger à la main, ce que l'énoncé autorise explicitement :

```
$w = New-Object -ComObject Word.Application
$w.Visible = $true
$w.Documents.Add() | Out-Null
# puis, depuis une macro ou directement :
Start-Process -FilePath powershell.exe -ArgumentList "-NoProfile -Command Get-Process"
```

Plus direct encore, et suffisant pour la démo : lancer Word, puis depuis l'éditeur VBA un `Shell("powershell.exe -NoProfile -Command whoami")`. Le parent devient réellement `winword.exe`.

Côté Linux, Atomic Red Team n'a pas de lanceur : on exécute les commandes des atomics à la main.

```
touch /tmp/.cyclope-persist
sudo tcpdump -i any -c 10 -w /tmp/.capture.pcap
ssh lade@192.168.2.10            # depuis winserver2022-2
cat /etc/shadow > /dev/null
sudo useradd -m operateur_test
```

**Si une règle ne se déclenche pas**, l'énoncé demande d'analyser l'échec. La chaîne de diagnostic, dans cet ordre : l'événement existe-t-il sur la machine (`Get-WinEvent`, `ausearch`), est-il arrivé sur le collecteur (`tail /syslog/...`), est-il indexé dans Splunk (`index=superinfra host=...`), les champs sont-ils extraits (le bon sourcetype, le bon parsing), la requête est-elle correcte. Savoir dérouler ces cinq étapes rapporte plus de points que la règle elle-même.

### Dashboard SSH (Q9)

La requête centrale, à préparer dès maintenant :

```
index=superinfra sourcetype=os_linux host="DEBIAN-13-CLI-2" sshd Accepted
| rex field=_raw "Accepted (?<auth_method>\S+) for (?<user>\S+) from (?<src_ip>\S+) port (?<src_port>\d+)"
| eval origine = case(
      src_ip == "192.168.2.30", "Poste Windows - ANORMAL",
      cidrmatch("192.168.2.0/24", src_ip), "Réseau interne",
      true(), "Externe")
| eval incident_name = "Session SSH ouverte depuis le poste Windows"
| table _time, user, src_ip, src_port, auth_method, origine
| sort - _time
```

`cidrmatch` est la bonne façon de classer une IP, pas un `like` sur une chaîne. Le cas à mettre en valeur est `192.168.2.30`, le serveur Windows : un serveur bureautique n'a aucune raison d'ouvrir une session SSH vers un serveur Linux, c'est le mouvement latéral décrit dans le rapport (T1021.004).

Dashboard en Simple XML, à coller dans Splunk via Dashboards puis Create New Dashboard puis Source :

```
<dashboard theme="dark">
  <label>Supervision SSH - DEBIAN-13-CLI-2</label>
  <row>
    <panel>
      <title>Sessions SSH acceptées depuis le poste Windows</title>
      <single>
        <search>
          <query>index=superinfra sourcetype=os_linux host="DEBIAN-13-CLI-2" sshd Accepted "192.168.2.30" | stats count</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
        <option name="rangeColors">["0x53a051","0xdc4e41"]</option>
        <option name="rangeValues">[0]</option>
        <option name="useColors">1</option>
      </single>
    </panel>
    <panel>
      <title>Échecs d'authentification</title>
      <single>
        <search>
          <query>index=superinfra sourcetype=os_linux host="DEBIAN-13-CLI-2" sshd "Failed password" | stats count</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
      </single>
    </panel>
  </row>
  <row>
    <panel>
      <title>Connexions SSH dans le temps, par origine</title>
      <chart>
        <search>
          <query>index=superinfra sourcetype=os_linux host="DEBIAN-13-CLI-2" sshd Accepted | rex field=_raw "from (?&lt;src_ip&gt;\S+) port" | timechart span=10m count by src_ip</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
        <option name="charting.chart">column</option>
        <option name="charting.chart.stackMode">stacked</option>
      </chart>
    </panel>
  </row>
  <row>
    <panel>
      <title>Détail des sessions</title>
      <table>
        <search>
          <query>index=superinfra sourcetype=os_linux host="DEBIAN-13-CLI-2" sshd Accepted | rex field=_raw "Accepted (?&lt;auth_method&gt;\S+) for (?&lt;user&gt;\S+) from (?&lt;src_ip&gt;\S+) port (?&lt;src_port&gt;\d+)" | eval origine=case(src_ip=="192.168.2.30","Poste Windows - ANORMAL",cidrmatch("192.168.2.0/24",src_ip),"Réseau interne",true(),"Externe") | table _time user src_ip src_port auth_method origine | sort - _time</query>
          <earliest>-24h</earliest>
          <latest>now</latest>
        </search>
      </table>
    </panel>
  </row>
</dashboard>
```

Attention au piège : dans du XML, les chevrons des groupes nommés `(?<nom>...)` doivent être échappés en `&lt;` et `&gt;`. C'est la raison n° 1 des dashboards qui refusent de s'enregistrer.

## Q10 : OT, Modbus 0x5A et Suricata

C’est la question la plus préparable de tout le TP : le code tient en 30 lignes et la règle en une seule. Si tu arrives en séance avec les deux écrits, tu gagnes une heure.

### Comprendre la trame avant de coder

Une trame Modbus/TCP, c’est un en-tête MBAP de 7 octets suivi du PDU :

| Octets | Champ | Valeur |
| --- | --- | --- |
| 0 et 1 | Transaction ID | quelconque |
| 2 et 3 | Protocol ID | toujours 0x0000 pour Modbus |
| 4 et 5 | Length | nombre d’octets qui suivent |
| 6 | Unit ID | 1 pour l’automate du TP |
| 7 | Function Code | 0x03 lecture, 0x06 écriture, **0x5A pour UMAS** |

Le code fonction est donc **toujours à l’octet 7** du payload TCP. C’est tout ce dont la règle Suricata a besoin, et c’est la phrase à dire à l’oral.

### Client Modbus sur DEBIAN-13-CLI-2

```python
#!/usr/bin/env python3
"""Client Modbus/TCP : trafic legitime puis trame UMAS 0x5A."""
import socket, struct, sys, time

PLC, PORT, UNIT = "192.168.2.50", 502, 1

def trame(tid, pdu):
    """MBAP + PDU : tid, protocol id 0, length, unit id."""
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, UNIT) + pdu

def envoyer(sock, tid, pdu, libelle):
    sock.sendall(trame(tid, pdu))
    try:
        rep = sock.recv(512)
        print(f"[{tid}] {libelle} -> {rep.hex()}")
        if len(rep) > 7 and rep[7] & 0x80:
            print(f"      exception Modbus code {rep[8]}")
    except socket.timeout:
        print(f"[{tid}] {libelle} -> pas de reponse")

s = socket.create_connection((PLC, PORT), timeout=5)

# --- Phase 1 : trafic legitime ---
envoyer(s, 1, struct.pack(">BHH", 3, 0, 2),      "FC3 lecture consigne et mode")
envoyer(s, 2, struct.pack(">BHH", 4, 0, 3),      "FC4 lecture temperature, niveau, cycles")
envoyer(s, 3, struct.pack(">BHH", 1, 0, 3),      "FC1 lecture pompe, vanne, chauffage")
envoyer(s, 4, struct.pack(">BHH", 2, 0, 2),      "FC2 lecture alarmes")
envoyer(s, 5, struct.pack(">BHH", 6, 0, 650),    "FC6 consigne a 65.0 C")
envoyer(s, 6, struct.pack(">BHH", 5, 0, 0xFF00), "FC5 demarrage pompe")

time.sleep(2)

# --- Phase 2 : la trame qui ne devrait jamais exister ---
envoyer(s, 7, struct.pack(">BB", 0x5A, 0x02), "FC 0x5A UMAS")

s.close()
```

L’automate répondra par une exception « illegal function » (code 1). C’est normal et l’énoncé le dit : seule compte la présence de la requête sur le réseau. Garde l’affichage de l’exception, ça montre que tu as compris le protocole.

Variante pymodbus si tu préfères, pour la phase 1 uniquement : `pip install pymodbus`, puis `ModbusTcpClient("192.168.2.50")` avec `read_holding_registers(0, 2, slave=1)` et `write_register(0, 650, slave=1)`. Mais pour la phase 2, pymodbus ne sait pas envoyer un code fonction inconnu : il faut la socket brute. Dis-le, c’est un bon point.

### Identifier l’interface de capture sur la sonde

```
ip -br link                                  # l'interface sans adresse IP
sudo ip link set <iface> up promisc on
sudo tcpdump -i <iface> -nn tcp port 502 -c 20
```

Si tcpdump ne voit rien, inutile d’aller plus loin : c’est le port miroir ou l’état de l’interface qu’il faut régler d’abord.

### Règle Suricata

Dans `/etc/suricata/rules/local.rules` :

```
alert tcp any any -> 192.168.2.50 502 (msg:"OT UMAS - code fonction 0x5A sur Modbus/TCP"; \
  flow:to_server,established; dsize:>7; \
  content:"|00 00|"; offset:2; depth:2; \
  content:"|5A|"; offset:7; depth:1; \
  classtype:attempted-admin; \
  metadata:attack_target ICS; \
  reference:url,attack.mitre.org/techniques/T0858/; \
  sid:9000001; rev:1;)
```

Pourquoi elle ne se déclenche pas sur le trafic légitime : le premier `content` vérifie que le Protocol ID vaut bien 0x0000, donc qu’on est face à du Modbus, et le second exige exactement l’octet 0x5A **à la position 7**, c’est-à-dire au champ code fonction. Un 0x5A qui apparaîtrait ailleurs, dans une valeur de registre par exemple, ne déclenche rien. `flow:to_server` élimine les réponses de l’automate.

Limite à connaître et à énoncer toi-même : si plusieurs PDU Modbus sont enchaînés dans un même segment TCP, seul le premier est à l’offset 7. Suricata dispose aussi d’un analyseur Modbus applicatif, mais 0x5A n’étant pas un code fonction Modbus valide, l’analyseur le traite comme une trame malformée plutôt que de l’exposer : la détection par contenu est le choix fiable ici.

### Configuration et validation

```
sudo nano /etc/suricata/suricata.yaml      # af-packet: interface: <iface_capture>
sudo suricata -T -c /etc/suricata/suricata.yaml -v   # test de configuration
sudo systemctl restart suricata
sudo tail -f /var/log/suricata/fast.log
sudo jq -r 'select(.event_type=="alert") | "\(.timestamp) \(.alert.signature)"' /var/log/suricata/eve.json
```

Dans `suricata.yaml`, vérifie que `community-id: true` est activé sous `eve-log` : ça facilite beaucoup la corrélation dans Splunk. Et rappelle-toi l’avertissement de l’énoncé : ne touche jamais à `/var/lib/suricata/rules/suricata.rules`, `suricata-update` le réécrit entièrement.

### Remontée vers Splunk

syslog-ng sur la sonde :

```
source s_eve {
    file("/var/log/suricata/eve.json"
         program-override("suricata")
         flags(no-parse));
};

destination d_collecteur {
    syslog("192.168.2.20" transport("tcp") port(601));
};

log { source(s_eve); destination(d_collecteur); };
```

Sur le collecteur, ajoute une destination dédiée qui préserve le JSON brut, comme pour Windows :

```
filter f_suricata { program("suricata"); };

destination d_suricata {
    file("/syslog/${HOST}/eve.log" create-dirs(yes) template("${MSG}\n"));
};

log { source(s_net_601); filter(f_suricata); destination(d_suricata); flags(final); };
```

Puis dans `inputs.conf` du UF :

```
[monitor:///syslog/suricata-2/eve.log]
disabled = false
sourcetype = suricata_eve
index = nids
host_segment = 2
```

Et l’app Splunk minimale à créer, `/opt/splunk/etc/apps/TA_suricata_ensibs/local/props.conf` :

```
[suricata_eve]
KV_MODE = json
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
TIME_PREFIX = \"timestamp\":\"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%z
MAX_TIMESTAMP_LOOKAHEAD = 32
TRUNCATE = 0
category = Network & Security
description = Suricata EVE JSON - TP ENSIBS
```

Va avec un `app.conf` de trois lignes dans `default/` et c’est une app valide. C’est tout ce que l’énoncé demande.

### Dashboard OT

```
index=nids sourcetype=suricata_eve event_type=alert "alert.signature_id"=9000001
| table _time, src_ip, dest_ip, dest_port, alert.signature, flow_id
| sort - _time
```

Et le panneau qui prouve l’absence de faux positifs, celui que l’intervenant veut voir :

```
index=nids sourcetype=suricata_eve event_type=alert
| stats count by alert.signature_id, alert.signature
```

Une seule ligne attendue, la tienne. Mets les deux panneaux côte à côte avec le trafic Modbus légitime compté depuis `event_type=flow` : la démonstration devient « 1 alerte sur N échanges légitimes », ce qui est exactement l’argument demandé.

## Les questions bis : réponses à préparer

Elles ne demandent aucune manipulation, seulement de la compréhension, et elles sont évaluées à l’oral. Ce sont les points les moins chers du TP. Apprends ces quatre réponses.

### Q2 bis : pourquoi un collecteur intermédiaire, et pourquoi une sonde

Le collecteur apporte cinq choses :

1. **Indépendance vis-à-vis du SIEM.** Les machines parlent syslog, pas « Splunk ». Changer de SIEM demain ne touche à aucun agent sur le parc.
2. **Un seul flux à autoriser** entre les zones réseau, au lieu d’une règle de pare-feu par machine. En environnement cloisonné, industriel ou naval, c’est décisif.
3. **Une copie locale durable des journaux**, indépendante de la rétention du SIEM, pour le forensique et le threat hunting. Si le SIEM est indisponible ou si l’index est purgé, la preuve existe toujours.
4. **Un tampon.** Si Splunk tombe, le collecteur continue de recevoir ; les logs ne sont pas perdus mais différés.
5. **Un point de maîtrise du coût** : filtrage et agrégation avant ingestion, puisque Splunk se facture au volume ingéré.

La sonde Suricata apporte autre chose, de nature différente : une **source de télémétrie que l’attaquant ne contrôle pas**. Sysmon et auditd tournent sur la machine compromise, donc l’attaquant qui obtient les privilèges peut les arrêter, modifier leur configuration ou effacer leurs journaux (T1562.001, T1070). La sonde est hors de sa portée : elle lit une copie du trafic sur un port miroir, sans adresse IP sur l’interface de capture, donc elle n’est même pas joignable.

Argumentaire lié à APT-H2G2 : l’acteur s’appuie sur des outils déjà présents et mise sur les lacunes de supervision. Surtout, son action finale vise l’automate, qui **par conception ne journalise pas les codes fonctions reçus**. Sans sonde, cette étape de la killchain est structurellement invisible : aucun capteur hôte ne peut la voir. C’est la phrase qui fait mouche.

### Q3 bis : visibilité ou détection

Réponse nette : Sysmon et auditd contribuent à la **visibilité**, pas à la détection. Ce sont des capteurs : ils transforment une action sur le système en événement observable, et s’arrêtent là.

La détection, dans l’architecture que tu as construite, a lieu **dans Splunk**, au niveau de la savedsearch. C’est là que s’exprime un jugement : ce comportement est anormal, et voici le seuil, la corrélation et le contexte qui le disent.

La nuance à ajouter pour montrer que tu ne récites pas : un HIDS ou un NIDS, eux, détectent localement, puisqu’ils comparent à des règles embarquées. Suricata détecte sur la sonde ; Sysmon ne détecte pas sur l’hôte. Et la preuve par l’exemple dans ta propre configuration : ta règle auditd journalise **toutes** les écritures dans /tmp, et c’est la requête SPL qui isole les fichiers cachés. Le capteur voit, le SIEM décide.

Corollaire à énoncer : sans visibilité, aucune détection n’est possible ; avec de la visibilité et sans règle, on paie le stockage sans rien détecter. C’est exactement la distinction « détecté / seulement visible / non couvert » de la conclusion du TP.

### Q5 bis : pourquoi respecter une RFC

Sans norme commune, le collecteur doit être capable de deviner le format de chaque émetteur. Concrètement, si NXLog, syslog-ng et Suricata utilisaient chacun leur propre format :

- **Sur le collecteur** : `${HOST}` et `${PROGRAM}` ne seraient plus renseignés de manière fiable, donc le classement par machine émetteur tomberait — tout arriverait dans un dossier unique, ou sous le nom du collecteur.
- **Les horodatages** divergeraient (fuseaux, précision, format), rendant impossible toute corrélation entre une alerte Suricata et un événement Sysmon à la même seconde. Une corrélation multi-sources suppose une échelle de temps commune.
- **Dans Splunk** : il faudrait un parseur par couple émetteur-version, au lieu d’un par type de log. Chaque mise à jour d’agent casserait le parsing, et le coût de maintenance exploserait.
- **La RFC 5424 apporte en plus** : un horodatage ISO 8601 avec fuseau et précision sub-seconde, des champs HOSTNAME, APP-NAME, PROCID et MSGID explicites, et les STRUCTURED-DATA qui permettent de transporter des clés-valeurs sans bricoler le champ message. La RFC 3164 n’avait ni année dans l’horodatage, ni fuseau, ni structure.

La formule à retenir : une RFC n’est pas une contrainte administrative, c’est ce qui rend le parsing **générique au lieu d’être spécifique**, donc industrialisable.

### Q6 bis : pourquoi le JSON

En JSON, chaque événement arrive déjà découpé en couples clé-valeur. Splunk n’a qu’à déclarer `KV_MODE = json` ou `INDEXED_EXTRACTIONS = json` et tous les champs deviennent interrogeables, y compris ceux qu’on n’avait pas anticipés.

En texte brut, il aurait fallu :

- écrire une expression régulière d’extraction par champ et par type d’événement, soit des dizaines de regex pour Sysmon seul, puisque le format du message diffère pour chaque Event ID ;
- gérer le découpage des événements multi-lignes : un message Sysmon contient des `\r\n`, donc sans structure Splunk coupe un événement en vingt ;
- maintenir ces regex à chaque nouvelle version de Sysmon ;
- accepter de perdre silencieusement les champs non prévus — un champ qu’aucune regex ne capture n’existe pas dans Splunk.

Le coût à mentionner pour être honnête : le JSON est plus verbeux que le texte brut, il augmente le volume ingéré et donc la facture. Le bon arbitrage est de choisir les canaux et les Event ID remontés, pas de renoncer à la structure.

## Checklist et pièges connus

### À faire avant la séance

- [x] Choisir un nom d’équipe avec le binôme (demandé explicitement)
- [ ] Dessiner le schéma de la Q2, avec agents, ports, RFC et adresses IP
- [ ] Écrire les cinq fichiers de configuration : sysmonconfig.xml, custom.rules, nxlog.conf, syslog-ng client, syslog-ng serveur
- [ ] Écrire inputs.conf, outputs.conf, props.conf, transforms.conf, fields.conf
- [ ] Écrire le client Modbus Python et la règle Suricata
- [ ] Préparer les deux requêtes SPL et le XML du dashboard SSH
- [ ] Ouvrir une fois MITRE Attack Flow Builder pour savoir où sont les boutons, et réviser l’ordre des tactiques ATT&CK
- [ ] Ouvrir une fois Summiting the Pyramid et savoir réciter les cinq niveaux et les trois profondeurs A, U, K
- [ ] Préparer un dépôt ou un dossier partagé avec le binôme pour y coller les configs au fur et à mesure
- [ ] Ouvrir un journal de bord : heure, action, résultat, capture. Le rapport se rédige à partir de là, et le rédiger après coup de mémoire coûte trois fois plus cher

### Répartition suggérée dans le binôme

La chaîne est séquentielle, donc travailler à deux sur la même machine fait perdre du temps. Une répartition qui marche : l’un prend le périmètre Windows (Sysmon, NXLog, auditpol, Atomic Red Team), l’autre le périmètre Linux et le collecteur (auditd, syslog-ng, UF). Les deux se retrouvent sur Splunk à partir de la Q6, qui est le point de convergence. Celui qui finit en premier prend la Q10, qui est indépendante du reste.

Mais attention : vous êtes évalués tous les deux à l’oral, sur toutes les questions. Celui qui n’a pas fait la partie doit quand même savoir l’expliquer. Prévoyez cinq minutes de débriefing croisé avant d’appeler l’intervenant.

### Les pièges qui coûtent une heure

| Symptôme | Cause probable |
| --- | --- |
| Rien n’arrive sur le collecteur | `to_syslog_ietf()` oublié, ou `OutputType Syslog_TLS` absent côté NXLog : framing incompatible avec la source `syslog()` |
| Les événements Sysmon sont coupés en morceaux | pas d’octet counting, ou `SHOULD_LINEMERGE` mal réglé dans Splunk |
| audit.log arrive vide ou mal découpé | `flags(no-parse)` manquant sur la source fichier syslog-ng |
| Tout arrive sous le nom du collecteur | `host_segment` absent dans inputs.conf, ou `keep-hostname(yes)` absent côté syslog-ng |
| Le UF ne lit aucun fichier | droits : `splunkfwd` ne peut pas lire /syslog ; teste avec `sudo -u splunkfwd cat` |
| ENSIBS n’apparaît nulle part | props/transforms déposés sur le collecteur au lieu de Splunk, ou `fields.conf` oublié, ou événements antérieurs au redémarrage |
| tstats renvoie zéro | `summariesonly=true` alors que l’accélération du data model n’est pas activée |
| Le dashboard refuse de s’enregistrer | chevrons de `(?<nom>...)` non échappés dans le XML |
| Corrélation incohérente entre sources | décalage d’horloge : `timedatectl` et `w32tm /query /status` |
| Suricata ne voit rien | mauvaise interface dans suricata.yaml, ou interface de capture non `up promisc on` |
| La règle Suricata ne se charge pas | ajoutée dans `/var/lib/suricata/rules/suricata.rules` au lieu de `/etc/suricata/rules/local.rules` |

### Réflexe à garder tout du long

Après chaque modification de configuration : redémarrer le service, puis vérifier au niveau immédiatement supérieur avant d’aller plus loin. Ne jamais enchaîner trois configurations sans valider la première. L’énoncé prévient même que syslog-ng et NXLog sont capricieux et qu’il faut, dans le doute, redémarrer le client **et** le serveur.
