# Q8 (4 pts) : stimuli (Atomic Red Team)

> Accès, règle d'or et pièges communs : voir [README](README.md).

Lancer **devant le prof**, puis montrer l'alerte dans Splunk.

## Windows (PowerShell admin)
```powershell
Import-Module invoke-atomicredteam      # ou Install-Module -Name invoke-atomicredteam -Scope CurrentUser -Force
Invoke-AtomicTest T1003.001 -ShowDetailsBrief
Invoke-AtomicTest T1003.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 1
Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup     # on remet la machine propre
```
Office → PowerShell (à la main) : ouvrir Word → Alt+F11 → module VBA :
`Sub t(): Shell "powershell.exe -NoProfile -Command whoami": End Sub` → F5.

## Linux (DEBIAN-13-CLI-2)
```bash
touch /tmp/.h2g2                              # marqueur du rapport
sudo tcpdump -i any -c 10 -w /tmp/x.pcap      # capture réseau
cp /usr/bin/tcpdump /tmp/sniff && sudo /tmp/sniff -i any -c 5   # binaire renommé : toujours détecté (5K)
```
SSH depuis le Windows : `ssh lade@192.168.2.10` (dans un PowerShell de winserver2022-2).

## Tableau à remplir (pour l'oral et le rapport)
| Stimulus | Règle attendue | Déclenchée ? | Si non : pourquoi |
| --- | --- | --- | --- |
| T1003.001 test 1 | LSASS | | |
| Word → PowerShell | Office → interpréteur | | |
| `touch /tmp/.h2g2` | Fichier caché | | |
| tcpdump / binaire renommé | AF_PACKET | | |
| SSH depuis .30 | SSH latéral | | |

## Si une règle ne sonne pas : diagnostic en 5 étapes
1. L'événement existe sur la machine ? (`Get-WinEvent`, `ausearch -k ...`)
2. Il est arrivé sur le collecteur ? (`tail /syslog/<hôte>/...`)
3. Il est dans Splunk ? (`index=superinfra host=...`)
4. Les champs sont extraits ? (bon sourcetype, parsing)
5. La requête est juste ? (fenêtre de temps, nom de champ `EventID` vs `EventCode`)

*Expliquer un échec avec cette méthode rapporte autant que la réussite.*
