# Q5 (6 pts) : Universal Forwarder → Splunk

> Accès, règle d'or et pièges communs : voir [README](README.md).

## À faire
1. **Splunk Web** (`:8001`) : Settings → Indexes → New → créer `superinfra` **et** `nids`.
2. Settings → Forwarding and receiving → Configure receiving → New → port `9997`.
3. Sur ubuntu-2 : copier `splunk/forwarder/inputs.conf` et `outputs.conf` dans
   `/opt/splunkforwarder/etc/system/local/`.

```bash
sudo chmod -R o+rX /syslog          # splunkfwd doit pouvoir lire
sudo -u splunkfwd cat /syslog/winserver2022-2/windows.log | head -2   # test de lecture
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk restart
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk list forward-server -auth admin:Ensibs-UF-2026
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk list monitor -auth admin:Ensibs-UF-2026
```

## Preuve à montrer (Splunk)
```
index=superinfra OR index=nids | stats count by index, host, sourcetype
```
Attendu : `winserver2022-2 / os_windows`, `DEBIAN-13-CLI-2 / os_linux`, `ubuntu-2 / os_linux`
(et `suricata-2 / suricata_eve` après la Q10).

## Ce qu'on dit au prof
- `inputs.conf` = **quoi lire** (un `monitor` par dossier machine, avec index + sourcetype).
- `host_segment = 2` = le nom de la machine est pris dans le chemin `/syslog/<machine>/`,
  sinon tout arrive sous le nom du collecteur.
- `outputs.conf` = **où envoyer** (`192.168.2.90:9997`). `useACK = true` = le UF garde les données
  tant que Splunk n'a pas confirmé → pas de perte.
- Deux index : `superinfra` (systèmes) et `nids` (réseau) → droits et rétention séparés.
- Le UF **ne parse rien**, il transporte.

## Q5 bis — Pourquoi respecter une RFC (5424) ?
Si chaque agent avait son format :
- le collecteur ne saurait plus lire **l'hôte et le programme** → plus de classement par machine ;
- les **horodatages** différeraient (fuseau, précision) → impossible de corréler Windows/Linux/Suricata ;
- dans Splunk, **un parseur par agent et par version** → maintenance énorme, casse à chaque mise à jour.
RFC 5424 = date ISO avec fuseau, champs HOSTNAME/APP-NAME/PROCID clairs, données structurées.
*Une RFC rend le parsing **générique** au lieu de spécifique.*
