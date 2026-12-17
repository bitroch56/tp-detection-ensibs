# Q10 (5 pts) : OT, Modbus 0x5A, Suricata

> Accès, règle d'or et pièges communs : voir [README](README.md).

## 1. Vérifier que la sonde voit le trafic (suricata-2)
```bash
ip -br link                                   # l'interface SANS IP = capture
sudo ip link set <iface> up promisc on
sudo tcpdump -i <iface> -nn tcp port 502 -c 20
```
(Lancer le client Modbus en parallèle pour voir passer les paquets.)

## 2. Règle + config Suricata
- Copier `ot/suricata/local.rules` → `/etc/suricata/rules/local.rules` (**jamais** dans `/var/lib/suricata/rules/suricata.rules`).
  Le fichier contient la règle 0x5A `[SOCLE]` (`sid 9000001`) et des règles `[ETENDU]` (`sid 9000010` à `9000040` : client non autorisé, scans, diagnostics, commandes UMAS nommées) ; aucune ne sonne sur le trafic légitime du client depuis .10.
- `/etc/suricata/suricata.yaml` : `af-packet: - interface: <iface>`, `HOME_NET: "[192.168.2.0/24]"`,
  dans eve-log garder `alert` + `flow` (+ `modbus` si activé).
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl restart suricata
```

## 3. Rejouer le scénario (DEBIAN-13-CLI-2)
```bash
python3 modbus_client.py          # trafic légitime FC1-6, puis trame 0x5A
```
L'automate répond « fonction illégale » : **normal**.
```bash
sudo tail /var/log/suricata/fast.log       # sur la sonde : 1 alerte sid 9000001
```

## 4. Remontée vers Splunk (bonus)
- suricata-2 : `linux/syslog-ng/sonde-suricata.conf` → `/etc/syslog-ng/syslog-ng.conf`, restart.
- Collecteur : déjà prévu (`/syslog/suricata-2/eve.log`) ; UF : déjà dans `inputs.conf` (index `nids`).
- splunk-2 : copier `splunk/apps/TA_suricata_ensibs/` dans `/opt/splunk/etc/apps/`, restart.
- Dashboard : `splunk/dashboards/detection-ot-modbus.xml`.

## Preuve à montrer
1 alerte 0x5A (`sid 9000001`), **0 alerte** sur le trafic légitime (aucune autre signature dans le tableau) :
```
index=nids sourcetype=suricata_eve event_type=alert | stats count by alert.signature_id, alert.signature
```

## Ce qu'on dit au prof
- Trame Modbus/TCP = en-tête MBAP de 7 octets, **le code fonction est à l'octet 7**.
- La règle vérifie `00 00` aux octets 2-3 (= c'est du Modbus) **et** `5A` à l'octet 7 (= code fonction).
  Un `0x5A` ailleurs (valeur de registre) ne déclenche rien ; `flow:to_server` ignore les réponses.
- Le client utilise une **socket brute** car pymodbus ne sait pas envoyer un code fonction inconnu.
- Limite : plusieurs requêtes Modbus dans un même paquet TCP → seule la 1ʳᵉ est à l'offset 7.
- Les automates **ne journalisent pas** les codes fonction reçus → seule la sonde réseau peut le voir.
