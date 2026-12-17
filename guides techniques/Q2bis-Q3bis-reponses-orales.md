# Q2 bis et Q3 bis : réponses orales

> Accès, règle d'or et pièges communs : voir [README](README.md).

## Q2 bis — Pourquoi un collecteur ? Pourquoi une sonde ?
**Collecteur :**
1. Les machines parlent **syslog**, pas « Splunk » → on peut changer de SIEM sans toucher aux postes.
2. **Un seul flux** à ouvrir vers le SIEM (pare-feu simple).
3. **Copie locale** des logs (forensique) même si Splunk perd des données.
4. **Tampon** : si Splunk tombe, rien n'est perdu.
5. **Filtrer avant d'ingérer** → Splunk est facturé au volume.

**Sonde Suricata :** une source que **l'attaquant ne contrôle pas**. Sysmon/auditd tournent sur
la machine compromise (on peut les couper). La sonde lit une copie du trafic, sans IP.
**Lien APT-H2G2 :** il utilise des outils natifs et vise l'**automate**, qui ne journalise rien :
sans sonde, l'étape finale (0x5A) est **invisible**. Le rapport dit même que des victimes avaient
des sondes mais **sans règle adaptée** → d'où notre règle 0x5A.

## Q3 bis — Visibilité ou détection ?
- Sysmon et auditd = **visibilité** : ce sont des capteurs, ils produisent des événements, ils ne jugent pas.
- La **détection** a lieu **dans Splunk** (les recherches planifiées / alertes).
- Preuve dans notre config : auditd journalise **toutes** les écritures dans /tmp, c'est **Splunk**
  qui isole `.h2g2`. *Le capteur voit, le SIEM décide.*
- Nuance : Suricata, lui, détecte localement (il a des règles).
- Volumétrie : mesure 10 min puis `taille × 6 × 24 × 365`. Critères : coût de licence Splunk
  (au Go ingéré), disque + durée de rétention, bande passante, vitesse des recherches,
  et surtout **ratio signal/bruit** (un log qu'aucune règle n'utilise coûte sans rapporter).
