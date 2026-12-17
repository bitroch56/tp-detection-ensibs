# Conclusion du TP : état réel de la détection

> Accès, règle d'or et pièges communs : voir [README](README.md).

À présenter (et à mettre dans le rapport, idéalement sur ATT&CK Navigator) :

| Technique APT-H2G2 | État |
| --- | --- |
| T1003.001 LSASS | **Détectée** (règle + test) |
| T1059.001 PowerShell via Office | **Détectée** |
| T1040 Network Sniffing | **Détectée** |
| T1564.001 fichier caché /tmp | **Détectée** |
| T1021.004 SSH latéral | **Détectée** (dashboard) |
| T0858 / 0x5A UMAS (OT) | **Détectée** (Suricata) |
| T1566.001 phishing (le mail lui-même) | **Seulement visible / non couverte** : pas de logs messagerie |
| Persistance (cron, systemd, tâches planifiées), comptes | **Seulement visible** : logs collectés, pas de règle |
| Origine des identifiants SSH | **Non couverte** (inconnue, même dans le rapport) |
| Reconnaissance / préparation chez l'attaquant | **Non couverte** (structurellement hors de vue) |

Angles morts à nommer : messagerie, segments OT non mirrorés, capteurs désactivables par un admin
compromis, `-e 2` (auditd immuable) non activé en TP.
Priorités si budget : journaux de messagerie, règles de persistance, EDR, corrélation multi-étapes
(LSASS → SSH depuis le même poste → `.h2g2` → tcpdump → 0x5A).
