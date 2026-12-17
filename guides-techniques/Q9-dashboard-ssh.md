# Q9 (5 pts) : dashboard SSH

> Accès, règle d'or et pièges communs : voir [README](README.md).

## À faire
Splunk → Dashboards → Create New Dashboard (Classic) → Source → coller
`splunk/dashboards/supervision-ssh.xml` → Save.
Puis générer la matière : depuis winserver2022-2, `ssh lade@192.168.2.10` (+ un essai avec mauvais mot de passe).

## Preuve à montrer
Le panneau « session depuis le poste Windows » passe au **rouge** avec la session faite en séance.

## Ce qu'on dit au prof
- Derrière le dashboard il y a une **règle** : sessions `Accepted` de sshd sur DEBIAN-13-CLI-2,
  IP source classée avec `cidrmatch` : `.30` = **ANORMAL** (un poste bureautique ne fait pas de SSH vers un serveur Linux).
- C'est le **mouvement latéral T1021.004** du rapport (Windows compromis → Debian).
- Sous Debian 13 les lignes viennent de `sshd-session` (le mot `sshd` le couvre).
- Dans le XML, les `<` `>` des regex sont échappés en `&lt;` `&gt;` sinon le dashboard ne s'enregistre pas.
