#!/usr/bin/env bash
## test-regles-auditd.sh - valide que les regles auditd en place fonctionnent.
## A lancer sur DEBIAN-13-CLI-2 et sur le collecteur ubuntu-2, APRES
## "sudo augenrules --load" avec linux/auditd/custom.rules.
##
## Usage (depuis une session SSH normale, PAS en root direct) :
##   sudo bash test-regles-auditd.sh            # socle + etendu
##   sudo bash test-regles-auditd.sh --socle    # socle minimal uniquement
##
## Pour chaque regle : 1. la regle est-elle chargee (auditctl -l) ?
##                     2. un stimulus inoffensif est joue ;
##                     3. l'evenement est-il dans audit.log avec la bonne cle ?
## Resultat : OK / ECHEC / IGNORE (outil absent, regle non chargee en --socle).
## Code retour : 0 si aucun ECHEC, 1 sinon.
##
## Effets de bord : uniquement des fichiers temporaires (supprimes a la fin).
## Les fichiers de configuration surveilles sont ouverts en ecriture SANS
## rien y ecrire (": >> fichier") : contenu et date de modification
## inchanges. Pour un repertoire surveille, un fichier cache vide y est cree
## puis supprime aussitot. Aucun service n'est arrete ou modifie.
##
## Pourquoi pas "touch -c" : il ne fait qu'un appel utimensat (changement de
## date), qui n'appartient pas aux classes "w" (ouverture en ecriture) ni
## "a" (droits, proprietaire, attributs) de "-p wa". Une regle -w ... -p wa
## correcte ne voit donc PAS un "touch -c" : le test serait faux.
##
## Pourquoi "sudo" depuis une session SSH : la plupart des regles filtrent
## sur auid>=1000 (utilisateur reellement connecte). Lance depuis une console
## root sans connexion utilisateur, auid vaut "unset" et ces regles ne
## peuvent pas se declencher : le script le detecte et previent.

set -u

MODE="complet"
[ "${1:-}" = "--socle" ] && MODE="socle"

## --- Couleurs (desactivees si la sortie n'est pas un terminal) -----------
if [ -t 1 ]; then
    VERT=$'\e[32m'; ROUGE=$'\e[31m'; JAUNE=$'\e[33m'; GRAS=$'\e[1m'; RAZ=$'\e[0m'
else
    VERT=""; ROUGE=""; JAUNE=""; GRAS=""; RAZ=""
fi

NB_OK=0; NB_ECHEC=0; NB_IGNORE=0
ok()     { NB_OK=$((NB_OK+1));         printf '  %s[ OK ]%s     %s\n' "$VERT"  "$RAZ" "$1"; }
echec()  { NB_ECHEC=$((NB_ECHEC+1));   printf '  %s[ECHEC]%s    %s\n' "$ROUGE" "$RAZ" "$1"; [ -n "${2:-}" ] && printf '             -> %s\n' "$2"; }
ignore() { NB_IGNORE=$((NB_IGNORE+1)); printf '  %s[IGNORE]%s   %s (%s)\n' "$JAUNE" "$RAZ" "$1" "$2"; }
titre()  { printf '\n%s== %s ==%s\n' "$GRAS" "$1" "$RAZ"; }

## --- Prerequis -------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    echo "Ce script doit etre lance avec sudo : sudo bash $0 [--socle]" >&2
    exit 2
fi
for outil in auditctl ausearch; do
    command -v "$outil" >/dev/null 2>&1 || { echo "$outil introuvable : sudo apt install -y auditd" >&2; exit 2; }
done

UTILISATEUR="${SUDO_USER:-}"
AUID="$(cat /proc/self/loginuid 2>/dev/null || echo 4294967295)"
ID_TEST="h2g2test$$"
TMPDIR_TEST="$(mktemp -d /var/tmp/auditd-test.XXXXXX)"
FICHIERS_A_SUPPRIMER=()
nettoyer() {
    rm -rf -- "$TMPDIR_TEST"
    for f in "${FICHIERS_A_SUPPRIMER[@]+"${FICHIERS_A_SUPPRIMER[@]}"}"; do rm -f -- "$f"; done
}
trap nettoyer EXIT

## Debut de la fenetre de recherche, au format attendu par ausearch en
## locale C (MM/JJ/AA HH:MM:SS). Une seconde de marge.
sleep 1
DEBUT_DATE="$(LC_ALL=C date +%x)"
DEBUT_HEURE="$(LC_ALL=C date +%T)"
sleep 1

## --- Fonctions de verification ----------------------------------------------

## regle_chargee CLE : la cle apparait-elle dans les regles actives ?
REGLES_ACTIVES="$(auditctl -l 2>/dev/null)"
regle_chargee() {
    grep -Eq -- "(-k |key=)$1( |$)" <<<"$REGLES_ACTIVES"
}

## evenement CLE [MOTIF] : un evenement de cette cle depuis le debut du test,
## contenant MOTIF si fourni. Recherche brute (non interpretee) pour que les
## noms de fichiers restent lisibles.
evenement() {
    local cle="$1" motif="${2:-}" sortie
    sortie="$(LC_ALL=C ausearch -k "$cle" -ts "$DEBUT_DATE" "$DEBUT_HEURE" 2>/dev/null)" || return 1
    [ -z "$motif" ] && return 0
    grep -Fq -- "$motif" <<<"$sortie"
}

## tester NIVEAU CLE LIBELLE MOTIF COMMANDE... : verifie la regle, joue le
## stimulus, cherche l'evenement. NIVEAU = socle | etendu.
tester() {
    local niveau="$1" cle="$2" libelle="$3" motif="$4"; shift 4
    local nom="[$niveau] $cle : $libelle"
    if [ "$niveau" = "etendu" ] && [ "$MODE" = "socle" ]; then
        return
    fi
    if ! regle_chargee "$cle"; then
        if [ "$niveau" = "socle" ]; then
            echec "$nom" "aucune regle avec la cle '$cle' dans auditctl -l (augenrules --load fait ?)"
        else
            ignore "$nom" "regle non chargee"
        fi
        return
    fi
    "$@" >/dev/null 2>&1
    sleep 1
    if evenement "$cle" "$motif"; then
        ok "$nom"
    else
        echec "$nom" "stimulus joue mais aucun evenement : sudo ausearch -k $cle -ts recent -i${INDICE:+ ; $INDICE}"
    fi
}

## ecrire_sans_modifier CIBLE : declenche une regle "-w CIBLE -p wa".
##   fichier    : ouverture en ecriture (O_APPEND) sans rien ecrire ;
##   repertoire : creation puis suppression d'un fichier cache vide.
ecrire_sans_modifier() {
    [ -e "$1" ] || return 1          # ne jamais creer un fichier absent
    if [ -d "$1" ]; then
        local f="$1/.auditd-test-$ID_TEST"
        : > "$f" && rm -f -- "$f"
    else
        : >> "$1"
    fi
}

## avec_outil OUTIL : l'outil est-il installe ? Sinon IGNORE.
avec_outil() { command -v "$1" >/dev/null 2>&1; }

## en_utilisateur CMD... : execute en tant que l'utilisateur d'origine
## (uid = auid), pour tester la regle "exec" et non "user_emulation".
en_utilisateur() {
    if [ -n "$UTILISATEUR" ] && [ "$UTILISATEUR" != "root" ]; then
        runuser -u "$UTILISATEUR" -- "$@"
    else
        "$@"
    fi
}

## =========================================================================
titre "Etat du demon auditd ($(hostname))"
## =========================================================================
ETAT="$(auditctl -s 2>/dev/null)"
if grep -q "enabled 1\|enabled 2" <<<"$ETAT"; then ok "audit active (auditctl -s : enabled)"; else echec "audit active" "auditctl -s ne montre pas enabled 1 : sudo systemctl restart auditd"; fi
PERDUS="$(awk '/^lost/ {print $2}' <<<"$ETAT")"
if [ "${PERDUS:-0}" = "0" ]; then ok "aucun evenement perdu (lost 0)"; else echec "evenements perdus : lost $PERDUS" "tampon sature : augmenter -b ou commenter des regles [ETENDU]"; fi
NB_REGLES="$(grep -c . <<<"$REGLES_ACTIVES")"
if [ "$NB_REGLES" -gt 5 ]; then ok "$NB_REGLES regles chargees"; else echec "$NB_REGLES regle(s) chargee(s)" "sudo cp custom.rules /etc/audit/rules.d/ && sudo augenrules --load"; fi
if [ "$AUID" = "4294967295" ]; then
    echec "session utilisateur identifiee (auid)" "auid=unset : se connecter en SSH avec un compte normal puis utiliser sudo, sinon les regles auid>=1000 ne peuvent pas sonner"
else
    ok "session utilisateur identifiee (auid=$AUID, utilisateur ${UTILISATEUR:-?})"
fi

## =========================================================================
titre "Socle minimal APT-H2G2"
## =========================================================================

## T1040 : execution de tcpdump (cle t1040_capture)
if avec_outil tcpdump; then
    tester socle t1040_capture "execution de tcpdump" "tcpdump" \
        timeout 3 tcpdump -i lo -c 1 -w /dev/null
else
    ignore "[socle] t1040_capture : execution de tcpdump" "tcpdump non installe"
fi

## T1040 : socket AF_PACKET, sans tcpdump (cle t1040_afpacket). Prouve la
## robustesse : un "sniffer" qui ne s'appelle pas tcpdump est vu quand meme.
if avec_outil python3; then
    tester socle t1040_afpacket "socket AF_PACKET (sniffer maison en Python)" "" \
        python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()'
else
    ignore "[socle] t1040_afpacket : socket AF_PACKET" "python3 non installe"
fi

## T1564.001 : fichier cache dans /tmp (cle tmp_write), nom unique
FICHIER_CACHE="/tmp/.$ID_TEST"
FICHIERS_A_SUPPRIMER+=("$FICHIER_CACHE")
tester socle tmp_write "creation de $FICHIER_CACHE" ".$ID_TEST" \
    touch "$FICHIER_CACHE"

## T1059.004 : commande d'un utilisateur connecte (cle exec)
tester socle exec "commande lancee par l'utilisateur ${UTILISATEUR:-?}" 'exe="/usr/bin/env"' \
    en_utilisateur /usr/bin/env true

## T1021.004 : preparation SSH (cle sshd_config) - date de modification seulement
tester socle sshd_config "modification de /etc/ssh/sshd_config (ouverture en ecriture)" "" \
    ecrire_sans_modifier /etc/ssh/sshd_config

## Comptes et privileges
tester socle passwd   "modification de /etc/passwd (ouverture en ecriture)"  "" ecrire_sans_modifier /etc/passwd
tester socle shadow   "modification de /etc/shadow (ouverture en ecriture)"  "" ecrire_sans_modifier /etc/shadow
tester socle sudoers  "modification de /etc/sudoers (ouverture en ecriture)" "" ecrire_sans_modifier /etc/sudoers

## Persistance
tester socle cron    "modification de /etc/crontab (ouverture en ecriture)"        "" ecrire_sans_modifier /etc/crontab
tester socle systemd "modification de /etc/systemd/system (ouverture en ecriture)" "" ecrire_sans_modifier /etc/systemd/system

## Auto-protection du capteur
tester socle audit_config "modification de /etc/audit/auditd.conf (ouverture en ecriture)" "" ecrire_sans_modifier /etc/audit/auditd.conf
tester socle audit_tools  "execution de auditctl" "" auditctl -s

## T1021.004 : session SSH (natif via PAM, aucune regle). On ne peut pas
## ouvrir de session ici : on verifie qu'il en existe une trace recente
## (celle de la connexion qui lance ce script).
## Les enregistrements USER_AUTH (authentification) et USER_START (ouverture
## de session) sont ecrits par PAM. USER_LOGIN n'existe que si sshd est
## compile avec le support audit, ce qui n'est pas le cas des paquets
## Debian/Ubuntu : on accepte les trois.
SESSIONS_SSH="$(LC_ALL=C ausearch -m USER_AUTH,USER_START,USER_LOGIN -ts today 2>/dev/null | grep 'terminal=ssh' | grep 'res=success')"
if [ -n "$SESSIONS_SSH" ]; then
    TYPES="$(grep -o '^type=[A-Z_]*' <<<"$SESSIONS_SSH" | sort -u | tr '\n' ' ')"
    ok "[socle] session SSH journalisee aujourd'hui (natif PAM : ${TYPES% })"
else
    echec "[socle] aucune session SSH journalisee aujourd'hui" \
        "se connecter en SSH puis relancer ; verifier : sudo ausearch -m USER_AUTH,USER_START -ts today -i"
fi

## =========================================================================
if [ "$MODE" = "complet" ]; then
titre "Couverture etendue"
## =========================================================================

## Execution depuis un repertoire temporaire
BIN_TMP="/tmp/.${ID_TEST}-bin"
FICHIERS_A_SUPPRIMER+=("$BIN_TMP")
cp /usr/bin/true "$BIN_TMP" 2>/dev/null
tester etendu exec_from_tmp "execution d'un binaire copie dans /tmp" "${ID_TEST}-bin" "$BIN_TMP"

## Decouverte, outils, SSH sortant
tester etendu recon        "whoami"                 'exe="/usr/bin/whoami"' en_utilisateur whoami
tester etendu susp_tools   "base64"                 "" en_utilisateur base64 /dev/null
tester etendu ssh_outbound "ssh -V"                 "" en_utilisateur ssh -V

## Privileges
tester etendu priv_esc    "su root -c true"         "" su root -c true
tester etendu shadow_read "lecture de /etc/shadow"  "" head -c 1 /etc/shadow
FICHIER_DROITS="$TMPDIR_TEST/droits"
touch "$FICHIER_DROITS"
tester etendu perm_mod    "chmod sur un fichier"    "" chmod 600 "$FICHIER_DROITS"
tester etendu user_emulation "commande lancee via sudo (auid != uid)" 'exe="/usr/bin/env"' /usr/bin/env true

## Comptes, PAM, chargeur, reseau, journaux (date de modification seulement)
tester etendu identity      "modification de /etc/group (ouverture en ecriture)"       "" ecrire_sans_modifier /etc/group
tester etendu pam           "modification de /etc/pam.d (ouverture en ecriture)"       "" ecrire_sans_modifier /etc/pam.d
tester etendu shell_profile "modification de /etc/profile (ouverture en ecriture)"     "" ecrire_sans_modifier /etc/profile
tester etendu libpath       "modification de /etc/ld.so.conf (ouverture en ecriture)"  "" ecrire_sans_modifier /etc/ld.so.conf
tester etendu network_modifications "modification de /etc/hosts (ouverture en ecriture)" "" ecrire_sans_modifier /etc/hosts
tester etendu log_config    "modification de /etc/syslog-ng (ouverture en ecriture)"   "" ecrire_sans_modifier /etc/syslog-ng
tester etendu sysctl        "modification de /etc/sysctl.d (ouverture en ecriture)"    "" ecrire_sans_modifier /etc/sysctl.d

## Modules noyau : simulation (-n), aucun module n'est charge
## /usr/sbin/modprobe est souvent un lien symbolique vers kmod : une regle
## "-F path=" sur un lien peut ne jamais sonner. Le script le signale.
INDICE=""
[ -L /usr/sbin/modprobe ] && INDICE="/usr/sbin/modprobe est un lien vers $(readlink -f /usr/sbin/modprobe) : remplacer la regle par -F exe=$(readlink -f /usr/sbin/modprobe)"
tester etendu kernel_modules "modprobe -n (simulation)" "" en_utilisateur /usr/sbin/modprobe -n -q dummy
INDICE=""

## Mise en ecoute d'un port (bind shell) sur 127.0.0.1, port libre aleatoire
if avec_outil python3; then
    tester etendu network_listen "port mis en ecoute par l'utilisateur" "" \
        en_utilisateur python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(); s.close()'
else
    ignore "[etendu] network_listen" "python3 non installe"
fi

## Suppression de fichier (hors /tmp, sinon tmp_write l'emporte)
FICHIER_SUPPR="$TMPDIR_TEST/a-supprimer"
touch "$FICHIER_SUPPR"
tester etendu delete "suppression d'un fichier" "" rm -f "$FICHIER_SUPPR"

## ptrace (injection de code) : seulement si strace est installe
if avec_outil strace; then
    tester etendu tracing "strace (ptrace)" "" en_utilisateur strace -o /dev/null true
else
    ignore "[etendu] tracing : ptrace" "strace non installe"
fi

fi

## =========================================================================
titre "Chaine de collecte"
## =========================================================================
if systemctl is-active --quiet syslog-ng; then
    ok "syslog-ng actif (transport vers le collecteur)"
else
    echec "syslog-ng actif" "sudo systemctl restart syslog-ng"
fi
## Sur le collecteur, l'evenement du fichier cache doit arriver dans /syslog
## en quelques secondes. Sur la Debian, donner la commande a lancer sur le
## collecteur.
if [ -d /syslog ]; then
    sleep 3
    if grep -rqs -- ".$ID_TEST" /syslog/*/auditd.log; then
        ok "evenement du test retrouve dans /syslog/*/auditd.log"
    else
        echec "evenement du test dans /syslog/*/auditd.log" "verifier syslog-ng (source s_audit_local) sur le collecteur"
    fi
else
    printf '  Sur le collecteur, verifier que l evenement est arrive :\n'
    printf '    sudo grep -r "%s" /syslog/%s/\n' ".$ID_TEST" "$(hostname)"
    printf '  Dans Splunk :\n'
    printf '    index=superinfra host="%s" "%s"\n' "$(hostname)" ".$ID_TEST"
fi

## =========================================================================
titre "Bilan"
## =========================================================================
printf '  %sOK : %d%s   %sECHEC : %d%s   %sIGNORE : %d%s\n' \
    "$VERT" "$NB_OK" "$RAZ" "$ROUGE" "$NB_ECHEC" "$RAZ" "$JAUNE" "$NB_IGNORE" "$RAZ"
if [ "$NB_ECHEC" -gt 0 ]; then
    printf '\n  Diagnostic : la regle est-elle chargee (sudo auditctl -l | grep CLE) ?\n'
    printf '  Est-elle precedee par une regle plus generique qui prend l evenement ?\n'
    printf '  (la premiere regle qui correspond donne sa cle)\n'
    exit 1
fi
exit 0
