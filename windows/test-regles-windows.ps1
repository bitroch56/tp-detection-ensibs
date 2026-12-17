<#
  test-regles-windows.ps1 - valide que les regles Sysmon et la journalisation
  Windows en place fonctionnent (equivalent de linux/test-regles-auditd.sh).
  A lancer sur winserver2022-2, APRES avoir charge windows/sysmon/
  sysmonconfig-ensibs.xml et applique les prerequis listes en tete de
  windows/nxlog/nxlog.conf (auditpol, ScriptBlockLogging).

  Usage (PowerShell ADMINISTRATEUR) :
    powershell -ExecutionPolicy Bypass -File .\test-regles-windows.ps1          # socle + etendu
    powershell -ExecutionPolicy Bypass -File .\test-regles-windows.ps1 -Socle   # socle uniquement
    ... -Cible 192.168.2.10     # machine joignable en SSH pour le test reseau (defaut : la Debian)

  Pour chaque regle : un stimulus inoffensif est joue, puis l'evenement est
  cherche dans le journal (Sysmon, PowerShell, Security) depuis le debut du
  test, avec un marqueur unique et, pour Sysmon, le nom de la regle (RuleName).
  Resultat : OK / ECHEC / IGNORE. Code retour : 0 si aucun ECHEC, 1 sinon.

  Effets de bord : fichiers, valeur de registre HKCU, tache planifiee et tube
  nomme de test, tous supprimes aussitot. Le test LSASS ouvre puis referme un
  handle sur lsass.exe SANS lire sa memoire (aucun dump). Defender peut le
  signaler : c'est le comportement surveille. Aucun reglage de securite n'est
  modifie (les valeurs de registre sensibles sont reecrites a l'identique).

  Fichier volontairement en ASCII : PowerShell 5.1 lit les .ps1 sans BOM en
  ANSI, les accents seraient corrompus.
#>
[CmdletBinding()]
param(
    [switch]$Socle,
    [string]$Cible = "192.168.2.10",
    [int]$PortCible = 22
)

$ErrorActionPreference = "Continue"
$Mode = if ($Socle) { "socle" } else { "complet" }

# --- Affichage ---------------------------------------------------------------
$script:NbOk = 0; $script:NbEchec = 0; $script:NbIgnore = 0
function Ok([string]$m)     { $script:NbOk++;     Write-Host "  [ OK ]     " -ForegroundColor Green -NoNewline; Write-Host $m }
function Echec([string]$m, [string]$aide = "") {
    $script:NbEchec++; Write-Host "  [ECHEC]    " -ForegroundColor Red -NoNewline; Write-Host $m
    if ($aide) { Write-Host "             -> $aide" }
}
function Ignore([string]$m, [string]$raison) { $script:NbIgnore++; Write-Host "  [IGNORE]   " -ForegroundColor Yellow -NoNewline; Write-Host "$m ($raison)" }
function Titre([string]$t)  { Write-Host ""; Write-Host "== $t ==" -ForegroundColor Cyan }

# --- Prerequis ---------------------------------------------------------------
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "Lancer ce script dans un PowerShell administrateur." -ForegroundColor Red; exit 2 }

$Marqueur = "h2g2test$PID"
$Dossier  = Join-Path $env:TEMP "sysmon-test-$PID"
New-Item -ItemType Directory -Path $Dossier -Force | Out-Null
$SysmonLog = "Microsoft-Windows-Sysmon/Operational"
$PsLog     = "Microsoft-Windows-PowerShell/Operational"
$MonProcessus = (Get-Process -Id $PID).Path

Start-Sleep -Seconds 1
$Debut = Get-Date
Start-Sleep -Seconds 1

# --- Recherche d'evenements --------------------------------------------------

# Champs EventData d'un evenement, sous forme de table Nom -> Valeur.
function Get-Champs($evt) {
    $h = @{}
    ([xml]$evt.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
    return $h
}

# Cherche dans $Journal un evenement $Id depuis $Debut qui satisfait $Filtre
# (scriptblock recevant la table des champs). Quelques essais : Sysmon et le
# journal d'evenements ecrivent avec un leger delai.
function Find-Evenement([string]$Journal, [int[]]$Id, [scriptblock]$Filtre) {
    for ($essai = 0; $essai -lt 5; $essai++) {
        Start-Sleep -Seconds 1
        $evts = Get-WinEvent -FilterHashtable @{ LogName = $Journal; Id = $Id; StartTime = $Debut } -ErrorAction SilentlyContinue
        foreach ($e in $evts) {
            $c = Get-Champs $e
            if (& $Filtre $c) { return $c }
        }
    }
    return $null
}

# Execute un test : $Niveau socle|etendu, $Nom libelle, $Stimulus scriptblock,
# puis recherche ; $Aide affiche en cas d'echec.
function Test-Regle([string]$Niveau, [string]$Nom, [scriptblock]$Stimulus, [string]$Journal, [int[]]$Id, [scriptblock]$Filtre, [string]$Aide) {
    if ($Niveau -eq "etendu" -and $Mode -eq "socle") { return }
    $libelle = "[$Niveau] $Nom"
    try { & $Stimulus | Out-Null } catch { }
    if (Find-Evenement $Journal $Id $Filtre) { Ok $libelle } else { Echec $libelle $Aide }
}

# =============================================================================
Titre "Etat des capteurs ($env:COMPUTERNAME)"
# =============================================================================
$svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if ($svc -and $svc.Status -eq "Running") { Ok "service $($svc.Name) demarre" }
else { Echec "service Sysmon demarre" ".\Sysmon64.exe -accepteula -i sysmonconfig-ensibs.xml" }
$drv = Get-Service -Name SysmonDrv -ErrorAction SilentlyContinue
if ($drv -and $drv.Status -eq "Running") { Ok "pilote SysmonDrv charge (capteur noyau)" }
else { Echec "pilote SysmonDrv charge" "reinstaller Sysmon" }

$sbl = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
if ($sbl.EnableScriptBlockLogging -eq 1) { Ok "Script Block Logging active (PowerShell 4104)" }
else { Echec "Script Block Logging active" "reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f" }

$auditProc = (auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}") -join " "
if ($auditProc -match "Succ") { Ok "audit de creation de processus actif (4688)" }
else { Echec "audit de creation de processus actif (4688)" 'auditpol /set /subcategory:"Process Creation" /success:enable' }

# =============================================================================
Titre "Socle minimal APT-H2G2"
# =============================================================================

# EID 1 : creation de processus, ligne de commande avec le marqueur
Test-Regle socle "EID1 ProcessCreate : cmd.exe avec ligne de commande" `
    { cmd.exe /c "echo $Marqueur-eid1" } `
    $SysmonLog 1 { param($c) $c.CommandLine -like "*$Marqueur-eid1*" } `
    "aucun EID 1 : la config Sysmon est-elle chargee (.\Sysmon64.exe -c) ?"

# T1566.001 -> T1059.001 : PowerShell lance par une application bureautique.
# Sans Office, le parent est simule par cmd.exe renomme en winword.exe.
$fauxWord = Join-Path $Dossier "winword.exe"
Copy-Item "$env:WINDIR\System32\cmd.exe" $fauxWord -Force
Test-Regle socle "EID1 : powershell.exe enfant de winword.exe (parent simule)" `
    { & $fauxWord /c "powershell.exe -NoProfile -Command Write-Output $Marqueur-office" } `
    $SysmonLog 1 { param($c) $c.Image -like "*\powershell.exe" -and $c.ParentImage -like "*\winword.exe" -and $c.CommandLine -like "*$Marqueur-office*" } `
    "regle SPL T1059.001 sans matiere : verifier l'EID 1 avec Get-WinEvent"

# T1059.001 : Script Block Logging (canal remonte par NXLog)
Test-Regle socle "PowerShell 4104 : contenu du script journalise" `
    { powershell.exe -NoProfile -Command "`$x = '$Marqueur-4104'; `$x | Out-Null" } `
    $PsLog 4104 { param($c) $c.ScriptBlockText -like "*$Marqueur-4104*" } `
    "activer ScriptBlockLogging (voir plus haut) puis relancer"

# T1003.001 : acces a la memoire de LSASS. Ouverture d'un handle avec
# PROCESS_VM_READ (0x10) | PROCESS_QUERY_INFORMATION (0x400), puis fermeture
# immediate : aucune lecture memoire.
if (-not ('TestH2G2.Natif' -as [type])) {
Add-Type -Namespace TestH2G2 -Name Natif -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern System.IntPtr OpenProcess(uint acces, bool herite, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(System.IntPtr h);
'@
}
Test-Regle socle "EID10 LSASS access : handle en lecture memoire sur lsass.exe" `
    { $h = [TestH2G2.Natif]::OpenProcess(0x0410, $false, (Get-Process lsass).Id); if ($h -ne [IntPtr]::Zero) { [TestH2G2.Natif]::CloseHandle($h) | Out-Null } } `
    $SysmonLog 10 { param($c) $c.TargetImage -like "*\lsass.exe" -and $c.SourceImage -eq $MonProcessus } `
    "groupe EID10 LSASS access absent de la config Sysmon chargee ?"

# T1021.004 cote source : connexion SSH du poste Windows vers la Debian
Test-Regle socle "EID3 NetworkConnect : PowerShell vers ${Cible}:$PortCible" `
    { $t = New-Object Net.Sockets.TcpClient; $a = $t.BeginConnect($Cible, $PortCible, $null, $null); $a.AsyncWaitHandle.WaitOne(3000) | Out-Null; $t.Close() } `
    $SysmonLog 3 { param($c) $c.DestinationIp -eq $Cible -and $c.DestinationPort -eq "$PortCible" } `
    "connexion refusee ou hors delai ? Test-NetConnection $Cible -Port $PortCible"

# T1204.002 / livraison : fichier cree dans Downloads
$fichierDl = Join-Path "$env:USERPROFILE\Downloads" "$Marqueur.ps1"
Test-Regle socle "EID11 FileCreate : script depose dans Downloads" `
    { New-Item -ItemType Directory -Path (Split-Path $fichierDl) -Force | Out-Null; Set-Content -Path $fichierDl -Value "# test" } `
    $SysmonLog 11 { param($c) $c.TargetFilename -like "*$Marqueur.ps1" } `
    "groupe EID11 FileCreate absent ?"

# T1003.001 : fichier .dmp ecrit sur disque (fichier vide, pas un vrai dump)
$fichierDmp = Join-Path $Dossier "$Marqueur.dmp"
Test-Regle socle "EID11 FileCreate : fichier .dmp" `
    { Set-Content -Path $fichierDmp -Value "" } `
    $SysmonLog 11 { param($c) $c.TargetFilename -like "*$Marqueur.dmp" } `
    "ligne .dmp absente du groupe EID11 FileCreate ?"

# T1547.001 : cle Run (HKCU), valeur creee puis supprimee aussitot
$cleRun = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Test-Regle socle "EID13 Persistence : valeur dans la cle Run" `
    { New-ItemProperty -Path $cleRun -Name $Marqueur -Value "$env:WINDIR\System32\notepad.exe" -PropertyType String -Force | Out-Null; Remove-ItemProperty -Path $cleRun -Name $Marqueur -ErrorAction SilentlyContinue } `
    $SysmonLog 13 { param($c) $c.TargetObject -like "*\Run\$Marqueur" } `
    "groupe EID12-14 Persistence absent ?"

# T1053.005 : tache planifiee creee puis supprimee (Sysmon EID 13 TaskCache
# et Security 4698 si l'audit "Other Object Access Events" est actif)
$tache = "\$Marqueur"
Test-Regle socle "EID13 Persistence : tache planifiee (TaskCache)" `
    { schtasks /create /tn $tache /tr "$env:WINDIR\System32\notepad.exe" /sc once /st 23:59 /f | Out-Null; schtasks /delete /tn $tache /f | Out-Null } `
    $SysmonLog 12, 13 { param($c) $c.TargetObject -like "*TaskCache*$Marqueur*" } `
    "groupe EID12-14 Persistence (TaskCache) absent ?"
Test-Regle socle "Security 4698 : creation de tache planifiee" `
    { } `
    "Security" 4698 { param($c) $c.TaskName -like "*$Marqueur*" } `
    'auditpol /set /subcategory:"Other Object Access Events" /success:enable'

# Security 4688 : creation de processus avec ligne de commande
Test-Regle socle "Security 4688 : creation de processus avec ligne de commande" `
    { } `
    "Security" 4688 { param($c) $c.CommandLine -like "*$Marqueur-eid1*" } `
    "4688 absent ou sans ligne de commande : voir les prerequis en tete de nxlog.conf"

# =============================================================================
if ($Mode -eq "complet") {
Titre "Couverture etendue"
# =============================================================================

# T1071.004 : requete DNS (sous-domaine inexistant de example.com, reserve par la RFC 2606)
Test-Regle etendu "EID22 DnsQuery : resolution d'un nom" `
    { try { [Net.Dns]::GetHostAddresses("$Marqueur.example.com") } catch { } } `
    $SysmonLog 22 { param($c) $c.QueryName -like "$Marqueur*" } `
    "groupe EID22 DnsQuery absent ?"

# T1559 / mouvement lateral : tube nomme au nom d'un outil offensif (PsExec)
Test-Regle etendu "EID17 Suspicious pipes : tube \psexesvc-..." `
    { $p = New-Object IO.Pipes.NamedPipeServerStream("psexesvc-$Marqueur"); $p.Dispose() } `
    $SysmonLog 17 { param($c) $c.PipeName -like "*psexesvc-$Marqueur*" } `
    "groupe EID17-18 Suspicious pipes absent ?"

# T1053.005 : fichier de tache dans C:\Windows\System32\Tasks (cree par le test precedent)
Test-Regle etendu "EID11 FileCreate : fichier dans System32\Tasks" `
    { } `
    $SysmonLog 11 { param($c) $c.TargetFilename -like "*\System32\Tasks\$Marqueur*" } `
    "ligne System32\Tasks absente du groupe EID11 ?"

# T1070.004 : suppression d'un script (EID 26)
Test-Regle etendu "EID26 FileDelete : suppression d'un script" `
    { Remove-Item -Path $fichierDl -Force -ErrorAction SilentlyContinue } `
    $SysmonLog 26 { param($c) $c.TargetFilename -like "*$Marqueur.ps1" } `
    "groupe EID26 FileDelete absent ?"

# T1562.002 : reecriture A L'IDENTIQUE de EnableScriptBlockLogging
if ($sbl.EnableScriptBlockLogging -ne $null) {
    Test-Regle etendu "EID13 Defense evasion : cle ScriptBlockLogging" `
        { Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value $sbl.EnableScriptBlockLogging } `
        $SysmonLog 13 { param($c) $c.TargetObject -like "*\PowerShell\ScriptBlockLogging*" } `
        "groupe EID12-14 Defense evasion absent ?"
} else { Ignore "[etendu] EID13 Defense evasion : cle ScriptBlockLogging" "cle absente, rien a reecrire" }

# T1003.001 : WDigest, reecrite A L'IDENTIQUE si elle existe
$cleWd = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
$wd = Get-ItemProperty $cleWd -Name UseLogonCredential -ErrorAction SilentlyContinue
if ($wd -ne $null) {
    Test-Regle etendu "EID13 Persistence : cle WDigest UseLogonCredential" `
        { Set-ItemProperty $cleWd -Name UseLogonCredential -Value $wd.UseLogonCredential } `
        $SysmonLog 13 { param($c) $c.TargetObject -like "*WDigest\UseLogonCredential" } `
        "ligne WDigest absente du groupe EID12-14 ?"
} else { Ignore "[etendu] EID13 : cle WDigest UseLogonCredential" "valeur absente (defaut sur): rien a reecrire" }

# Office reel : PowerShell charge dans winword.exe (EID 7)
if (Get-Command winword.exe -ErrorAction SilentlyContinue) {
    Ignore "[etendu] EID7 Office loads PowerShell" "a tester a la main : macro VBA Shell ou CreateObject"
} else { Ignore "[etendu] EID7 Office loads PowerShell" "Office non installe" }
}

# =============================================================================
Titre "Chaine de collecte"
# =============================================================================
$nx = Get-Service -Name nxlog -ErrorAction SilentlyContinue
if ($nx -and $nx.Status -eq "Running") { Ok "service NXLog demarre" } else { Echec "service NXLog demarre" "Restart-Service nxlog" }
$cnx = Get-NetTCPConnection -RemoteAddress 192.168.2.20 -RemotePort 601 -State Established -ErrorAction SilentlyContinue
if ($cnx) { Ok "connexion TCP etablie vers le collecteur 192.168.2.20:601" }
else { Echec "connexion TCP vers le collecteur 192.168.2.20:601" 'Get-Content "C:\Program Files\nxlog\data\nxlog.log" -Tail 20' }
$nxlog = "C:\Program Files\nxlog\data\nxlog.log"
if (Test-Path $nxlog) {
    $erreurs = Get-Content $nxlog -Tail 50 | Select-String -Pattern "ERROR"
    if ($erreurs) { Echec "nxlog.log sans erreur recente" ($erreurs[-1].Line) } else { Ok "nxlog.log sans erreur recente" }
}
Write-Host "  Sur le collecteur, verifier que les evenements sont arrives :"
Write-Host "    sudo grep -c '$Marqueur' /syslog/$($env:COMPUTERNAME.ToLower())/windows.log"
Write-Host "  Dans Splunk :"
Write-Host "    index=superinfra host=`"$($env:COMPUTERNAME.ToLower())`" `"$Marqueur`" | stats count by EventID"

# --- Nettoyage --------------------------------------------------------------
Remove-Item -Path $Dossier -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path $fichierDl -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $cleRun -Name $Marqueur -ErrorAction SilentlyContinue
schtasks /delete /tn $tache /f 2>$null | Out-Null

# =============================================================================
Titre "Bilan"
# =============================================================================
Write-Host ("  OK : {0}   ECHEC : {1}   IGNORE : {2}" -f $script:NbOk, $script:NbEchec, $script:NbIgnore)
if ($script:NbEchec -gt 0) {
    Write-Host ""
    Write-Host "  Diagnostic : la configuration Sysmon chargee est-elle la bonne (.\Sysmon64.exe -c) ?"
    Write-Host "  Le groupe de regles existe-t-il, et un groupe 'exclude' ne l'annule-t-il pas ?"
    Write-Host "  Pour Security/PowerShell : la politique d'audit (auditpol) est-elle appliquee ?"
    exit 1
}
exit 0
