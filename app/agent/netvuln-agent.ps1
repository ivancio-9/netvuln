# NETVULN_AGENT - Agente de NetVuln para Windows Server.
#
# Envia a NetVuln la compilacion de Windows instalada y las actualizaciones pendientes de Windows Update.
# NetVuln calcula los CVE comparando la compilacion con los boletines de seguridad de Microsoft (MSRC).
# No instala nada, no abre puertos y no acepta ordenes.
#
# Uso:  powershell -ExecutionPolicy Bypass -File netvuln-agent.ps1 [-DryRun]
param([switch]$DryRun)

$ErrorActionPreference = 'Stop'
$AgentVersion = '1.0'
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogFile = Join-Path $Dir 'agent.log'

function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Write-Output $line
    try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch { }
}

$warnings = New-Object System.Collections.ArrayList

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

$cfg = $null
if (-not $DryRun) {
    $cfgPath = Join-Path $Dir 'config.json'
    if (-not (Test-Path $cfgPath)) { Write-Log "Falta $cfgPath"; exit 1 }
    $cfg = Get-Content -Path $cfgPath -Raw | ConvertFrom-Json
}

# ------------------------------------------------------------------ sistema
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ubr = 0
if ($cv.PSObject.Properties.Name -contains 'UBR') { $ubr = [int]$cv.UBR }
$displayVersion = ''
if ($cv.PSObject.Properties.Name -contains 'DisplayVersion') { $displayVersion = [string]$cv.DisplayVersion }

# ------------------------------------------------------------------ actualizaciones pendientes
$updates = New-Object System.Collections.ArrayList
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'NetVuln'
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $result.Updates) {
        # La categoria "Security Updates" se identifica por su GUID (el nombre cambia segun el idioma de Windows)
        $cats = @()
        $isSecCat = $false
        foreach ($c in $u.Categories) {
            $cats += [string]$c.Name
            if ([string]$c.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441') { $isSecCat = $true }
        }
        $kbs = @()
        foreach ($k in $u.KBArticleIDs) { $kbs += ('KB' + [string]$k) }
        $cves = @()
        foreach ($c in $u.CveIDs) { $cves += [string]$c }
        $sev = [string]$u.MsrcSeverity
        $isSec = $isSecCat -or ($sev -ne '') -or ($cves.Count -gt 0)
        [void]$updates.Add([ordered]@{
            name       = [string]$u.Title
            kb         = ($kbs -join ',')
            security   = [bool]$isSec
            severity   = $sev
            cves       = $cves
            categories = $cats
            current    = ''
            new        = ''
        })
    }
} catch {
    [void]$warnings.Add('No se pudo consultar Windows Update: ' + $_.Exception.Message)
}

$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')

$lastPatch = ''
try {
    $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hf) { $lastPatch = $hf.InstalledOn.ToString('yyyy-MM-dd') + ' (' + $hf.HotFixID + ')' }
} catch { }

$fqdn = $env:COMPUTERNAME
try { $fqdn = [System.Net.Dns]::GetHostEntry('').HostName } catch { }

$report = [ordered]@{
    agent_version   = $AgentVersion
    hostname        = $env:COMPUTERNAME
    fqdn            = $fqdn
    os              = [ordered]@{
        family          = 'windows'
        id              = 'windows'
        name            = [string]$os.Caption
        version         = [string]$os.Version
        version_id      = $displayVersion
        build           = [string]$cv.CurrentBuild
        ubr             = $ubr
        kernel          = ('{0}.{1}' -f $os.Version, $ubr)
    }
    reboot_required = [bool]$reboot
    last_patch      = $lastPatch
    package_manager = 'windows-update'
    cve_source      = 'msrc'
    updates         = @($updates)
    warnings        = @($warnings)
}

$json = $report | ConvertTo-Json -Depth 6 -Compress

if ($DryRun) { Write-Output $json; exit 0 }

# ------------------------------------------------------------------ envio
$uri = ([string]$cfg.url).TrimEnd('/') + '/api/agente/informe'
$body = [System.Text.Encoding]::UTF8.GetBytes($json)
$headers = @{ Authorization = ('Bearer ' + [string]$cfg.token) }
$ok = $false
for ($i = 1; $i -le 3 -and -not $ok; $i++) {
    try {
        $resp = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $body -TimeoutSec 120 -UseBasicParsing
        Write-Log ('Informe enviado: ' + ($resp | ConvertTo-Json -Compress))
        $ok = $true
    } catch {
        Write-Log ('Error enviando el informe (intento ' + $i + '): ' + $_.Exception.Message)
        if ($i -lt 3) { Start-Sleep -Seconds 30 }
    }
}
if (-not $ok) { exit 3 }
