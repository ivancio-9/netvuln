# Instalador del agente de NetVuln para Windows Server.
# Ejecutar en PowerShell como Administrador:
#   Instalar:    & ([scriptblock]::Create((irm https://TU-NETVULN/agente/instalar.ps1))) -Url 'https://TU-NETVULN' -Token 'nv_...'
#   Desinstalar: & ([scriptblock]::Create((irm https://TU-NETVULN/agente/instalar.ps1))) -Uninstall
param([string]$Url, [string]$Token, [switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$TaskName = 'NetVuln Agent'
$Dir = Join-Path $env:ProgramData 'NetVuln'

$principalNow = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principalNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Ejecuta PowerShell como Administrador.' -ForegroundColor Red
    return
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Path $Dir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Agente de NetVuln desinstalado.' -ForegroundColor Green
    return
}

if (-not $Url -or -not $Token) { Write-Host 'Faltan -Url y -Token (copialos de la ficha del servidor en NetVuln).' -ForegroundColor Red; return }
if ($Url -notmatch '^https?://') { Write-Host 'La URL debe empezar por http:// o https://' -ForegroundColor Red; return }
if ($Token -notmatch '^nv_') { Write-Host 'El token no es valido.' -ForegroundColor Red; return }
$Url = $Url.TrimEnd('/')

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
# Solo SYSTEM y Administradores pueden leer la carpeta (contiene el token)
& icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$agentPath = Join-Path $Dir 'netvuln-agent.ps1'
$tmp = $agentPath + '.tmp'
Invoke-WebRequest -UseBasicParsing -Uri ($Url + '/agente/netvuln-agent.ps1') -OutFile $tmp
if (-not (Select-String -Path $tmp -Pattern 'NETVULN_AGENT' -Quiet)) { Remove-Item $tmp -Force; Write-Host "No se pudo descargar el agente desde $Url" -ForegroundColor Red; return }
Move-Item -Path $tmp -Destination $agentPath -Force

$config = [ordered]@{ url = $Url; token = $Token } | ConvertTo-Json
[System.IO.File]::WriteAllText((Join-Path $Dir 'config.json'), $config, (New-Object System.Text.UTF8Encoding($false)))

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $agentPath + '"')
$at = (Get-Date).Date.AddHours(2).AddMinutes((Get-Random -Minimum 0 -Maximum 180))
$trigger = New-ScheduledTaskTrigger -Daily -At $at
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Envia a NetVuln las actualizaciones pendientes de Windows' -Force | Out-Null
Write-Host ('Tarea programada "' + $TaskName + '" creada (cada dia a las ' + $at.ToString('HH:mm') + ').') -ForegroundColor Green

Write-Host 'Enviando el primer informe (Windows Update puede tardar unos minutos)...'
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $agentPath
if ($LASTEXITCODE -eq 0) { Write-Host 'Listo. El servidor ya aparece en NetVuln.' -ForegroundColor Green }
else { Write-Host ('El agente esta instalado, pero el primer envio ha fallado. Revisa la URL, el token y que el servidor llegue a NetVuln. Registro: ' + (Join-Path $Dir 'agent.log')) -ForegroundColor Yellow }
