# contrib/tray/setup-tray.ps1 - tray install / uninstall (called by install_tray.cmd and uninstall_tray.cmd)
# Must run as administrator (scheduled task + service start type).
#
# Install:
#   - "GoodbyeDPI-Tray" scheduled task: no trigger, highest privileges, no time limit.
#     The launcher (GoodbyeDPI.vbs) fires it with "schtasks /run" -> no UAC prompt.
#   - HKCU\...\Run "GoodbyeDPI" -> GoodbyeDPI.vbs. Shows up in Task Manager > Startup apps
#     as "GoodbyeDPI.vbs"; enable/disable it from there.
#   - The GoodbyeDPI service is switched to "manual" (demand) start: the tray starts it at logon,
#     so the Startup apps toggle controls GoodbyeDPI as a whole.
#   - "GoodbyeDPI" shortcut on the desktop (launcher).
# Uninstall: reverts everything and sets the service back to "automatic" start.

param([ValidateSet('Install', 'Uninstall')][string]$Action = 'Install')

$ErrorActionPreference = 'Stop'

$TaskName    = 'GoodbyeDPI-Tray'
$ServiceName = 'GoodbyeDPI'
$RunName     = 'GoodbyeDPI'
$TrayDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$TrayVbs     = Join-Path $TrayDir 'goodbyedpi-tray.vbs'
$Launcher    = Join-Path $TrayDir 'GoodbyeDPI.vbs'
$IconPath    = Join-Path $TrayDir 'icon-on.ico'
$RunKey      = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ApprovedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$Shortcut    = Join-Path ([Environment]::GetFolderPath('Desktop')) 'GoodbyeDPI.lnk'

function Say([string]$m) { Write-Host "  $m" }

function Stop-TrayProcess {
    $procs = Get-CimInstance Win32_Process -Filter "Name='wscript.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        if ($p.ProcessId -eq $PID) { continue }
        if ($p.CommandLine -and $p.CommandLine -match 'goodbyedpi-tray\.(ps1|vbs)') {
            try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Say "Tray stopped (PID $($p.ProcessId))" }
            catch { Say "Could not stop PID $($p.ProcessId): $($_.Exception.Message)" }
        }
    }
}

function Remove-Task {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Say "Scheduled task removed: $TaskName"
    }
}

function Set-ServiceStart([string]$Mode) {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        $out = & sc.exe config $ServiceName start= $Mode
        if ($LASTEXITCODE -ne 0) { throw "sc config failed: $out" }
        Say "Service start type: $Mode"
    } else {
        Say "WARNING: $ServiceName service is not installed (install it with service_install_*.cmd)."
    }
}

if ($Action -eq 'Install') {
    if (-not (Test-Path $TrayVbs))  { throw "Not found: $TrayVbs" }
    if (-not (Test-Path $Launcher)) { throw "Not found: $Launcher" }

    Stop-TrayProcess
    Remove-Task

    $user      = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action    = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "`"$TrayVbs`""
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
                    -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal -Settings $settings | Out-Null
    Say "Scheduled task created: $TaskName ($user, highest privileges, no time limit)"

    Set-ItemProperty -Path $RunKey -Name $RunName -Value "`"$Launcher`""
    # If it was disabled earlier from Task Manager: installing means enabled
    Remove-ItemProperty -Path $ApprovedKey -Name $RunName -ErrorAction SilentlyContinue
    Say "Startup entry added (Task Manager > Startup apps: GoodbyeDPI.vbs)"

    Set-ServiceStart 'demand'

    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut($Shortcut)
    $lnk.TargetPath       = "$env:SystemRoot\System32\wscript.exe"
    $lnk.Arguments        = "`"$Launcher`""
    $lnk.WorkingDirectory = $TrayDir
    $lnk.IconLocation     = "$IconPath,0"
    $lnk.Description      = 'Starts the GoodbyeDPI service and tray icon'
    $lnk.Save()
    Say "Desktop shortcut: $Shortcut"

    & schtasks.exe /run /tn $TaskName | Out-Null
    Say "Starting tray and service..."
}
else {
    Stop-TrayProcess
    Remove-Task
    Remove-ItemProperty -Path $RunKey -Name $RunName -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $ApprovedKey -Name $RunName -ErrorAction SilentlyContinue
    Say "Startup entry removed"
    if (Test-Path $Shortcut) { Remove-Item $Shortcut; Say "Desktop shortcut removed" }
    Set-ServiceStart 'auto'
}
