# contrib/tray/goodbyedpi-tray.ps1
# GoodbyeDPI tray icon: system tray monitor and controller for the "GoodbyeDPI" Windows service.

# ------------ Constants ------------
$ServiceName    = "GoodbyeDPI"
$ScriptDir      = Split-Path -Parent $MyInvocation.MyCommand.Path
$IconOn         = "$ScriptDir\icon-on.ico"
$IconOff        = "$ScriptDir\icon-off.ico"
$IconMissing    = "$ScriptDir\icon-missing.ico"
$LogPath        = "$ScriptDir\goodbyedpi-tray.log"
$PollIntervalMs = 2000

# ------------ Logging ------------
function Write-Log {
    param([string]$Level, [string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] $Level`: $Message"
    Add-Content -Path $LogPath -Value $line -ErrorAction SilentlyContinue

    # Truncate if >1MB
    if ((Test-Path $LogPath) -and (Get-Item $LogPath).Length -gt 1MB) {
        $tail = Get-Content $LogPath -Tail 500
        Set-Content -Path $LogPath -Value $tail
    }
}

# ------------ Start the service ------------
# Every time the launcher (GoodbyeDPI.vbs: logon entry / desktop shortcut) runs, a stopped service is started.
# The service is set to "manual" start; at logon this step starts it. Runs before the single-instance
# check so it also works when the tray is already open.
$bootSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $bootSvc -and $bootSvc.Status -eq 'Stopped') {
    try {
        Start-Service -Name $ServiceName -ErrorAction Stop
        Write-Log "INFO" "Service started by launcher."
    } catch {
        Write-Log "ERROR" "Launcher Start-Service failed: $($_.Exception.Message)"
    }
}

# ------------ Single instance ------------
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, "Local\GoodbyeDPI-Tray", [ref]$createdNew)
if (-not $createdNew) {
    # Another instance is running, exit quietly
    exit 0
}

# ------------ Assemblies ------------
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ------------ Icon loading (with fallback) ------------
function Get-StateIcon {
    param([string]$State)
    $path = switch ($State) {
        "RUNNING"        { $IconOn }
        "STOPPED"        { $IconOff }
        "TRANSITIONING"  { $IconOff }
        default          { $IconMissing }
    }
    if (Test-Path $path) {
        try { return New-Object System.Drawing.Icon($path) } catch { }
    }
    return [System.Drawing.SystemIcons]::Application
}

# ------------ NotifyIcon ------------
$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Icon = Get-StateIcon "MISSING"
$notifyIcon.Text = "GoodbyeDPI: starting..."
$notifyIcon.Visible = $true

# ------------ ContextMenuStrip ------------
$menu = New-Object System.Windows.Forms.ContextMenuStrip

$miStart   = $menu.Items.Add("Start service")
$miStop    = $menu.Items.Add("Stop service")
$miRestart = $menu.Items.Add("Restart service")
$menu.Items.Add('-') | Out-Null
$miStatus  = $menu.Items.Add("Service status...")
$menu.Items.Add('-') | Out-Null
$miExit    = $menu.Items.Add("Exit")

$notifyIcon.ContextMenuStrip = $menu

# ------------ Service state ------------
function Get-ServiceState {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return "MISSING" }
    switch ($svc.Status) {
        "Running"      { return "RUNNING" }
        "Stopped"      { return "STOPPED" }
        "StartPending" { return "TRANSITIONING" }
        "StopPending"  { return "TRANSITIONING" }
        default        { return "STOPPED" }
    }
}

# ------------ UI update ------------
$script:lastState = $null
$script:transitionSince = $null

function Update-UI {
    $state = Get-ServiceState

    # Transition timeout (longer than 10 s -> treat as STOPPED)
    if ($state -eq "TRANSITIONING") {
        if ($null -eq $script:transitionSince) { $script:transitionSince = Get-Date }
        elseif ((Get-Date) - $script:transitionSince -gt [TimeSpan]::FromSeconds(10)) {
            $notifyIcon.ShowBalloonTip(5000, "GoodbyeDPI", "The service cannot start, check the Event Log.", [System.Windows.Forms.ToolTipIcon]::Warning)
            Write-Log "WARN" "Transition timeout, downgrading state."
            $state = "STOPPED"
            $script:transitionSince = $null
        }
    } else {
        $script:transitionSince = $null
    }

    if ($state -eq $script:lastState) { return }
    $script:lastState = $state

    $notifyIcon.Icon = Get-StateIcon $state

    switch ($state) {
        "RUNNING" {
            $notifyIcon.Text = "GoodbyeDPI: running"
            $miStart.Enabled   = $false
            $miStop.Enabled    = $true
            $miRestart.Enabled = $true
        }
        "STOPPED" {
            $notifyIcon.Text = "GoodbyeDPI: stopped"
            $miStart.Enabled   = $true
            $miStop.Enabled    = $false
            $miRestart.Enabled = $true
        }
        "TRANSITIONING" {
            $notifyIcon.Text = "GoodbyeDPI: changing state..."
            $miStart.Enabled   = $false
            $miStop.Enabled    = $false
            $miRestart.Enabled = $false
        }
        "MISSING" {
            $notifyIcon.Text = "GoodbyeDPI: service not installed"
            $miStart.Enabled   = $false
            $miStop.Enabled    = $false
            $miRestart.Enabled = $false
        }
    }
}

# ------------ Menu handlers ------------
$miStart.Add_Click({
    try {
        Start-Service -Name $ServiceName -ErrorAction Stop
        Write-Log "INFO" "Service started by user."
    } catch {
        Write-Log "ERROR" "Start-Service failed: $($_.Exception.Message)"
        $notifyIcon.ShowBalloonTip(5000, "GoodbyeDPI could not be started", $_.Exception.Message, [System.Windows.Forms.ToolTipIcon]::Error)
    }
})

$miStop.Add_Click({
    try {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        Write-Log "INFO" "Service stopped by user."
    } catch {
        Write-Log "ERROR" "Stop-Service failed: $($_.Exception.Message)"
        $notifyIcon.ShowBalloonTip(5000, "GoodbyeDPI could not be stopped", $_.Exception.Message, [System.Windows.Forms.ToolTipIcon]::Error)
    }
})

$miRestart.Add_Click({
    try {
        Restart-Service -Name $ServiceName -Force -ErrorAction Stop
        Write-Log "INFO" "Service restarted by user."
    } catch {
        Write-Log "ERROR" "Restart-Service failed: $($_.Exception.Message)"
        $notifyIcon.ShowBalloonTip(5000, "GoodbyeDPI could not be restarted", $_.Exception.Message, [System.Windows.Forms.ToolTipIcon]::Error)
    }
})

$miStatus.Add_Click({
    $statusText = ""
    try {
        $scOutput = & sc.exe query $ServiceName 2>&1 | Out-String
        $statusText += "=== sc query ===`n$scOutput`n"
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        if ($svc) {
            $statusText += "=== Service path ===`n$($svc.PathName)`n"
        }
        try {
            $eventLog = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 20 -ErrorAction SilentlyContinue |
                        Where-Object { $_.Message -match $ServiceName } | Select-Object -First 3
            if ($eventLog) {
                $statusText += "`n=== Recent Event Log ===`n"
                foreach ($e in $eventLog) {
                    $firstLine = $e.Message -split "`n" | Select-Object -First 1
                    $statusText += "[$($e.TimeCreated)] $firstLine`n"
                }
            }
        } catch { }
    } catch {
        $statusText = "Could not read status: $($_.Exception.Message)"
    }
    [System.Windows.Forms.MessageBox]::Show($statusText, "GoodbyeDPI service status", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
})

$miExit.Add_Click({
    $notifyIcon.Visible = $false
    $notifyIcon.Dispose()
    [System.Windows.Forms.Application]::Exit()
})

# ------------ Timer ------------
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $PollIntervalMs
$timer.Add_Tick({ Update-UI })
$timer.Start()

Update-UI

# ------------ Message loop ------------
Write-Log "INFO" "Tray started."
[System.Windows.Forms.Application]::Run((New-Object System.Windows.Forms.ApplicationContext))

# Cleanup
$timer.Stop()
$notifyIcon.Dispose()
$mutex.ReleaseMutex()
$mutex.Dispose()
Write-Log "INFO" "Tray exited."
