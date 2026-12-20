# contrib/tray/_generate-icons.ps1
# One-off icon generator. Produces icon-on/off/missing.ico.
# Run: powershell -ExecutionPolicy Bypass -File _generate-icons.ps1

Add-Type -AssemblyName System.Drawing

function New-CircleIcon {
    param([string]$Path, [System.Drawing.Color]$Color)

    $size = 32
    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias

    $g.Clear([System.Drawing.Color]::Transparent)

    $brush = New-Object System.Drawing.SolidBrush($Color)
    $g.FillEllipse($brush, 2, 2, $size - 4, $size - 4)

    # Dark outline for contrast
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(180, 0, 0, 0), 2)
    $g.DrawEllipse($pen, 2, 2, $size - 4, $size - 4)

    $iconHandle = $bmp.GetHicon()
    $icon = [System.Drawing.Icon]::FromHandle($iconHandle)
    $stream = [System.IO.File]::Create($Path)
    $icon.Save($stream)
    $stream.Close()

    $brush.Dispose(); $pen.Dispose(); $g.Dispose(); $bmp.Dispose()
}

$base = Split-Path -Parent $MyInvocation.MyCommand.Path

New-CircleIcon -Path "$base\icon-on.ico"      -Color ([System.Drawing.Color]::FromArgb(76, 175, 80))    # green
New-CircleIcon -Path "$base\icon-off.ico"     -Color ([System.Drawing.Color]::FromArgb(244, 67, 54))    # red
New-CircleIcon -Path "$base\icon-missing.ico" -Color ([System.Drawing.Color]::FromArgb(158, 158, 158))  # grey

Write-Host "Icons generated in $base"
