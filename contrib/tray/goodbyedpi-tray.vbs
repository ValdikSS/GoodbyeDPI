' contrib/tray/goodbyedpi-tray.vbs
' Console-less PowerShell launcher. The scheduled task runs this.

Set oShell = CreateObject("WScript.Shell")
sScriptDir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sPs1 = sScriptDir & "\goodbyedpi-tray.ps1"

' Second argument 0 = hidden window; third argument False = return without waiting
oShell.Run "powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NoProfile -File """ & sPs1 & """", 0, False
