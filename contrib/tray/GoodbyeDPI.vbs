' contrib/tray/GoodbyeDPI.vbs
' Launcher. The Task Manager > Startup apps entry (HKCU\...\Run "GoodbyeDPI")
' and the desktop shortcut run this file.
' Fires the "GoodbyeDPI-Tray" scheduled task; admin rights come from the task, no UAC prompt.
' When the tray opens it starts the GoodbyeDPI service if it is stopped.

Set oShell = CreateObject("WScript.Shell")
rc = oShell.Run("schtasks.exe /run /tn ""GoodbyeDPI-Tray""", 0, True)
If rc <> 0 Then
    MsgBox "Could not run the GoodbyeDPI-Tray task (code " & rc & ")." & vbCrLf & vbCrLf & _
           "Run install_tray.cmd as administrator.", vbExclamation, "GoodbyeDPI"
End If
