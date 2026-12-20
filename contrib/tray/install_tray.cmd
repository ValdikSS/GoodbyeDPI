@ECHO OFF
PUSHD "%~dp0"

ECHO ============================================
ECHO   GoodbyeDPI Tray Icon - Install
ECHO ============================================
ECHO.
ECHO This will:
ECHO  - Add a "GoodbyeDPI.vbs" entry to Task Manager ^> Startup
ECHO    apps (enable / disable it there). When enabled, the tray
ECHO    icon and the GoodbyeDPI service start at logon without
ECHO    a UAC prompt.
ECHO  - Set the GoodbyeDPI service to "manual" start (the tray
ECHO    starts the service at logon).
ECHO  - Put a "GoodbyeDPI" launcher shortcut on the desktop.
ECHO.
ECHO Install the GoodbyeDPI service first and run THIS file
ECHO AS ADMINISTRATOR.
ECHO.
ECHO Press any key to continue (Ctrl+C to cancel).
PAUSE >NUL

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-tray.ps1" -Action Install

IF %ERRORLEVEL% NEQ 0 (
    ECHO.
    ECHO [ERROR] Install failed. Did you run this as administrator?
    PAUSE
    POPD
    EXIT /B 1
)

ECHO.
ECHO ============================================
ECHO   Install complete.
ECHO ============================================
ECHO.
ECHO ! If the tray icon is hidden: right-click the taskbar,
ECHO   Taskbar settings, Other system tray icons, and turn
ECHO   on the GoodbyeDPI entry.
ECHO.
ECHO To remove: run uninstall_tray.cmd as administrator.
ECHO.
PAUSE
POPD
