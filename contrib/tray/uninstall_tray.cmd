@ECHO OFF
PUSHD "%~dp0"

ECHO ============================================
ECHO   GoodbyeDPI Tray Icon - Uninstall
ECHO ============================================
ECHO.
ECHO This stops the tray icon, removes the scheduled task,
ECHO the Startup apps entry and the desktop shortcut, and
ECHO sets the GoodbyeDPI service back to "automatic" start.
ECHO.
ECHO Run THIS file AS ADMINISTRATOR.
ECHO.
ECHO Press any key to continue (Ctrl+C to cancel).
PAUSE >NUL

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-tray.ps1" -Action Uninstall

IF %ERRORLEVEL% NEQ 0 (
    ECHO.
    ECHO [ERROR] Uninstall failed. Did you run this as administrator?
    PAUSE
    POPD
    EXIT /B 1
)

ECHO.
ECHO ============================================
ECHO   Uninstall complete.
ECHO ============================================
ECHO.
ECHO ! The GoodbyeDPI service stays installed and starts
ECHO   automatically. To remove it too, use service_remove.cmd.
ECHO.
PAUSE
POPD
