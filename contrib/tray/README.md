# GoodbyeDPI tray icon (optional)

A small system tray companion for the `GoodbyeDPI` Windows service. Plain PowerShell 5.1 (WinForms) + VBScript, no new
executables, nothing to compile.

## What it does

- Tray icon shows the service state: green = running, red = stopped, grey = service not installed.
- Right-click menu: Start / Stop / Restart service, Service status (`sc query`, binary path, last Service Control Manager
  events), Exit.
- Starts at logon **without a UAC prompt**: a scheduled task (`GoodbyeDPI-Tray`, highest privileges, no trigger) is fired
  by a per-user Run entry through `schtasks /run`.
- The Run entry appears in **Task Manager > Startup apps** as `GoodbyeDPI.vbs`. The service is switched to manual start
  and the tray starts it at logon, so that single toggle enables or disables GoodbyeDPI as a whole.
- Desktop shortcut `GoodbyeDPI` starts the service and the tray on demand.

## Install

1. Install the GoodbyeDPI service as usual (`service_install_*.cmd`). The service must be named `GoodbyeDPI`.
2. Copy this `tray` folder next to it (any location works, paths are resolved from the script folder).
3. Run `install_tray.cmd` as administrator.

`uninstall_tray.cmd` (as administrator) removes the task, the Run entry and the shortcut, and sets the service back to
automatic start. The service itself is left installed.

## Files

| File | Role |
|---|---|
| `install_tray.cmd` / `uninstall_tray.cmd` | entry points, call `setup-tray.ps1` |
| `setup-tray.ps1` | registers/removes the scheduled task, Run entry, shortcut, service start type |
| `GoodbyeDPI.vbs` | launcher (Run entry, shortcut): fires the scheduled task |
| `goodbyedpi-tray.vbs` | started by the task, runs the tray script with a hidden window |
| `goodbyedpi-tray.ps1` | the tray itself; single instance via `Local\GoodbyeDPI-Tray` mutex; polls every 2 s |
| `icon-*.ico`, `_generate-icons.ps1` | state icons and the script that generated them |

A log is written to `goodbyedpi-tray.log` in the same folder (truncated above 1 MB).
