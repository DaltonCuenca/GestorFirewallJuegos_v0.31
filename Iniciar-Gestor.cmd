@echo off
REM ============================================================
REM  Lanzador del Gestor de Firewall para Juegos.
REM  Doble clic para ejecutar. El script se auto-eleva (UAC).
REM  Usa PowerShell 7 (pwsh) si esta disponible; si no, Windows
REM  PowerShell. Podes pasarle flags, ej:  Iniciar-Gestor.cmd -DryRun
REM ============================================================
setlocal
set "SCRIPT=%~dp0GestorFirewallJuegos.ps1"

where pwsh >nul 2>nul
if %errorlevel%==0 (
    pwsh -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
)

REM Mantener la ventana abierta solo si hubo error, para poder leerlo.
if errorlevel 1 pause
endlocal
