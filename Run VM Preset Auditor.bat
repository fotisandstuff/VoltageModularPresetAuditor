@echo off
setlocal DisableDelayedExpansion
title Voltage Modular Preset Auditor - Offline
set "VM_PY="
py -3 -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>nul
if not errorlevel 1 set "VM_PY=py -3"
if defined VM_PY goto ready
python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>nul
if not errorlevel 1 set "VM_PY=python"
if defined VM_PY goto ready
echo Python 3.10 or later is required. Install Python and reopen this launcher.
pause
exit /b 1

:ready
set "VM_FOLDER=%~1"
if defined VM_FOLDER goto scan
echo Drag a preset folder onto this launcher, or paste its path here.
set /p "VM_FOLDER=Preset folder: "
if not defined VM_FOLDER exit /b 1
:scan
set "VM_FOLDER=%VM_FOLDER:"=%"
%VM_PY% "%~dp0vm_preset_auditor.py" "%VM_FOLDER%\."
set "VM_RESULT=%errorlevel%"
echo.
pause
exit /b %VM_RESULT%
