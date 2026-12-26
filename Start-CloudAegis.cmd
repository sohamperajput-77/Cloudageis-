@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 goto fallback
py -3.12 -V >nul 2>&1
if errorlevel 1 goto anypy
py -3.12 setup_local.py %*
goto done
:anypy
py -3 setup_local.py %*
goto done
:fallback
python setup_local.py %*
:done
if not errorlevel 1 exit /b 0
echo CloudAegis could not start. Check the message above and README.md.
if "%~1"=="" pause
exit /b 1
