@echo off
setlocal
cd /d "%~dp0"

set "PY="
if exist "%~dp0.venv\Scripts\python.exe" (
  "%~dp0.venv\Scripts\python.exe" -c "import sys" 1>nul 2>nul && set "PY=%~dp0.venv\Scripts\python.exe"
)
if not defined PY if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "PY=%LocalAppData%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LocalAppData%\Programs\Python\Python313\python.exe" set "PY=%LocalAppData%\Programs\Python\Python313\python.exe"
if not defined PY set "PY=py -3"

%PY% -c "import psutil, webview" 1>nul 2>nul
if errorlevel 1 (
  echo Installing requirements...
  %PY% -m pip install -r "%~dp0requirements.txt"
  if errorlevel 1 exit /b 1
)

%PY% -m tcpview %*
endlocal
