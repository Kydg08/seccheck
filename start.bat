@echo off
rem Double-click to start, or drop a folder on this file.
chcp 65001 >nul
set "PYTHONPATH=%~dp0."
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python 3.11 or newer is required: https://www.python.org/downloads/
  pause
  exit /b 2
)
%PY% -m seccheck %*
set "RESULT=%ERRORLEVEL%"
if not defined CI pause
exit /b %RESULT%
