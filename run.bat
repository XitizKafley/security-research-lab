@echo off
title Security Research Lab
cd /d "%~dp0"
echo Starting Security Research Lab UI...
echo Your browser will open http://127.0.0.1:8765
where py >nul 2>nul
if %errorlevel%==0 (
  py app.py
) else (
  python app.py
)
if %errorlevel% neq 0 (
  echo.
  echo Python was not found. Install Python 3 from https://www.python.org/downloads/
  echo Then double-click run.bat again.
  pause
)
