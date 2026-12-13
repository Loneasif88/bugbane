@echo off
cd /d "%~dp0"
set "TARGET=%~1"
if "%TARGET%"=="" set /p TARGET=Enter the project folder to scan: 
python -m bugbane "%TARGET%" --html "%~dp0report.html" --json "%~dp0report.json"
pause
