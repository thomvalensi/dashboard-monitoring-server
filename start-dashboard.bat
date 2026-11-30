@echo off
setlocal
cd /d "%~dp0" || exit /b 1
python "%~dp0server_dashboard.py"
exit /b %errorlevel%
