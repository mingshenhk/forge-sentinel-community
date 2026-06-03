@echo off
setlocal
python -m pip install -U pip
if errorlevel 1 exit /b 1
python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
python scripts\pull_semgrep_rules_and_build.py --out ..\forge-sentinel-community-with-semgrep-rules.zip
exit /b %errorlevel%
