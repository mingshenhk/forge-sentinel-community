@echo off
cd /d %~dp0..\..
forge-sentinel scan --path examples\vulnerable-iac --no-llm --ruleset community-full --formats md,json,sarif
