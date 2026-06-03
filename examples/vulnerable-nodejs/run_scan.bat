@echo off
cd /d %~dp0..\..
forge-sentinel scan --path examples\vulnerable-nodejs --no-llm --ruleset community-full --formats md,json,sarif
