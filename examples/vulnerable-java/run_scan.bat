@echo off
cd /d %~dp0..\..
forge-sentinel scan --path examples\vulnerable-java --no-llm --ruleset community-full --formats md,json,sarif
