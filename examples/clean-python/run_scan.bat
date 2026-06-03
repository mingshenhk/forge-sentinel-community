@echo off
cd /d %~dp0..\..
forge-sentinel scan --path examples\clean-python --no-llm --ruleset community-full --formats md,json,sarif
