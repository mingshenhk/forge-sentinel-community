param(
  [string]$Source = "",
  [switch]$SkipValidate,
  [switch]$StrictValidate,
  [switch]$SkipTests,
  [string]$Out = "..\forge-sentinel-community-with-semgrep-rules.zip"
)

$ErrorActionPreference = "Stop"
python -m pip install -U pip
python -m pip install -r requirements.txt

$argsList = @("scripts\pull_semgrep_rules_and_build.py", "--out", $Out)
if ($Source -ne "") { $argsList += @("--source", $Source) }
if ($SkipValidate) { $argsList += "--skip-validate" }
if ($StrictValidate) { $argsList += "--strict-validate" }
if ($SkipTests) { $argsList += "--skip-tests" }
python @argsList
