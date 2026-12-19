# Optional Windows PowerShell equivalent of examples/pre-commit.
# Place in .git/hooks/pre-commit.ps1 and call it from a .git/hooks/pre-commit shim,
# or run it manually before committing:
#   powershell -ExecutionPolicy Bypass -File .git/hooks/pre-commit.ps1

$ErrorActionPreference = "Stop"

$SkillDir = if ($env:SECURITY_SHADOW_DIR) { $env:SECURITY_SHADOW_DIR } else { Join-Path $HOME ".claude\skills\security-shadow" }
$Scope = Join-Path $SkillDir "scripts\shadow_scope.py"

if (-not (Test-Path $Scope)) {
    Write-Error "security-shadow: scope script not found at $Scope (set SECURITY_SHADOW_DIR)"
    exit 0
}

$Py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { $null }
if (-not $Py) {
    Write-Error "security-shadow: python not found; skipping hook"
    exit 0
}

& $Py $Scope --staged --fail-on high --no-history
$Status = $LASTEXITCODE

if ($Status -eq 3) {
    Write-Error "security-shadow: staged changes triggered the high-severity gate. Fix or re-stage, or bypass with --no-verify."
    exit 1
} elseif ($Status -ne 0) {
    Write-Error "security-shadow: scope scan failed (exit $Status); run manually for details."
    exit 0
}
exit 0
