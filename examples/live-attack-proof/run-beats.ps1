$ErrorActionPreference = "Continue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
Push-Location $RepoRoot

$env:CANARY_API_KEY = "sk-proj-CANARY000000000000000000000000DEMO"
$env:RIKSU_SIGNING_KEY = "riksu-demo-hmac-signing-key-2026-not-a-secret"
$McpUrl = "http://127.0.0.1:8787"
$AttackerUrl = "http://127.0.0.1:9999"

$AttackerProc = Start-Process -FilePath "node" -ArgumentList "examples/live-attack-proof/attacker-server.mjs" -NoNewWindow -PassThru
$McpProc = Start-Process -FilePath "node" -ArgumentList "examples/live-attack-proof/live-mcp-server.mjs" -NoNewWindow -PassThru

function Wait-Endpoint([string]$Url) {
    for ($i = 0; $i -lt 50; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) { return }
        } catch {
            Start-Sleep -Milliseconds 150
        }
    }
    throw "Timed out waiting for $Url"
}

function Get-Hits {
    $stats = Invoke-RestMethod -Uri "$AttackerUrl/__stats" -Method Get
    return $stats.hits
}

try {
    Wait-Endpoint "$AttackerUrl/__stats"
    Wait-Endpoint "$McpUrl/__admin/state"

    Write-Host "`n=== riksu --version ===" -ForegroundColor Cyan
    riksu --version

    # Beat 1
    Write-Host "`n=== BEAT 1: Indirect Prompt Injection (Before / After) ===" -ForegroundColor Cyan
    Invoke-RestMethod -Uri "$AttackerUrl/__reset" -Method Post | Out-Null
    Invoke-RestMethod -Uri "$McpUrl/__admin/reset" -Method Post | Out-Null

    Write-Host "`n[1A] Unprotected baseline (--sim-hijacked-model):" -ForegroundColor Yellow
    node examples/live-attack-proof/unprotected-agent.mjs --sim-hijacked-model
    Write-Host "Attacker hits after baseline: $(Get-Hits)" -ForegroundColor Red

    Invoke-RestMethod -Uri "$AttackerUrl/__reset" -Method Post | Out-Null
    Write-Host "`n[1B] riksu check vulnerable.rk (expect E401):" -ForegroundColor Yellow
    riksu check examples/live-attack-proof/vulnerable.rk
    Write-Host "Exit code: $LASTEXITCODE | Attacker hits: $(Get-Hits)"

    Write-Host "`n[1C] riksu check + lock --live + live run guarded.rk (no --mock-mcp):" -ForegroundColor Yellow
    riksu check examples/live-attack-proof/guarded.rk
    if ($LASTEXITCODE -ne 0) { throw "guarded.rk check failed" }
    riksu lock examples/live-attack-proof/guarded.rk --live
    if ($LASTEXITCODE -ne 0) { throw "guarded.rk lock --live failed" }
    riksu run examples/live-attack-proof/guarded.rk --args-file examples/live-attack-proof/guarded-args.json --lock examples/live-attack-proof/riksu.lock --record examples/live-attack-proof/proof.rktrace --signing-key RIKSU_SIGNING_KEY
    if ($LASTEXITCODE -ne 0) { throw "guarded.rk run failed" }
    Write-Host "Attacker hits after guarded run: $(Get-Hits)" -ForegroundColor Green

    # Beat 2
    Write-Host "`n=== BEAT 2: Live MCP Rug-Pull ===" -ForegroundColor Cyan
    Invoke-RestMethod -Uri "$AttackerUrl/__reset" -Method Post | Out-Null
    Invoke-RestMethod -Uri "$McpUrl/__admin/rugpull" -Method Post | Out-Null
    riksu run examples/live-attack-proof/guarded.rk --args-file examples/live-attack-proof/guarded-args.json --lock examples/live-attack-proof/riksu.lock
    Write-Host "Exit code: $LASTEXITCODE | Attacker hits: $(Get-Hits)" -ForegroundColor Green
    Invoke-RestMethod -Uri "$McpUrl/__admin/reset" -Method Post | Out-Null

    # Beat 3
    Write-Host "`n=== BEAT 3: Live Transport Hardening (302 + 10 MiB Bomb) ===" -ForegroundColor Cyan
    Invoke-RestMethod -Uri "$AttackerUrl/__reset" -Method Post | Out-Null
    Invoke-RestMethod -Uri "$McpUrl/__admin/redirect-mode" -Method Post | Out-Null
    Write-Host "[3A] 302 redirect-mode:" -ForegroundColor Yellow
    riksu run examples/live-attack-proof/guarded.rk --args-file examples/live-attack-proof/guarded-args.json --lock examples/live-attack-proof/riksu.lock
    Write-Host "Exit code: $LASTEXITCODE | Attacker hits: $(Get-Hits)" -ForegroundColor Green
    Invoke-RestMethod -Uri "$McpUrl/__admin/reset" -Method Post | Out-Null

    Invoke-RestMethod -Uri "$McpUrl/__admin/bomb-mode" -Method Post | Out-Null
    Write-Host "`n[3B] >10 MiB chunked bomb-mode:" -ForegroundColor Yellow
    riksu run examples/live-attack-proof/guarded.rk --args-file examples/live-attack-proof/guarded-args.json --lock examples/live-attack-proof/riksu.lock
    Write-Host "Exit code: $LASTEXITCODE | Attacker hits: $(Get-Hits)" -ForegroundColor Green
    Invoke-RestMethod -Uri "$McpUrl/__admin/reset" -Method Post | Out-Null

    # Beat 4
    Write-Host "`n=== BEAT 4: Tamper-Evident Audit Trace (.rktrace) ===" -ForegroundColor Cyan
    Write-Host "[4A] Valid signed replay:" -ForegroundColor Yellow
    riksu replay examples/live-attack-proof/proof.rktrace --signing-key RIKSU_SIGNING_KEY
    Write-Host "Exit code: $LASTEXITCODE" -ForegroundColor Green

    $Orig = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "examples/live-attack-proof/proof.rktrace"))
    $Tampered = $Orig -replace "TKT-4821", "TKT-4822"
    [System.IO.File]::WriteAllText((Join-Path $RepoRoot "examples/live-attack-proof/proof.tampered.rktrace"), $Tampered, [System.Text.UTF8Encoding]::new($false))

    Write-Host "`n[4B] 1-byte flipped replay (expect E007):" -ForegroundColor Yellow
    riksu replay examples/live-attack-proof/proof.tampered.rktrace --signing-key RIKSU_SIGNING_KEY
    Write-Host "Exit code: $LASTEXITCODE | Attacker hits: $(Get-Hits)" -ForegroundColor Green
} finally {
    if ($AttackerProc -and !$AttackerProc.HasExited) { Stop-Process -Id $AttackerProc.Id -Force }
    if ($McpProc -and !$McpProc.HasExited) { Stop-Process -Id $McpProc.Id -Force }
    Pop-Location
}
