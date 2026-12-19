$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptDir "..")).Path
$userHome = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($env:HOME) { $env:HOME } else { [Environment]::GetFolderPath("UserProfile") }
$cargoHome = if ($env:CARGO_HOME -and $env:CARGO_HOME.Trim() -ne "") { $env:CARGO_HOME.Trim() } else { Join-Path $userHome ".cargo" }

$manifestPath = Join-Path $repoRoot "playground\wasm\Cargo.toml"
$builtWasm = Join-Path $repoRoot "playground\wasm\target\wasm32-unknown-unknown\release\riksu_wasm.wasm"
$destWasm = Join-Path $repoRoot "playground\riksu_wasm.wasm"

$sep = [string][char]0x1F
$flags = @(
  "--remap-path-prefix=$userHome=/user",
  "--remap-path-prefix=$cargoHome=/cargo",
  "--remap-path-prefix=$repoRoot=/riksu"
)

$prevRustflags = $env:RUSTFLAGS
$prevEncoded = $env:CARGO_ENCODED_RUSTFLAGS

try {
  Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
  $env:CARGO_ENCODED_RUSTFLAGS = $flags -join $sep

  Write-Host "Building riksu-wasm (wasm32-unknown-unknown, release, path-remapped)..."
  & cargo build --manifest-path $manifestPath --target wasm32-unknown-unknown --release
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  if ($null -ne $prevRustflags) { $env:RUSTFLAGS = $prevRustflags } else { Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue }
  if ($null -ne $prevEncoded) { $env:CARGO_ENCODED_RUSTFLAGS = $prevEncoded } else { Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue }
}

Copy-Item -Path $builtWasm -Destination $destWasm -Force

$bytes = [System.IO.File]::ReadAllBytes($destWasm)
$text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes).ToLowerInvariant()

$needles = New-Object System.Collections.Generic.List[string]
foreach ($n in @("c:\users\", "/users/", "/home/", "\desktop\", "/desktop/")) {
  $needles.Add($n)
}

if ($env:USERNAME -and $env:USERNAME.Trim().Length -ge 3) {
  $needles.Add($env:USERNAME.Trim().ToLowerInvariant())
}

if ($userHome) {
  $profileLeaf = Split-Path -Leaf $userHome
  if ($profileLeaf -and $profileLeaf.Trim().Length -ge 3) {
    $lowerLeaf = $profileLeaf.Trim().ToLowerInvariant()
    if (-not $needles.Contains($lowerLeaf)) {
      $needles.Add($lowerLeaf)
    }
  }
}

$leaks = New-Object System.Collections.Generic.List[string]
foreach ($needle in $needles) {
  if ($text.Contains($needle)) {
    $leaks.Add($needle)
  }
}

$sizeBytes = $bytes.Length
$sizeKb = [Math]::Round($sizeBytes / 1024, 2)

if ($leaks.Count -gt 0) {
  Write-Error "FAIL: Local path/identity leak(s) detected in ${destWasm}: $($leaks -join ', ')"
  exit 1
}

Write-Host "PASS: 0 path/identity leaks in playground/riksu_wasm.wasm"
Write-Host "Size: $sizeBytes bytes ($sizeKb KB)"
