param(
  [int]$Workers = 4,
  [string]$InDir = "R:\acexbe_smoke\out_fast\samples",
  [string]$WorkRoot = "R:\acexbe_mp",
  [int]$Port = 12345,
  [int]$TimeoutMs = 2000,
  [int]$InitTimeoutMs = 30000,
  [string]$MemLimit = "off"
)

$ErrorActionPreference = "Stop"
$fuzzer = "f:\antigravity\Jackalope\build\examples\acexbe_dbf\Release\fuzzer_xbase.exe"
$harness = "f:\antigravity\Jackalope\build\examples\acexbe_dbf\Release\acexbe_dbf_harness.exe"

if (-not (Test-Path $fuzzer)) { throw "Missing $fuzzer" }
if (-not (Test-Path $harness)) { throw "Missing $harness" }
if (-not (Test-Path $InDir)) { throw "Missing InDir $InDir" }

New-Item -ItemType Directory -Path "$WorkRoot\scratch", "$WorkRoot\logs" -Force | Out-Null

$procs = @()
for ($i = 0; $i -lt $Workers; $i++) {
  $outDir = "$WorkRoot\out_w$i"
  New-Item -ItemType Directory -Path $outDir -Force | Out-Null

  $argsList = @(
    "-xbase", "-nthreads", "1", "-minimize_samples",
    "-memlimited", $MemLimit,
    "-in", $InDir,
    "-out", $outDir,
    "-t1", "$InitTimeoutMs", "-t", "$TimeoutMs",
    "-iterations", "10000", "-delivery", "shmem",
    "-instrument_module", "ACEXBE.DLL",
    "-target_module", "acexbe_dbf_harness.exe",
    "-target_method", "fuzz", "-nargs", "1",
    "-persist", "-loop"
  )

  if ($i -eq 0) {
    $argsList += @("-start_server", "127.0.0.1:$Port")
  } else {
    $argsList += @("-server", "127.0.0.1:$Port")
  }

  $argsList += @("--", $harness, "-q", "--scratch-dir", "$WorkRoot\scratch", "-m", "@@")

  $p = Start-Process -FilePath $fuzzer `
    -ArgumentList $argsList `
    -RedirectStandardOutput "$WorkRoot\logs\w${i}_stdout.txt" `
    -RedirectStandardError "$WorkRoot\logs\w${i}_stderr.txt" `
    -PassThru -NoNewWindow
  $procs += $p
  Write-Output "[+] Started worker #$i (PID=$($p.Id), role=$(if ($i -eq 0) {'server'} else {'client'}), out=$outDir)"
  if ($i -eq 0) { Start-Sleep -Seconds 2 }
}

Write-Output "[+] All $Workers workers launched. Logs in $WorkRoot\logs\"
Write-Output "    To stop all: Stop-Process -Id $($procs.Id -join ', ') -Force"
