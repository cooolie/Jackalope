param(
  [int]$Workers = 2,
  [string]$InDir = (Join-Path $PSScriptRoot "corpus"),
  [string]$WorkRoot = (Join-Path $env:TEMP "acexbe_mp"),
  [int]$Port = 12345,
  [int]$TimeoutMs = 3000,
  [int]$InitTimeoutMs = 90000,
  [int]$ServerUpdateSec = 15,
  [string]$MemLimit = "off",
  [switch]$Resume,
  [switch]$Wait
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$fuzzer = Join-Path $repoRoot "build\examples\acexbe_dbf\Release\fuzzer_xbase.exe"
$harness = Join-Path $repoRoot "build\examples\acexbe_dbf\Release\acexbe_dbf_harness.exe"

if (-not (Test-Path $fuzzer)) { throw "Missing $fuzzer" }
if (-not (Test-Path $harness)) { throw "Missing $harness" }
if (-not $Resume -and -not (Test-Path $InDir)) { throw "Missing InDir $InDir" }

New-Item -ItemType Directory -Path "$WorkRoot\scratch", "$WorkRoot\logs", "$WorkRoot\server_out" -Force | Out-Null

# 1. Start dedicated CoverageServer (Jackalope -start_server only serves coverage sync)
$srvArgs = @("-start_server", "127.0.0.1:$Port", "-out", "$WorkRoot\server_out")
if ($Resume) { $srvArgs += "-resume" }
$srv = Start-Process -FilePath $fuzzer `
  -ArgumentList $srvArgs `
  -RedirectStandardOutput "$WorkRoot\logs\server_stdout.txt" `
  -RedirectStandardError "$WorkRoot\logs\server_stderr.txt" `
  -PassThru -NoNewWindow
Write-Output "[+] Started CoverageServer (PID=$($srv.Id), addr=127.0.0.1:$Port, out=$WorkRoot\server_out)"
Start-Sleep -Seconds 1

# 2. Start $Workers fuzzing worker processes
$procs = @($srv)
for ($i = 0; $i -lt $Workers; $i++) {
  $outDir = "$WorkRoot\out_w$i"
  New-Item -ItemType Directory -Path $outDir -Force | Out-Null

  $inArg = if ($Resume) { "-" } else { $InDir }
  $argsList = @(
    "-xbase", "-nthreads", "1", "-minimize_samples", "-generate_unwind",
    "-memlimited", $MemLimit,
    "-in", $inArg,
    "-out", $outDir,
    "-server", "127.0.0.1:$Port",
    "-server_update_interval", "$ServerUpdateSec",
    "-t1", "$InitTimeoutMs", "-t", "$TimeoutMs",
    "-iterations", "10000", "-delivery", "shmem",
    "-instrument_module", "ACEXBE.DLL",
    "-target_module", "acexbe_dbf_harness.exe",
    "-target_method", "fuzz", "-nargs", "1",
    "-persist", "-loop"
  )
  if ($Resume) { $argsList += "-resume" }
  $argsList += @("--", $harness, "-q", "--scratch-dir", "$WorkRoot\scratch", "-m", "@@")

  $p = Start-Process -FilePath $fuzzer `
    -ArgumentList $argsList `
    -RedirectStandardOutput "$WorkRoot\logs\w${i}_stdout.txt" `
    -RedirectStandardError "$WorkRoot\logs\w${i}_stderr.txt" `
    -PassThru -NoNewWindow
  $procs += $p
  Write-Output "[+] Started worker #$i (PID=$($p.Id), out=$outDir)"
}

Write-Output "[+] CoverageServer + $Workers workers launched. Logs in $WorkRoot\logs\"
Write-Output "    To stop all: Stop-Process -Id $($procs.Id -join ', ') -Force"

if ($Wait) {
  Wait-Process -Id $procs.Id
}
