# Avvia i 4 validatori NEXUS come processi OS distinti (V1..V4 sulle porte 9001..9004)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
cargo build -p validator-node

$exe = Join-Path $PSScriptRoot "target\debug\validator-node.exe"
$nodes = @(
  @{ id = "V1"; addr = "127.0.0.1:9001"; seed = "11" },
  @{ id = "V2"; addr = "127.0.0.1:9002"; seed = "12" },
  @{ id = "V3"; addr = "127.0.0.1:9003"; seed = "13" },
  @{ id = "V4"; addr = "127.0.0.1:9004"; seed = "14" }
)

foreach ($n in $nodes) {
  Start-Process -FilePath $exe -ArgumentList "--id $($n.id) --addr $($n.addr) --seed $($n.seed)"
  Write-Output "Started $($n.id) on http://$($n.addr)"
}
