param(
    [Parameter(Mandatory = $true)]
    [string]$EvidenceDir
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $EvidenceDir)) {
    throw "Evidence directory not found: $EvidenceDir"
}

$hashFiles = Get-ChildItem -Path $EvidenceDir -Filter "*.sha256"
$checked = 0
$failed = 0

foreach ($hf in $hashFiles) {
    $target = $hf.FullName.Substring(0, $hf.FullName.Length - 7)
    if (-not (Test-Path $target)) {
        Write-Host "MISSING: $target"
        $failed++
        continue
    }
    $expected = (Get-Content $hf.FullName -Raw).Trim().ToUpperInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 $target).Hash.ToUpperInvariant()
    if ($expected -ne $actual) {
        Write-Host "MISMATCH: $target ($actual != $expected)"
        $failed++
    } else {
        Write-Host "OK: $(Split-Path -Leaf $target) [$actual]"
        $checked++
    }
}

Write-Host "SUMMARY: checked=$checked failed=$failed"
if ($failed -gt 0 -or $checked -eq 0) {
    exit 1
}
