$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ice_reports.ps1')
$fixture = Join-Path $env:COMPATIBILITY_OUTPUT 'ice80'
New-Item -ItemType Directory -Force $fixture | Out-Null
Start-Transcript -Path (Join-Path $fixture 'native-proof.log') -Force
try {
  go run ./internal/ice80fixture $fixture
  if ($LASTEXITCODE -ne 0) { throw 'ICE80 fixture generator failed' }
  $cases = Get-Content (Join-Path $fixture 'manifest.json') -Raw | ConvertFrom-Json
  foreach ($case in $cases) {
    $log = Join-Path $fixture "$($case.name)-ice.log"
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
    & $env:UPB_MSIVAL2 (Join-Path $fixture "$($case.name).msi") $env:UPB_DARICE_CUB -f -l $log
    $exit = $LASTEXITCODE
    $report = Read-IceReport $log
    if ($report -match 'ICE Internal Error') { throw "$($case.name): ICE internal error" }
    $errors = @($report -split "`r?`n" | Where-Object { $_ -match '^\s*ICE\d+\s+ERROR\b' })
    $ice80 = @($errors | Where-Object { $_ -match '^\s*ICE80\s' })
    # MsiVal2 exits non-zero when it reports errors.
    if (($case.expected -eq 0) -ne ($exit -eq 0)) { throw "$($case.name): MsiVal2 exit $exit; report: $report" }
    if ($errors.Count -ne $ice80.Count) { throw "$($case.name): unexpected non-ICE80 errors: $report" }
    if ($ice80.Count -ne $case.expected -or $case.native -ne $case.expected) {
      throw "$($case.name): expected $($case.expected) ICE80 errors, Darice $($ice80.Count), native $($case.native); report: $report"
    }
    Write-Host "ICE80 $($case.name): expected=$($case.expected) darice=$($ice80.Count) native=$($case.native)"
  }
  if (@($cases).Count -ne 6) { throw 'Expected six ICE80 cases' }
  Write-Host 'GO_MSI_ICE80_NATIVE_OK'
} finally {
  Stop-Transcript
}
