$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ice_reports.ps1')
$fixture = Join-Path $env:COMPATIBILITY_OUTPUT 'removefolder'
New-Item -ItemType Directory -Force $fixture | Out-Null
Start-Transcript -Path (Join-Path $fixture 'native-proof.log') -Force
$installer = New-Object -ComObject WindowsInstaller.Installer
$package = Join-Path $fixture 'removefolder.msi'
$manifest = $null
$root = $null
function Run-MSI([string]$Operation, [string]$LogName) {
  $log = Join-Path $fixture "$LogName.log"
  $p = Start-Process msiexec.exe -ArgumentList "/$Operation `"$package`" /qn /norestart /L*V `"$log`"" -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "$LogName failed: msiexec exit $($p.ExitCode); see $log" }
}
try {
  go run ./internal/removefolderfixture $fixture
  if ($LASTEXITCODE -ne 0) { throw 'RemoveFolder fixture generator failed' }
  $manifest = Get-Content (Join-Path $fixture 'manifest.json') -Raw | ConvertFrom-Json
  $iceLog = Join-Path $fixture 'ice.log'
  & $env:UPB_MSIVAL2 $package $env:UPB_DARICE_CUB -f -l $iceLog
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $iceLog)) { throw 'Full Darice failed' }
  # ICE91 warns about any file in a per-user folder; errors are not accepted
  if ((Read-IceReport $iceLog) -match '(?im)(\bICE\d+\b[^\r\n]*\bError\b|ICE Internal Error)') { throw 'ICE errors; see report' }
  $directory = Join-Path $env:LOCALAPPDATA $manifest.directory
  if (Test-Path -LiteralPath $directory) { throw 'RemoveFolder proof requires a fresh fixture state' }
  $root = $directory

  # The folders exist before the install, as after a roaming profile download.
  foreach ($name in 'empty', 'kept') { New-Item -ItemType Directory -Force (Join-Path $root $name) | Out-Null }
  Set-Content -LiteralPath (Join-Path $root 'kept\user.txt') -Value 'user data'
  Run-MSI 'i' 'mixed-install'
  Run-MSI 'x' 'mixed-uninstall'
  if (Test-Path -LiteralPath (Join-Path $root 'payload.txt')) { throw 'Uninstall left the payload' }
  if (Test-Path -LiteralPath (Join-Path $root 'empty')) { throw 'Existing empty folder was not removed' }
  if ((Get-Content -LiteralPath (Join-Path $root 'kept\user.txt')) -cne 'user data') { throw 'User file was not preserved' }
  Write-Host 'NATIVE_REMOVE_FOLDER_REMOVES_EMPTY_KEEPS_NONEMPTY_OK'

  Remove-Item -LiteralPath (Join-Path $root 'kept\user.txt')
  New-Item -ItemType Directory -Force (Join-Path $root 'empty') | Out-Null
  Run-MSI 'i' 'empty-install'
  Run-MSI 'x' 'empty-uninstall'
  if (Test-Path -LiteralPath $root) { throw "Existing empty folders remain: $((Get-ChildItem -LiteralPath $root -Recurse).FullName)" }
  if (-not (Test-Path -LiteralPath $env:LOCALAPPDATA)) { throw 'LocalAppData was removed' }
  if ($installer.ProductState($manifest.code) -ne -1) { throw 'Uninstall left a registered product' }
  Write-Host 'GO_MSI_REMOVE_FOLDER_NATIVE_OK'
} finally {
  if ($null -ne $manifest -and $installer.ProductState($manifest.code) -ne -1) {
    Start-Process msiexec.exe -ArgumentList "/x $($manifest.code) /qn /norestart" -Wait | Out-Null
  }
  if ($null -ne $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
  Stop-Transcript
}
