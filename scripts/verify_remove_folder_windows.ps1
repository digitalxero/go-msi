$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ice_reports.ps1')
$fixture = Join-Path $env:COMPATIBILITY_OUTPUT 'removefolder'
New-Item -ItemType Directory -Force $fixture | Out-Null
Start-Transcript -Path (Join-Path $fixture 'native-proof.log') -Force
$installer = New-Object -ComObject WindowsInstaller.Installer
$package = Join-Path $fixture 'removefolder.msi'
$manifest = $null
$vendor = $null
$redirect = $null
function Run-MSI([string]$Operation, [string]$LogName, [string]$Properties = '') {
  $log = Join-Path $fixture "$LogName.log"
  $p = Start-Process msiexec.exe -ArgumentList "/$Operation `"$package`" /qn /norestart $Properties /L*V `"$log`"" -Wait -PassThru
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
  $directory = Join-Path $env:LOCALAPPDATA 'Programs' $manifest.directory
  if (Test-Path -LiteralPath $directory) { throw 'RemoveFolder proof requires a fresh fixture state' }
  $vendor = $directory
  $root = Join-Path $vendor 'Product'
  $marker = 'HKCU:\Software\GoMSIRemoveFolder'

  # The folders exist before the install, as after a roaming profile download.
  foreach ($name in 'empty', 'kept') { New-Item -ItemType Directory -Force (Join-Path $root $name) | Out-Null }
  Set-Content -LiteralPath (Join-Path $root 'kept\user.txt') -Value 'user data'
  Run-MSI 'i' 'mixed-install'
  if (-not (Test-Path -LiteralPath (Join-Path $root 'payload.txt'))) { throw 'Default payload missing' }
  if ((Get-ItemPropertyValue $marker DefaultParent) -ne '1') { throw 'Default cleanup marker missing' }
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
  if (Test-Path -LiteralPath $vendor) { throw 'Default empty vendor folder remains' }

  # Uninstall must recover the redirect from HKCU without a command-line override.
  New-Item -ItemType Directory -Path $vendor | Out-Null
  $redirect = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
  $product = Join-Path $redirect 'Product'
  New-Item -ItemType Directory -Force (Join-Path $product 'empty') | Out-Null
  Run-MSI 'i' 'redirect-install' "INSTALLFOLDER=`"$product`""
  if (-not (Test-Path -LiteralPath (Join-Path $product 'payload.txt'))) { throw 'Redirected payload missing' }
  if ((Get-ItemProperty $marker).DefaultParent) { throw 'Redirect installed default cleanup marker' }
  if (Get-ChildItem -Force -LiteralPath $vendor) { throw 'Redirect used the default vendor folder' }
  Run-MSI 'x' 'redirect-uninstall'
  if (Test-Path -LiteralPath $product) { throw 'Redirected product or its empty child remains' }
  if (-not (Test-Path -LiteralPath $vendor -PathType Container)) { throw 'Removed unused default vendor folder' }
  Write-Host 'NATIVE_REDIRECT_PRESERVES_DEFAULT_VENDOR_OK'
  if (-not (Test-Path -LiteralPath $env:LOCALAPPDATA)) { throw 'LocalAppData was removed' }
  if ($installer.ProductState($manifest.code) -ne -1) { throw 'Uninstall left a registered product' }
  Write-Host 'GO_MSI_REMOVE_FOLDER_NATIVE_OK'
} finally {
  if ($null -ne $manifest -and $installer.ProductState($manifest.code) -ne -1) {
    Start-Process msiexec.exe -ArgumentList "/x $($manifest.code) /qn /norestart" -Wait | Out-Null
  }
  if ($null -ne $redirect) { Remove-Item -LiteralPath $redirect -Recurse -Force -ErrorAction SilentlyContinue }
  if ($null -ne $vendor) { Remove-Item -LiteralPath $vendor -Recurse -Force -ErrorAction SilentlyContinue }
  Stop-Transcript
}
