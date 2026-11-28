# Changes machine environment variables and restores them: disposable machines only.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ice_reports.ps1')
$fixture = Join-Path $env:COMPATIBILITY_OUTPUT 'environment'
New-Item -ItemType Directory -Force $fixture | Out-Null
Start-Transcript -Path (Join-Path $fixture 'native-proof.log') -Force
$installer = New-Object -ComObject WindowsInstaller.Installer
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
$manifest = $null
$path = $null
$names = @('GOMSI_ENV_SET', 'GOMSI_ENV_APPEND', 'GOMSI_ENV_PREPEND')
# unexpanded, as stored
function Get-Variable-Raw([string]$Name) { return $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') }
function Assert-Value([string]$Name, $Expected) {
  $actual = Get-Variable-Raw $Name
  if ($actual -cne $Expected) { throw "$Name is [$actual], expected [$Expected]" }
}
function Run-MSI([string]$Operation, [int]$Version, [string]$LogName) {
  $package = Join-Path $fixture "v$Version.msi"
  $log = Join-Path $fixture "$LogName.log"
  $p = Start-Process msiexec.exe -ArgumentList "/$Operation `"$package`" /qn /norestart /L*V `"$log`"" -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "$LogName failed: msiexec exit $($p.ExitCode); see $log" }
}
function Assert-Installed([int]$Version) {
  Assert-Value 'GOMSI_ENV_SET' $target
  Assert-Value 'GOMSI_ENV_APPEND' "C:\existing;$target"
  Assert-Value 'GOMSI_ENV_PREPEND' "$target;C:\existing"
  $entries = @((Get-Variable-Raw 'Path') -split ';' | Where-Object { $_ -ieq $target })
  if ($entries.Count -ne 1) { throw "PATH holds the install folder $($entries.Count) times: $(Get-Variable-Raw 'Path')" }
  if (-not (Get-Variable-Raw 'Path').StartsWith($path.TrimEnd(';'))) { throw 'PATH lost its previous value' }
  $products = @($installer.RelatedProducts($manifest.upgrade))
  if ($products.Count -ne 1 -or $products[0] -ne $manifest.codes[$Version - 1]) { throw "Expected exactly one v$Version product, got $products" }
}
try {
  go run ./internal/environmentfixture $fixture
  if ($LASTEXITCODE -ne 0) { throw 'Environment fixture generator failed' }
  $manifest = Get-Content (Join-Path $fixture 'manifest.json') -Raw | ConvertFrom-Json
  foreach ($version in @(1, 2)) {
    $iceLog = Join-Path $fixture "v$version-ice.log"
    & $env:UPB_MSIVAL2 (Join-Path $fixture "v$version.msi") $env:UPB_DARICE_CUB -f -l $iceLog
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $iceLog)) { throw "v$version full Darice failed" }
    if ((Read-IceReport $iceLog) -match '(?im)(\bICE\d+\b[^\r\n]*\bError\b|ICE Internal Error)') { throw "v$version ICE errors; see report" }
  }
  $target = (Join-Path ${env:ProgramFiles(x86)} $manifest.directory) + '\'
  if (@($installer.RelatedProducts($manifest.upgrade)).Count -ne 0) { throw 'Environment proof requires a fresh fixture state' }
  foreach ($name in $names) { if ($null -ne (Get-Variable-Raw $name)) { throw "$name already exists" } }
  $pathKind = $key.GetValueKind('Path')
  $path = Get-Variable-Raw 'Path'
  foreach ($name in $names) { $key.SetValue($name, 'C:\existing') }

  Run-MSI 'i' 1 'install'
  Assert-Installed 1
  Run-MSI 'i' 2 'upgrade'
  Assert-Installed 2
  Run-MSI 'fa' 2 'repair'
  Assert-Installed 2
  Run-MSI 'x' 2 'uninstall'
  Assert-Value 'GOMSI_ENV_SET' $null
  Assert-Value 'GOMSI_ENV_APPEND' 'C:\existing'
  Assert-Value 'GOMSI_ENV_PREPEND' 'C:\existing'
  if ((Get-Variable-Raw 'Path').TrimEnd(';') -cne $path.TrimEnd(';')) { throw "PATH not restored: $(Get-Variable-Raw 'Path')" }
  if (@($installer.RelatedProducts($manifest.upgrade)).Count -ne 0) { throw 'Uninstall left registered products' }
  Write-Host 'GO_MSI_ENVIRONMENT_NATIVE_OK'
} finally {
  if ($null -ne $manifest) {
    foreach ($code in $manifest.codes) {
      if ($installer.ProductState($code) -ne -1) { Start-Process msiexec.exe -ArgumentList "/x $code /qn /norestart" -Wait | Out-Null }
    }
  }
  if ($null -ne $path) {
    $key.SetValue('Path', $path, $pathKind)
    foreach ($name in $names) { $key.DeleteValue($name, $false) }
  }
  $key.Dispose()
  Stop-Transcript
}
