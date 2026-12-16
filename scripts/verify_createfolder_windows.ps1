# Invoked by the regression harness under both the runner and a standard user.
param(
  [Parameter(Mandatory)][string]$Fixture,
  [Parameter(Mandatory)][ValidateSet('machine','user')][string]$Scope
)
$ErrorActionPreference = 'Stop'
$installer = New-Object -ComObject WindowsInstaller.Installer
$manifest = Get-Content (Join-Path $Fixture "folders-$Scope.json") -Raw | ConvertFrom-Json
$base = if ($Scope -eq 'user') { $env:LOCALAPPDATA } else { $env:ProgramFiles }
$root = Join-Path $base $manifest.directory
$data = Join-Path $root 'Application Data'
$cache = Join-Path $data 'Cache'
$keep = Join-Path $data 'Keep'
$notes = Join-Path $keep 'User notes.txt'
$nested = Join-Path $keep 'User subdirectory'
$retired = Join-Path $data 'Retired'
$added = Join-Path $data 'Added'

function Get-FolderMarkers([int]$Version) {
  $path = Join-Path $Fixture "folders-$Scope-v$Version.msi"
  $database = $installer.OpenDatabase($path, 0)
  $view = $database.OpenView('SELECT `ComponentId` FROM `Component`')
  # Windows PowerShell can emit COM method results into the pipeline.
  # Only the ComponentId from each fetched row belongs in the marker list.
  [void]$view.Execute()
  while ($record = $view.Fetch()) {
    [string]$record.StringData(1)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
  }
  [void]$view.Close()
  [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
  [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)
}

function Invoke-FolderMSI([int]$Version, [string]$Phase) {
  $package = Join-Path $Fixture "folders-$Scope-v$Version.msi"
  $log = Join-Path $Fixture "folders-$Scope-$Phase.log"
  $operation = if ($Phase -eq 'uninstall') { '/x' } else { '/i' }
  $arguments = "$operation `"$package`" /qn /norestart /L*V `"$log`""
  if ($Phase -eq 'repair') { $arguments += ' REINSTALL=ALL REINSTALLMODE=amus' }
  $p = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "$Scope $Phase failed with exit code $($p.ExitCode), see $log" }
  $products = @($installer.RelatedProducts($manifest.upgrade))
  if ($Phase -eq 'uninstall') {
    if ($products.Count -ne 0) { throw "$Scope uninstall left a registered product" }
  } elseif ($products.Count -ne 1 -or $products[0] -ne $manifest.codes[$Version - 1]) {
    throw "Expected only $Scope v$Version registered after $Phase, got $products"
  }
  if ($Scope -eq 'user') {
    foreach ($name in ($markers[1] + $markers[2] | Sort-Object -Unique)) {
      $value = [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\go-msi\Folders', $name, $null)
      if ($Phase -ne 'uninstall' -and $markers[$Version] -contains $name) {
        if ($value -isnot [int] -or $value -ne 1) { throw "Missing folder key path $name after $Phase" }
      } elseif ($null -ne $value) {
        throw "Stale folder key path $name after $Phase"
      }
    }
  }
}

function Assert-EmptyDirectory([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "Missing folder $Path" }
  if (@(Get-ChildItem -LiteralPath $Path -Force).Count -ne 0) { throw "Unexpected content in $Path" }
}
function Assert-UserContent {
  if ([IO.File]::ReadAllText($notes) -cne 'preserve me') { throw "User file changed in $keep" }
  Assert-EmptyDirectory $nested
}

if ((Test-Path -LiteralPath $root) -or @($installer.RelatedProducts($manifest.upgrade)).Count -ne 0) {
  throw "Folder proof requires a fresh $Scope fixture"
}
try {
  # Simulate an empty folder already present after a profile was copied.
  if ($Scope -eq 'user') {
    $markers = @{}
    foreach ($version in 1, 2) {
      $markers[$version] = @(Get-FolderMarkers $version)
      if ($markers[$version].Count -ne 3) {
        throw "Expected three user folder owners in v$version, got $($markers[$version].Count)"
      }
    }
    [IO.Directory]::CreateDirectory($retired) | Out-Null
  }
  Invoke-FolderMSI 1 'install'
  Assert-EmptyDirectory $cache
  Assert-EmptyDirectory $keep
  Assert-EmptyDirectory $retired
  if (Test-Path -LiteralPath $added) { throw 'v2 folder already present in v1' }

  [IO.File]::WriteAllText($notes, 'preserve me')
  [IO.Directory]::CreateDirectory($nested) | Out-Null
  [IO.Directory]::Delete($cache)
  Invoke-FolderMSI 1 'repair'
  Assert-EmptyDirectory $cache
  Assert-UserContent

  Invoke-FolderMSI 2 'upgrade'
  Assert-EmptyDirectory $cache
  Assert-EmptyDirectory $added
  if (Test-Path -LiteralPath $retired) { throw 'Upgrade left the retired empty folder' }
  Assert-UserContent

  Invoke-FolderMSI 2 'uninstall'
  foreach ($path in @($cache, $retired, $added)) {
    if (Test-Path -LiteralPath $path) { throw "Uninstall left $path" }
  }
  Assert-UserContent
  # Only the proof's own data should remain. Never recursively delete a target.
  [IO.File]::Delete($notes)
  foreach ($path in @($nested, $keep, $data, $root)) { [IO.Directory]::Delete($path) }
  Write-Host "GO_MSI_CREATEFOLDER_NATIVE_OK scope=$Scope"
} finally {
  foreach ($code in $manifest.codes) {
    if ($installer.ProductState($code) -eq 5) {
      Start-Process msiexec.exe -ArgumentList "/x $code /qn /norestart" -Wait | Out-Null
    }
  }
}
