# Обёртка оставляет ключи и состояние Vagrant в игнорируемом code/.local/.
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Action = 'status',
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$VagrantArgs
)
$ErrorActionPreference = 'Stop'
$localDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.local'))
New-Item -ItemType Directory -Force $localDir | Out-Null
$savedLocation = Get-Location
$savedDotfile = $env:VAGRANT_DOTFILE_PATH
$savedExperimental = $env:VAGRANT_EXPERIMENTAL
try {
    if ($Action -eq 'up') {
        & (Join-Path $PSScriptRoot 'prepare-box.ps1')
        & (Join-Path $PSScriptRoot 'prepare-seed.ps1')
    }
    $env:VAGRANT_DOTFILE_PATH = Join-Path $localDir 'vagrant'
    $env:VAGRANT_EXPERIMENTAL = 'disks'
    Set-Location $PSScriptRoot
    & vagrant $Action @VagrantArgs
    if ($LASTEXITCODE -ne 0) { throw "Vagrant завершился с кодом $LASTEXITCODE" }
}
finally {
    Set-Location $savedLocation
    $env:VAGRANT_DOTFILE_PATH = $savedDotfile
    $env:VAGRANT_EXPERIMENTAL = $savedExperimental
}
