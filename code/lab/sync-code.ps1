# Передача текущих исходников, включая незакоммиченные файлы, на Linux-ФС.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$codeDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$localDir = Join-Path $codeDir '.local'
New-Item -ItemType Directory -Force $localDir | Out-Null
$configPath = Join-Path $localDir 'ssh-config'
$sshConfig = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'lab.ps1') ssh-config
if ($LASTEXITCODE -ne 0) { throw 'Не удалось получить настройки SSH' }
$sshConfig = @($sshConfig | Where-Object { $_ -notmatch '^==>' })
if (-not ($sshConfig -match '^Host ')) { throw 'Vagrant не вернул конфигурацию SSH' }
[IO.File]::WriteAllLines($configPath, [string[]]$sshConfig, [Text.UTF8Encoding]::new($false))
$archivePath = Join-Path $localDir 'source.tar.gz'
& tar.exe -czf $archivePath --exclude './.local' --exclude './bin' --exclude './lab/.vagrant' -C $codeDir .
if ($LASTEXITCODE -ne 0) { throw 'Не удалось упаковать исходники' }
& scp.exe -F $configPath $archivePath 'default:/tmp/nir-source.tar.gz'
if ($LASTEXITCODE -ne 0) { throw 'Не удалось передать исходники' }
& ssh.exe -F $configPath default 'mkdir -p /home/vagrant/nirs/code && tar -xzf /tmp/nir-source.tar.gz -C /home/vagrant/nirs/code && rm /tmp/nir-source.tar.gz'
if ($LASTEXITCODE -ne 0) { throw 'Не удалось распаковать исходники в ВМ' }
Write-Output 'Исходники переданы в /home/vagrant/nirs/code. Старые файлы автоматически не удаляются.'
