# Воспроизводимая упаковка официального OVA Canonical для Vagrant.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$lock = Get-Content -Raw (Join-Path $PSScriptRoot 'image-lock.json') | ConvertFrom-Json
$localDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.local'))
$downloadDir = Join-Path $localDir 'downloads'
$stagingDir = Join-Path $localDir 'official-box'
New-Item -ItemType Directory -Force $downloadDir,$stagingDir | Out-Null
$ovaPath = Join-Path $downloadDir "noble-$($lock.box_version.Split('.')[0])-amd64.ova"
if (-not (Test-Path -LiteralPath $ovaPath)) {
    & curl.exe --fail --location --retry 2 --connect-timeout 20 --output $ovaPath $lock.ova_url
    if ($LASTEXITCODE -ne 0) { throw "Загрузка OVA не завершена: $($lock.ova_url)" }
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ovaPath).Hash.ToLowerInvariant() -ne $lock.ova_sha256) {
    throw 'SHA-256 OVA не совпадает с image-lock.json. Неполный файл нужно заменить полной загрузкой.'
}
$boxPath = Join-Path $downloadDir "ubuntu-24.04-$($lock.box_version)-virtualbox.box"
if (-not (Test-Path -LiteralPath $boxPath)) {
    & tar.exe -xf $ovaPath -C $stagingDir $lock.ovf_member $lock.disk_member
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка извлечения официального OVA' }
    Copy-Item -LiteralPath (Join-Path $stagingDir $lock.ovf_member) -Destination (Join-Path $stagingDir 'box.ovf')
    [IO.File]::WriteAllText((Join-Path $stagingDir 'metadata.json'), '{"provider":"virtualbox","architecture":"amd64"}', [Text.UTF8Encoding]::new($false))
    $temporaryBox = "$boxPath.partial"
    & tar.exe -cf $temporaryBox -C $stagingDir box.ovf $lock.disk_member metadata.json
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка упаковки Vagrant-box' }
    Move-Item -LiteralPath $temporaryBox -Destination $boxPath
}
$boxHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $boxPath).Hash.ToLowerInvariant()
$metadata = @{
    name = $lock.box_name
    versions = @(@{
        version = $lock.box_version
        providers = @(@{
            name = 'virtualbox'; architecture = 'amd64'; default_architecture = $true
            url = ([Uri]$boxPath).AbsoluteUri; checksum_type = 'sha256'; checksum = $boxHash
        })
    })
}
[IO.File]::WriteAllText((Join-Path $localDir 'official-box-metadata.json'), ($metadata | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
Write-Output "Официальный OVA проверен, локальный box готов: SHA-256 $boxHash"
