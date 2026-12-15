# Проверка часов лаборатории. Коррекция выполняется только с -SetTime.
[CmdletBinding()]
param([switch]$SetTime)
$ErrorActionPreference = 'Stop'
$localDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.local'))
$sshConfig = Join-Path $localDir 'ssh-config'
$hostBefore = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$guestBefore = & ssh.exe -F $sshConfig default 'date -u +%s'
if ($LASTEXITCODE -ne 0) { throw 'Не удалось проверить часы ВМ' }
$hostAfter = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$offset = [long]$guestBefore - [long](($hostBefore + $hostAfter) / 2)
if ($SetTime -and [Math]::Abs($offset) -gt 2) {
    $target = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    & ssh.exe -F $sshConfig default "sudo date -u -s '@$target'" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось установить часы ВМ' }
}
$guestAfter = & ssh.exe -F $sshConfig default 'date -u +%s'
if ($LASTEXITCODE -ne 0) { throw 'Не удалось повторно проверить часы' }
$finalOffset = [long]$guestAfter - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$result = [ordered]@{
    checked_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    reference = 'Windows UTC clock via SSH; second resolution'
    initial_offset_seconds = $offset
    initial_roundtrip_seconds = $hostAfter - $hostBefore
    correction_requested = [bool]$SetTime
    final_offset_seconds = $finalOffset
}
$json = $result | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $localDir 'clock-check.json'), $json, [Text.UTF8Encoding]::new($false))
Write-Output $json
if ([Math]::Abs($finalOffset) -gt 5) { throw 'Расхождение часов больше 5 с. До сценария выполнить sync-clock.ps1 -SetTime.' }
