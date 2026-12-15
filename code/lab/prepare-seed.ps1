# NoCloud ISO средствами Windows IMAPI2, без установки Windows ADK.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$localDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.local'))
$seedDir = Join-Path $localDir 'cloud-init'
$isoPath = Join-Path $localDir 'cloud-init.iso'
if (Test-Path -LiteralPath $isoPath) { return }
New-Item -ItemType Directory -Force $seedDir | Out-Null
$vagrantCommand = Get-Command vagrant.exe -ErrorAction Stop
$vagrantRoot = Split-Path (Split-Path $vagrantCommand.Source)
$publicKeyPath = Join-Path $vagrantRoot 'embedded/gems/gems/vagrant-2.4.9/keys/vagrant.pub'
if (-not (Test-Path -LiteralPath $publicKeyPath)) { throw 'Не найден стандартный открытый SSH-ключ Vagrant 2.4.9' }
$publicKeys = Get-Content -Encoding UTF8 -LiteralPath $publicKeyPath | Where-Object { $_.Trim() }
$keyYaml = ($publicKeys | ForEach-Object { '      - ' + $_.Trim() }) -join "`n"
$userData = @"
#cloud-config
users:
  - name: vagrant
    shell: /bin/bash
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
$keyYaml
ssh_pwauth: false
disable_root: true
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
"@
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $seedDir 'user-data'), ($userData + "`n"), $utf8)
[IO.File]::WriteAllText((Join-Path $seedDir 'meta-data'), "instance-id: nir-forensics-20261017`nlocal-hostname: nir-forensics`n", $utf8)
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class NirIsoWriter {
    public static void Save(object input, string path) {
        var stream = (IStream)input;
        var count = Marshal.AllocHGlobal(4);
        try {
            using (var output = new FileStream(path, FileMode.CreateNew)) {
                byte[] buffer = new byte[65536];
                while (true) {
                    stream.Read(buffer, buffer.Length, count);
                    int read = Marshal.ReadInt32(count);
                    if (read == 0) break;
                    output.Write(buffer, 0, read);
                }
            }
        } finally { Marshal.FreeHGlobal(count); }
    }
}
'@
$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3
$image.VolumeName = 'cidata'
$image.Root.AddTree($seedDir, $false)
$result = $image.CreateResultImage()
[NirIsoWriter]::Save($result.ImageStream, $isoPath)
Write-Output 'Подготовлен NoCloud ISO для первоначального SSH-доступа.'
