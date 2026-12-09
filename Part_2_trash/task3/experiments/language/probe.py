"""Малые функциональные пробы. Только стандартная библиотека, без установки пакетов."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
import zipapp

BASE = Path(__file__).resolve().parent


def decode(data):
    if b'\x00' in data:
        return data.decode('utf-16-le', errors='replace').lstrip('\ufeff')
    return data.decode('utf-8', errors='replace')


def command(args, timeout=12):
    start = time.monotonic()
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, shell=False)
        return dict(argv=args, exit_code=p.returncode, stdout=decode(p.stdout),
                    stderr=decode(p.stderr), elapsed_s=time.monotonic()-start)
    except subprocess.TimeoutExpired as e:
        return dict(argv=args, timeout_s=timeout, stdout=decode(e.stdout or b''),
                    stderr=decode(e.stderr or b''), elapsed_s=time.monotonic()-start)


def save(name, result):
    (BASE / name).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')


def inventory():
    names = ['python', 'py', 'go', 'rustc', 'cargo', 'docker', 'wsl', 'kubectl',
             'k3s', 'kind', 'minikube', 'ssh', 'VBoxManage', 'qemu-system-x86_64']
    commands = [[sys.executable, '--version'], ['py', '-0p'], ['wsl', '--list', '--verbose'],
                ['wsl', '--status'], ['wsl', '--version'], ['docker', 'version'],
                ['docker', 'context', 'show'], ['kubectl', 'version', '--client', '-o', 'json']]
    result = dict(local_time=datetime.now().astimezone().isoformat(),
                  utc_time=datetime.now(timezone.utc).isoformat(), platform=platform.platform(),
                  executable=sys.executable, python=sys.version,
                  paths={n: shutil.which(n) for n in names},
                  commands=[command(a) for a in commands if shutil.which(a[0])])
    # Только метаданные существующего exe. Docker Desktop не запускается.
    ps = [ 'powershell.exe', '-NoProfile', '-Command',
           "(Get-Item -LiteralPath 'C:/Program Files/Docker/Docker/Docker Desktop.exe').VersionInfo | Select-Object ProductVersion,FileVersion | ConvertTo-Json" ]
    if os.name == 'nt':
        result['desktop_file_version'] = command(ps)
    save('environment.json', result)
    print(json.dumps({'inventory_saved': True, 'paths': result['paths']}, ensure_ascii=False))


async def cancel_probe():
    # Синтетический процесс без потомков. READY исключает гонку со временем запуска.
    p = await asyncio.create_subprocess_exec(sys.executable, '-I', '-c',
        "import time; print('READY', flush=True); time.sleep(30)",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    await asyncio.wait_for(p.stdout.readline(), timeout=5)
    started = time.monotonic()
    expired = False
    try:
        await asyncio.wait_for(p.wait(), timeout=0.2)
    except asyncio.TimeoutError:
        expired = True
    alive_after_timeout = p.returncode is None
    if alive_after_timeout:
        p.kill()
    await asyncio.wait_for(p.wait(), timeout=5)
    return dict(timeout_s=0.2, timeout_observed=expired,
                alive_after_wait_timeout=alive_after_timeout,
                explicit_kill_and_wait_completed=p.returncode is not None,
                returncode=p.returncode, elapsed_after_ready_s=time.monotonic()-started,
                scope='Один синтетический процесс Windows, без дерева потомков и SDK')


def functional():
    source = BASE / 'payload.bin'
    target = BASE / 'saved.bin'
    temporary = BASE / 'saved.bin.part'
    block = bytes(range(256)) * 256
    count = 256  # 16 MiB, детерминированная синтетика
    expected = hashlib.sha256()
    with source.open('wb') as out:
        for _ in range(count):
            out.write(block)
            expected.update(block)
    h = hashlib.sha256()
    size = 0
    max_chunk = 0
    with source.open('rb') as inp, temporary.open('wb') as out:
        while chunk := inp.read(65536):
            out.write(chunk)
            h.update(chunk)
            size += len(chunk)
            max_chunk = max(max_chunk, len(chunk))
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, target)
    with target.open('rb') as inp:
        reread = hashlib.file_digest(inp, 'sha256').hexdigest()
    stream = dict(bytes=size, block_bytes=65536, max_read_chunk=max_chunk,
                  expected=expected.hexdigest(), during_write=h.hexdigest(), reread=reread,
                  matches=expected.hexdigest() == h.hexdigest() == reread,
                  finalized=target.exists() and not temporary.exists(),
                  memory_measurement='Не измерялась; ограничен размер чтения, не RSS процесса')
    cancel = asyncio.run(cancel_probe())
    # Самодостаточная проба упаковки, а не развёртывание прототипа.
    app = BASE / 'zipapp_source'
    app.mkdir(exist_ok=True)
    (app / '__main__.py').write_text(
        "import hashlib,json; print(json.dumps({'sha256_abc':hashlib.sha256(b'abc').hexdigest()}))\n",
        encoding='utf-8')
    archive = BASE / 'sha_probe.pyz'
    zipapp.create_archive(app, archive)
    deployed = command([sys.executable, '-I', '-S', str(archive)])
    expected_abc = hashlib.sha256(b'abc').hexdigest()
    deployment = dict(archive=str(archive), bytes=archive.stat().st_size,
                      interpreter_required=True, installed_packages=False,
                      invocation=deployed,
                      matches=deployed.get('exit_code') == 0 and
                      json.loads(deployed['stdout'])['sha256_abc'] == expected_abc,
                      linux_deployment='Не проверено: Linux-среды остановлены')
    result = dict(local_time=datetime.now().astimezone().isoformat(), python=sys.version,
                  platform=platform.platform(), streaming=stream, cancellation=cancel,
                  packaging=deployment, benchmark=False,
                  jcs='Не проверено, стандартный json.dumps не считается реализацией RFC 8785')
    save('results.json', result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    # Удаляются только три синтетических файла с фиксированными именами внутри BASE.
    for path in [source, target, temporary]:
        if path.exists():
            path.unlink()
    assert stream['matches'] and stream['finalized']
    assert cancel['timeout_observed'] and cancel['alive_after_wait_timeout']
    assert cancel['explicit_kill_and_wait_completed'] and deployment['matches']


if __name__ == '__main__':
    if sys.argv[1:] == ['inventory']:
        inventory()
    elif sys.argv[1:] == ['functional']:
        functional()
    else:
        raise SystemExit('Использование: py -3.11 probe.py inventory|functional')
