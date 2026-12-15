# Подготовка базовой ВМ

Стенд П1: Ubuntu Server 24.04 amd64 в VirtualBox под управлением Vagrant. Статус указан в `../../docs/development-plan.md`, фактические параметры после проверки ВМ в `lab-configuration.md`.

## Образ и размещение

Используется официальный OVA Canonical от 17.10.2026. Источник и SHA-256 закреплены в `../lab/image-lock.json`. `prepare-box.ps1` проверяет OVA и упаковывает его OVF и VMDK в локальный box `nir/ubuntu-24.04`, версия `20261017.0`. Метаданные box с SHA-256 создаются в `.local/`. Хеш упаковки не заменяет проверку исходного OVA; байты упаковки могут зависеть от версии tar и метаданных файлов.

Официальный cloud-image не содержит пользователя Vagrant. `prepare-seed.ps1` создаёт NoCloud ISO средствами Windows IMAPI2. На первом старте cloud-init создаёт пользователя `vagrant` с sudo и стандартными открытыми ключами Vagrant. Затем Vagrant заменяет начальный ключ индивидуальным. Парольный вход SSH и вход root отключены. Windows ADK, Python и дополнительные плагины не требуются. Подготовка ISO рассчитана на обнаруженный Vagrant 2.4.9.

ВМ: 4 vCPU, 8192 МиБ ОЗУ, основной динамический диск 80 ГиБ, без GUI. Диски находятся в стандартной папке VirtualBox на SSD, вне репозитория. SSH доступен через `127.0.0.1:22242`; общая папка отключена. Ключи, состояние Vagrant, ISO и загрузки находятся в игнорируемом `code/.local/`.

`base.sh` устанавливает Go 1.27.5 с проверкой SHA-256 официального архива и базовые инструменты. Состав пакетов указан в сценарии. Runtime и политика аудита настраиваются в П2. Go не обновляется автоматически; версии пакетов Ubuntu фиксируются после развёртывания. Закрепление образа не гарантирует неизменность apt-репозиториев.

## Запуск из корня репозитория

Нужны VirtualBox, Vagrant 2.4.9, Windows OpenSSH (`ssh`, `scp`) и `tar`. PowerShell-сценарии хранятся в UTF-8 с BOM для Windows PowerShell 5.1; shell-сценарии используют LF.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 up --provider virtualbox
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 validate
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 status
```

`up` сначала подготавливает локальный box и seed ISO. Для запуска настроенной ВМ можно добавить `--no-provision`. Встроенное изменение диска включается через `VAGRANT_EXPERIMENTAL=disks` только для процесса; предупреждение Vagrant об экспериментальном механизме ожидаемо. Плагин изменения диска не устанавливается.

Обёртка задаёт `VAGRANT_DOTFILE_PATH=code/.local/vagrant`. Использовать её нужно для всех операций с этой ВМ. ExecutionPolicy применяется только к процессу локального сценария, системная политика PowerShell не меняется. Глобальные параметры VirtualBox и существующие ВМ не изменяются.

Если загрузка OVA не работает, скачать файл по `ova_url` из `image-lock.json` в `code/.local/downloads/noble-20261017-amd64.ova` и повторить `up`. При частичной загрузке или несовпадении хеша сценарий остановится. Такой файл нужно заменить полной загрузкой. Проверку SHA-256 не отключать.

## Передача исходников и проверка

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/sync-code.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 ssh -c 'bash /home/vagrant/nirs/code/lab/scripts/check-base.sh'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 reload
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 ssh -c 'bash /home/vagrant/nirs/code/lab/scripts/check-base.sh'
```

Исходники передаются в `/home/vagrant/nirs/code` на Linux-ФС гостя. В архив входят незакоммиченные исходники; `.local/`, `bin/` и локальное состояние Vagrant исключены. Старые файлы в ВМ автоматически не удаляются, что нужно учитывать перед чистой сборкой. Go-модуль системы появится в П3; проверка П1 использует временную программу. Сессии находятся в `/home/vagrant/nir-sessions`, права 0700.

`check-base.sh` проверяет ОС, архитектуру, CPU, cgroup v2, SSH, права, сборку и запуск Go-программы и выводит ресурсы. Дополнительно проверить 80 ГиБ диска и расширение корневой ФС через `lsblk` и `df`. При необходимости расширения сначала определить устройство и разметку; не изменять раздел по предполагаемому имени.

## Базовое состояние

После проверки и перезапуска сохранить остановленное исходное состояние:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 halt
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 snapshot save p1-base
powershell.exe -NoProfile -ExecutionPolicy Bypass -File code/lab/lab.ps1 up --no-provision
```

Восстановление снимка откатывает данные ВМ. Перед ним выгрузить нужные сессии. Снимок ВМ служит для возврата лаборатории и не является checkpoint контейнера. Снимки занимают дополнительное место на SSD.

П1 завершён только после успешных проверок SSH и Go после перезапуска, проверки ресурсов и сохранения базового состояния. Валидация Vagrantfile сама по себе не закрывает П1.
