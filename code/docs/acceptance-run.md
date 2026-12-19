# Повторение П10 в VirtualBox

Исходное состояние для установки прототипа представляет собой остановленный снимок `p2-ready`. Он содержит Ubuntu 24.04, Go 1.27.5, Docker с образом нагрузки, k3s и настройку аудита. В нём ещё нет основного модуля, CLI и сессий прототипа. Подготовка самой ВМ описана в [П1](lab-setup.md) и [П2](p2-compatibility.md). Для загрузки модулей и чтения закреплённых документов Docker Hub нужен доступ в сеть.

## Изолированная копия

Выполнять из корня репозитория в PowerShell. В примере рабочая ВМ запущена и свободна. Если она выключена, не выполнять savestate и последующее возобновление. Для каждого нового испытания выбрать свободное имя копии и порт. Не запускать одновременно два экземпляра с идентичностью узла. Снимки и диски остаются вне Git.

```powershell
$vb = 'C:/Program Files/Oracle/VirtualBox/VBoxManage.exe'
$name = 'nir-p10-repeat'
$mac = (& $vb showvminfo nir-forensics --machinereadable |
  Select-String '^macaddress1=').ToString().Split('"')[1]
& $vb clonevm nir-forensics --snapshot p2-ready --name $name --mode machine --register
& $vb modifyvm $name --natpf1 delete ssh
& $vb modifyvm $name --natpf1 "ssh,tcp,127.0.0.1,22243,,22" --macaddress1 $mac
& $vb snapshot $name take clean-p2
& $vb controlvm nir-forensics savestate
& $vb startvm $name --type headless
```

После каждой команды проверять код завершения. В netplan адрес интерфейса закреплён по MAC. Новый автоматически выданный MAC оставляет гостя без SSH. В первом испытании снимок копии создан до исправления MAC, поэтому после его восстановления параметр сети задавался повторно. Обёртка Vagrant управляет основной ВМ. Для копии используется тот же ключ с явным портом 22243.

```powershell
$cfg = 'code/.local/ssh-config'
ssh.exe -p 22243 -F $cfg default 'hostname; date -u; go version; sudo docker ps -a'
[DateTime]::UtcNow
tar.exe -czf code/.local/p10-source.tar.gz --exclude './.local' --exclude './bin' --exclude './lab/.vagrant' -C code .
scp.exe -P 22243 -F $cfg code/.local/p10-source.tar.gz default:p10-source.tar.gz
ssh.exe -p 22243 -F $cfg default
```

## Сборка и технические проверки в госте

Проверить часы до испытаний. Нужны Python 3.12 с yaml и jsonschema, jq, GNU time, tar, unzip, ACL и xattrs. В проверенном снимке они присутствуют. Пустые каталоги модулей и сборки исключают зависимость от кешей проб П2.

```bash
set -e
mkdir ~/p10
tar -xzf ~/p10-source.tar.gz -C ~/p10
cd ~/p10
export GOMODCACHE=$HOME/p10/.local/modules GOCACHE=$HOME/p10/.local/cache
python3 -c 'import yaml,jsonschema'
go mod download
go mod verify
CGO_ENABLED=0 go build -trimpath -o bin/nirctl ./cmd/nirctl
bin/nirctl version
bash lab/check-p10-validation.sh
go test -count=1 ./...
go vet ./...
go test -race ./...

go test -c -o bin/docker.test ./internal/dockercollect
. lab/versions.env
(cd internal/dockercollect && sudo env NIR_P5_TEST_IMAGE="$BASE_IMAGE" ../../bin/docker.test -test.run 'TestContainerRemovedAfterDiscovery|TestSlowDockerBody' -test.v)
sudo bash lab/check-p5-parallel.sh
sudo bash lab/check-p6.sh
sudo python3 lab/check-p10.py docker

sudo bash lab/scripts/runtime-mode.sh k3s
sudo bash lab/scripts/setup-k3s-fixture.sh
sleep 15
sudo bash lab/check-p7.sh
# Подставить каталог из строки «Результаты» предыдущего сценария.
sudo bash lab/check-p10-integrity.sh .local/p7-XXXXXXXX/receipt.json
sudo python3 lab/check-p10.py k3s
# Подставить каталог только что завершённого прогона k3s.
sudo python3 lab/check-p10-pods.py .local/p10-k3s-XXXXXXXX
sudo bash lab/scripts/runtime-mode.sh docker
```

Порядок блоков Docker и k3s можно менять после переключения runtime. Запускать на выделенной ВМ без других нагрузок. Подготовка намеренно создаёт записи аудита и запрос DNS до измерений. П7 ожидает ротации kubelet в обоих контейнерах. Если ротации ещё не появились, дождаться их и повторить проверку. П5 с выключенным журналом ожидает код 1 от verify, сценарий проверяет его сам.

Сценарий П10 выводит рабочий путь под .local. Файлы metrics.json, observation.json и summary.json содержат измерения, сверку состояния и счётчики. Пути к отчётам из issued.json заданы относительно session из full-1.json. Для полного verify после отчёта нужен report-root.json. Оригинальный корень сбора допускает проверку префикса. Нагрузка k3s считается готовой только после появления в журнале CoreDNS запроса с уникальным именем. Запрос к отсутствующему сервису ожидаемо даёт NXDOMAIN. При отсутствии записи сценарий повторяет проверку до трёх раз, затем завершает работу с ошибкой. В П10 проверяется привязка хотя бы одной стадии pods/exec к UID текущего пода по интервалу без выбора контейнера. Для повторения проверки детерминизма и отрицательных сценариев П8–П9 использовать [инструкцию анализа](analysis.md) и [проверку отчётов](report.md), подставив новые пути квитанций П7 и П6.

### Проверка ФТ-3.3

[Критерий и результаты](ft33.md) учитывают отдельно чтение, завершение сохранения и переход к следующей задаче.

После завершения проверок П8 и П9 в режиме Docker выполнить `bash lab/check-p10-timeout.sh` из корня модуля. Сценарий трижды запускает тест от root без нагрузки, затем ещё трижды во время пересборки с детектором гонок в отдельном кеше. Журналы и временный кеш остаются в .local. Не совмещать с измерениями П10.

## Возврат

Перед остановкой проверить `systemctl is-active apt-daily-upgrade.service` и `systemd-inhibit --list`. Если Ubuntu устанавливает пакеты, дождаться завершения или сохранить состояние ВМ вместе с памятью. После выхода из SSH остановить только копию. Перед снимком дождаться poweroff при обычном выключении или saved при сохранении памяти. Сохранить результаты в отдельной точке перед откатом. Не применять restore к рабочей ВМ.

```powershell
# В обычном случае использовать acpipowerbutton и дождаться poweroff.
# При выполняющемся обновлении применён вариант с сохранением памяти.
& $vb controlvm $name savestate
& $vb showvminfo $name --machinereadable | Select-String '^VMState='
& $vb snapshot $name take verified-p10
& $vb snapshot $name restore clean-p2
& $vb modifyvm $name --macaddress1 $mac
& $vb startvm $name --type headless
ssh.exe -p 22243 -F $cfg default 'test ! -e ~/p10 && systemctl is-active docker && ! systemctl is-active k3s && sudo docker ps -a && date -u'
& $vb controlvm $name acpipowerbutton
```

После выключения копии запустить ранее сохранённую рабочую ВМ через `& $vb startvm nir-forensics --type headless`. Сверить часы с UTC Windows, SSH, состояние служб и список контейнеров. При расхождении часов рабочей ВМ использовать [проверку и коррекцию часов](../lab/sync-clock.ps1) до новых сборов.
