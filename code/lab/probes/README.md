# Технические пробы интерфейсов П2

Отдельный Go-модуль лабораторных проб, не реализация шести компонентов. Основной Go-модуль системы создаётся в `code/` на П3. Здесь закреплены проверенные зависимости; модуль собирается в Linux, бинарник размещается в игнорируемом `.local/`.

```sh
cd /home/vagrant/nirs/code/lab/probes
go build -o ../../.local/p2-api-probe .
sudo ../../.local/p2-api-probe CONTAINER_ID /home/vagrant/nirs/code/.local/p2/k3s/first
```

Контейнер должен быть создан сценарием `setup-k3s-fixture.sh`. Проба читает CRI v1, containerd Tasks/Containers/Snapshots/Images/Content и проверяет исходные байты локальных OCI-документов. Сообщение CRI сохраняется через protojson с `UseProtoNames=true`, а не как транспортные байты. В namespace `k8s.io` upperdir сопоставляется с `/proc/PID/mountinfo`.

Для Kubernetes используется транспорт client-go и строгий Accept для `PartialObjectMetadata`/`PartialObjectMetadataList`. Проверяются отсутствие `data`/`stringData`, ответ 406 на неподдерживаемое представление без полного повторного запроса и 403 при недостаточном RBAC. Администраторские credentials используются из локального kubeconfig и в результаты не записываются. Для отрицательного RBAC используется impersonation синтетической учётной записи `nir-p2:reader`.

Registry-проверка через go-containerregistry сравнивает локальную конфигурацию контейнерного образа с конфигурацией той же платформы в Docker Hub. Это совпадение config, а не проверка дерева контейнера или доказательство отсутствия компрометации.

Проверка JCS на опубликованных векторах именно закреплённой ревизии (данные уже находятся в кеше загруженного модуля):

```sh
../../.local/p2-api-probe jcs-vectors /home/vagrant/go/pkg/mod/github.com/cyberphone/json-canonicalization@v0.0.0-20261011152517-32a48195b9b2/testdata
```

Проверены шесть пар input/output побайтово. Кеш зависимостей и копии чужих тестовых данных в репозиторий не включаются. Проверка YAML здесь подтверждает загрузку дерева Node; закрытая схема и семантическая проверка дескриптора относятся к П3.
