# Решения по стеку задачи 3

15.11.2026. Стек согласован пользователем, глава 4 оформлена. Обоснование и альтернативы: [сравнительный отчёт](reports/Выбор%20стека%20сбора%20артефактов.md). Выбор определён; испытания интеграций относятся к задаче 4. Установленное сейчас ПО не является критерием. Python пригоден, Go выбран по интеграциям и поставке. Номера К1–К6 НИР №1 не меняются, в отчёте используются Т1–Т6.

## Конкретные зависимости и отказы

| Назначение | Выбранные import/module paths или инструмент | Почему этот путь |
| :-- | :-- | :-- |
| Язык и CLI | Go; `flag`, `context`, `time`, `sort`, `os/signal` | Один сборщик; Python требует отдельного окружения, Rust не даёт установленного преимущества для этой очереди |
| Docker | `net/http`, `net`, Unix socket; GET `/version`, `/info`, списков, inspect контейнера/образа, history; image export для доступной config при необходимости | Один HTTP-адаптер с сохранением тела. Docker SDK и автоматический CLI fallback не входят в минимум |
| CRI | `k8s.io/cri-api/pkg/apis/runtime/v1`, `google.golang.org/grpc`, `google.golang.org/protobuf/encoding/protojson` | Generated CRI v1 вместо crictl; сообщения хранятся как protojson API observation, не wire bytes |
| containerd | module `github.com/containerd/containerd/v2`; packages `.../client`, `.../pkg/namespaces`; API module `github.com/containerd/containerd/api` при прямых generated вызовах | Узкие Containers/Tasks/Snapshots/Images/Content; CRI не заменяет Content и snapshot context. Совместимость с embedded containerd проверяется |
| Kubernetes | `k8s.io/client-go/tools/clientcmd`, `k8s.io/client-go/rest`; `net/http` через `rest.TransportFor`; `k8s.io/api`, `k8s.io/apimachinery` для разбора сохранённой копии | Kubeconfig/TLS/auth без kubectl. Для Secret строгий HTTP вместо metadata client с полным fallback |
| Образы в registry | module `github.com/google/go-containerregistry`; packages `pkg/name`, `pkg/v1`, `pkg/v1/remote`, `pkg/authn` | GET descriptor/raw manifest и config, контроль платформы; crane/skopeo только ручная сверка |
| Файлы и хеши | `os`, `io`, `path/filepath`, `crypto/sha256`, `encoding/hex`, `encoding/json` | Прямое чтение журналов и /proc; временные файлы, потоковый SHA-256, повторная проверка |
| Upperdir | GNU tar Ubuntu через `os/exec`, без shell | Готовые явные xattrs/ACL/PAX вместо собственного извлечения metadata для archive/tar |
| YAML | module/import `go.yaml.in/yaml/v3` | Сопровождаемый v3 API, Node и ручная проверка закрытой схемы; старый gopkg.in путь не выбран |
| JCS | import `github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer`, `Transform`; module репозитория `github.com/cyberphone/json-canonicalization` | Конкретный пакет по исходнику с проверками дубликатов и UTF-16; нужен запуск выбранной ревизии |
| Анализ и вывод | Собственные структуры графа/окон; `encoding/json`, `html/template` | Четыре ограниченных вида правил; полный Sigma, YARA, plaso/Timesketch не обязательны |

Версии toolchain, модулей и зависимых API закрепляются в go.mod/go.sum **в задаче 4 после проверки совместимости**. client-go/api/apimachinery согласуются между собой и с сервером; major containerd client не выбирается только по нижней границе k3s. Число транзитивных зависимостей и размер бинарника не измерены. Функции и пути пакетов сверяются на закреплённых ревизиях, произвольный latest не является рецептом воспроизведения.

## Карта архитектуры и каталога

| Шесть компонентов | Средства |
| :-- | :-- |
| Координатор сбора | flag, YAML, context; фиксированная область, последовательная сортировка по ключу модели |
| Подсистема коллекторов пяти уровней | Docker HTTP, CRI/containerd, Kubernetes HTTP, Go filesystem, remote, GNU tar только для upperdir |
| Модуль целостности | sha256, jsoncanonicalizer; внешний корень, проверка оригиналов и цепочки |
| Хранилище артефактов | Локальные artifacts/, manifest.jsonl, custody.jsonl; каталоги 0700, файлы 0600 |
| Анализатор | Нормализаторы сохранённых копий, типизированный граф с интервалами, UTC timeline, ограниченные YAML-правила |
| Сборщик отчёта | JSON и статический HTML со встроенным CSS, без сервера и сетевых ресурсов |

| Тип, уровень | Основной путь и существенный предел |
| :-- | :-- |
| `host.proc`, хост | Go читает stat/status/cgroup/ns и boot_id; снимок неатомарен, identity PID проверяется |
| `host.audit`, хост | Go копирует auditd и ротации; полнота родства требует истории создания/завершения |
| `ctr.net`, runtime | Go читает tcp/tcp6/udp/udp6 из /proc установленного PID; данные всего net namespace |
| `ctr.upper`, runtime | Подтверждённый overlay backing path из Docker GraphDriver либо containerd snapshot metadata + mountinfo; GNU tar |
| `ctr.inspect`, runtime | Docker HTTP body либо CRI ContainerStatus + native контекст задачи; представления различаются |
| `ctr.logs`, runtime | Go: Docker json-file по подтверждённому LogPath, CRI по log_path, доступные ротации |
| `pod.spec`, оркестратор | Kubernetes HTTP, Pod вместе со status/UID/resourceVersion |
| `k8s.events`, оркестратор | events.k8s.io/v1 HTTP list, страницы и series без выдуманных времён |
| `k8s.audit`, оркестратор | Go копирует заранее включённый файловый audit backend |
| `k8s.objects`, оркестратор | HTTP: RBAC, ServiceAccount, workloads; Secret только строгие partial metadata |
| `img.meta`, образ | Docker inspect/history и доступная локальная config; containerd Images/Content по digest без pull. Недостающий локальный manifest отмечается |
| `img.registry`, образ/реестр | remote.Get, raw index/manifest/config; отдельное время разрешения ссылки и типы digest |
| `net.dns`, сеть | Go копирует CoreDNS stdout/ротации с CRI timestamps; Docker DNS этим автоматически не покрыт |

Базовый B: host.proc, ctr.inspect, pod.spec, k8s.events. Состав, ранги и профили из спецификации не меняются. Составной результат имеет перечень частей и ошибок: отсутствие требуемой части не маскируется статусом полного успеха. Частичные байты сохраняются с причиной и хешем; это не подтверждение полноты источника. Конкретное отображение частичности на уже имеющиеся статусы и cov проверяется при реализации без введения нового статуса модели.

## Контракты, определяющие реализацию

Для Secret одиночный GET: `Accept: application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1`; List: `Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1`. Нет обычного JSON fallback и `*/*`; 406 означает недоступность, полного повторного GET/List нет. Проверяются ответный Content-Type, kind PartialObjectMetadata/PartialObjectMetadataList и отсутствие data/stringData в элементах. Content-Type может быть обычным application/json, как в примере документации: это не разрешение полного fallback. [Первичная документация](https://kubernetes.io/docs/reference/using-api/api-concepts/#metadata-only-fetches) изменяема, negotiation конкретного сервера входит в gate. Аннотации не считаются гарантированно нечувствительными.

HTTP сохраняется до декодирования с Content-Type, Accept, API version, статусом и режимом decompression. Это тело ответа, не wire capture. Для CRI/containerd protojson маркируется сериализацией сообщения со схемой и опциями. OCI blobs сохраняются без JCS; отдельно фиксируются index, platform manifest, config, compressed layer digest и DiffID. JCS применяется только к записям манифеста: H0=SHA256(JCS(s)), Hi=SHA256(raw32(Hi-1)||JCS(mi)), без собственных hash-полей и JSONL newline. Корни сбора и анализа сохраняются снаружи.

Кандидат argv GNU tar: `[/usr/bin/tar, --create, --format=pax, --file=-, --xattrs, --xattrs-include=*, --acls, --numeric-owner, --directory=<проверенный-upperdir>, --, .]`. Это аргументы `exec.CommandContext`, не shell-строка. Без dereference/hard-dereference, ignore-failed-read, ignore-command-error и подавления предупреждений. Каталог результата находится вне upperdir; TAR_OPTIONS исключается из окружения адаптера, LC_ALL фиксируется. Записываются путь бинарника, version, argv, stderr, exit code/signal/timeout. Любой ненулевой код не считается полным успехом; предупреждения при нуле также проверяются на неполноту. Архив хешируется из stdout, частичная запись не переименовывается в готовый результат. Никакой распаковки специальных файлов на исследуемом узле.

Реализация загрузчика YAML ограничит базовые resolved types: map/seq/str/null/bool/int/float в JSON-совместимом профиле, строковые ключи и явную лексику скаляров. Пользовательские и явно указанные теги запрещены, в том числе explicit `!!str`; для различения используется TaggedStyle, а не запрет всех Node.Tag. Anchors/aliases, merge keys, дубликаты, несколько документов, неизвестные поля и невалидные сочетания отклоняются. Времена задаются строками. Правила: static/event с eq/in/exists и all/any/not; sequence в одной подтверждённой группе, разные события и строгий порядок; threshold count/distinct_count с >= и закрытым окном [t-window,t]. Это ограниченная адаптация Sigma; unknown, лимиты и неоднозначность сохраняются явно.

## Минимальный рецепт одной ВМ

1. Подготовить Ubuntu 24.04 LTS x86_64, cgroup2 и root-доступ. Начальная оценка: 4 vCPU, 8 ГиБ RAM, 80 ГиБ диска с запасом под артефакты. Это бюджет для первого запуска, не измеренный минимум или гарантия достаточности. Каталог `/srv/forensics` разместить вне runtime storage, проверить свободное место и синхронизацию времени.
2. Установить rootful Docker Engine, задать json-file и ротацию до сценария. Для первого проверяемого варианта выбрать classic overlay2 с доступным upperdir; не предполагать этот backend по умолчанию у любого нового Engine. Зафиксировать daemon config, `/var/run/docker.sock`, фактический data-root (обычно `/var/lib/docker`) и отдельный Docker containerd/socket, если он используется. При ином image store нужен отдельный gate, не угадывание пути.
3. Установить один k3s server со штатным containerd, без `--docker`: `/run/k3s/containerd/containerd.sock`, containerd namespace `k8s.io`, data-dir `/var/lib/rancher/k3s`, containerd storage обычно под `agent/containerd`. Фактические пути проверить по конфигурации. Docker и k3s не делят сокеты или data roots. Для k3s выбрать overlayfs snapshotter.
4. Сохранить flannel; при подготовке проверить отсутствие пересечений pod/service CIDR (обычно 10.42.0.0/16 и 10.43.0.0/16), Docker bridge pools и сети ВМ/VPN. При конфликте задать отдельные подсети до нагрузок. Docker storage, k3s storage, pod logs `/var/log/pods` и session storage учитывать отдельно. Не отключать firewall/авторизацию для демонстрации; проверить forward/NAT и доступность registry обоим runtime.
5. До сценария включить auditd с нужными syscall и lifecycle правилами, API audit Metadata с ротациями (например, `/var/lib/rancher/k3s/server/logs/audit.log`), CoreDNS log и сохранение CRI-времени. Создать read identity для конкретных API-ресурсов, kubeconfig хранить отдельно от сессии. GNU tar с xattrs/ACL обязателен для upper; CRIU не нужен обязательному набору.
6. Поднять локальный Distribution registry с постоянным томом и закреплённым image digest. Выбрать достижимый адрес ВМ:port и TLS/доверие отдельно для Docker и `/etc/rancher/k3s/registries.yaml`; не полагаться на одинаковый localhost в разных namespace. Предварительно загрузить тестовые образы в оба runtime. Сборщик не делает pull.
7. В задаче 4 закрепить Go и modules, собрать Linux/amd64, проверить динамические зависимости, SHA-256 бинарника, затем запустить проверки ниже. Команды установки и конфиги сохранить с фактическими версиями, не использовать неприкреплённый latest как рецепт повторения.

Зафиксировать: образ ОС/гипервизор, ядро/boot_id, cgroup и ФС/mount options (включая metacopy), Docker/API/storage/logging/retention, k3s/Kubernetes/containerd/runc/snapshotter, сокеты/namespace/data roots/CIDR, версии GNU tar и опционально CRIU, digest образов и платформы, audit/DNS policy и период, время/смещение, hash конфигов, Go/module graph, бинарник, правила/лимиты и нормализаторы. Секреты доступа и полный kubeconfig в provenance не включать. Официальные отправные инструкции: [Docker Ubuntu](https://docs.docker.com/engine/install/ubuntu/), [k3s](https://docs.k3s.io/quick-start), [audit](https://docs.k3s.io/security/hardening-guide).

## Проверки задачи 4 перед заявлением поддержки

| Gate | Условие приёмки |
| :-- | :-- |
| G1. Протоколы и Secret | Версии согласованы; сохранено HTTP тело до parse; Strict Get/List проверены на закреплённом сервере, 406 не вызывает полный запрос. Проверены kind/Content-Type, пагинация и отрицательный серверный ответ |
| G2. Runtime и upper resolver | На Docker и k3s доказана цепочка ID → task PID/starttime → backend/snapshot → доступный upperdir; остановленная цель, конфликт и неподдержанный backend дают причину |
| G3. GNU tar | Проверены symlink/hardlink, UID/GID, xattrs всех доступных namespace, ACL, char-device и xattr whiteouts, opaque и metacopy. Проверены ошибки чтения/изменение файла, exitcode/stderr и отсутствие dereference. Метаданные сравниваются в изолированной копии; полнота живого snapshot не заявляется |
| G4. Файлы и история | Ротации/усечение/исчезновение не теряются молча; CRI partial lines и timestamps разобраны; lifecycle audit достаточен либо происхождение неизвестно |
| G5. OCI | Multi-platform, смена тега, недоступный registry и отсутствующий локальный blob; сравниваются одинаковые типы digest, нет скрытого pull |
| G6. Целостность и анализ | Go JCS на сохранённых векторах/негативных входах; пять повреждений, внешний корень; повторный PID, два контейнера пода, unknown/ambiguity, равные времена, четыре вида правил, YAML-отказы и автономный HTML |
| G7. Завершение | Отмена HTTP/gRPC/tar и ошибка записи не оставляют штатный сбор; частичный результат не выдан за полный. Один Docker и один k3s сценарий проходят сквозной сбор/verify/analyze/report |

G3 при metacopy проверяет сохранение маркера и честное указание зависимости от lower, а не восстановление отсутствующих данных из upper. Неуспешный gate оформляется ограничением соответствующего адаптера, без подмены типа артефакта. НФТ-3 (5 %) относится к измерениям НИР №3; ориентир 60 с также пока не проверен.

Опция: `ctr.checkpoint` только allow_checkpoint + первичная цель + проверенная runtime/CRIU комбинация и отдельный доступ; Docker `Exit:false`, kubelet POST при поддержке. Restore и анализ памяти не добавляются. SQLite только будущий пересоздаваемый индекс. Отложены прежние шесть типов: ctr.fd, ctr.res, host.ebpf, host.journal, img.sbom, host.config. S3, Hubble/Cilium, pcap, YARA, полная Sigma и серверный поиск в минимальный стек не входят. Logs API/CLI выгрузки могут обсуждаться позже как явно маркированные альтернативы, не обязательный параллельный путь реализации.
