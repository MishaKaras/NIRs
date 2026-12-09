# Выбор стека сбора артефактов: runtime, хост и Kubernetes

Исследовательская заметка для синтеза задачи 3 НИР №2. Это результат документарного сравнения, а не реализация и не глава отчёта. Срез исследования: 15.11.2026 по дате рабочей сессии. Для всех внешних ссылок ниже дата обращения: 15.11.2026. Даты публикации и номера версий на изменяемых сайтах нельзя выводить из часов локальной среды. Ветки `main` и `master` ниже обозначают просмотренный исходник, но не закреплённый релиз будущего прототипа.

Прочитаны корневой `AGENTS.md`, `Part_2/CLAUDE.md`, актуальные `Part_2/1chap.typ`, `Part_2/2chap.typ`, научные записи `Part_2/references.bib` и назначенная инструкция `deep-research/references/researcher.md`. Исторические task1 заметки основанием не служат. Запись ограничена этим файлом. Файлы отчёта и спецификация не изменялись.

Границы: Linux-ВМ, Docker Engine и одноузловой k3s/containerd; каталог из 13 обязательных типов и опциональный `ctr.checkpoint`. Из него здесь исследуются способы доступа к runtime, `ctr.inspect`, `ctr.upper`, `ctr.logs`, `host.proc`, `host.audit` и получение объектов Kubernetes, включая Secret. `ctr.net` затрагивается только для разграничения namespace и контейнера. Реестр, образ, анализ и хранение относятся к соседним исследованиям. Шесть отложенных типов не возвращаются. Наличие программ на текущем ПК не является критерием выбора. Стенд можно развернуть на другом ПК; локальные контейнерные пробы и замеры не проводились.

## 1. Какой минимальный стек доступа выбрать и по каким критериям?

### Краткий вывод

Рекомендуется единый сборщик на Go с тремя адаптерами: Docker HTTP API через Unix socket для сохранения тела ответа, CRI v1 gRPC для состояния контейнеров и небольшой native containerd адаптер для недостающего контекста задачи и snapshotter, Kubernetes HTTP через транспорт client-go. `docker`, `crictl` и `kubectl` остаются явно обозначенными резервными исполнителями. Это инженерный вывод по приведённым ниже свойствам, а не результат измерения скорости языков или библиотек.

### Подтверждённые сведения

Научные основания критериев, уже присутствующие в bib:

| Критерий | Основание и применимость |
|---|---|
| К1. Получение нужного объекта, а не похожего представления | `mishra2022contain4n6`: CONTAIN4n6 систематически исследует контейнерные артефакты и способы их получения. Работа обосновывает сравнение по составу свидетельств, но не выбор актуальной версии SDK. [Статья издателя, DOI 10.1186/s13677-022-00303-8](https://link.springer.com/article/10.1186/s13677-022-00303-8) |
| К2. Уровень доступа и полнота доступных следов | `schmid2025limits`: исследуются ограничения криминалистического доступа к контейнерным приложениям. Проверены авторское выступление и название; издательская страница вернула 403, полный текст через неё не прочитан. Здесь источник используется только для постановки критерия ограничений доступа. [Материалы авторов IMF 2025](https://www.imf-conference.org/downloads/07-Limits%20to%20the%20Forensic%20Analysis%20of%20Container%20Applications%20in%20Cloud%20Environments.pdf), [DOI](https://doi.org/10.1145/3765629) |
| К3. Сохранение контейнерного контекста и основания связей | `deng2024conprov`: ConProv рассматривает container-aware provenance для расследования атак. Это основание сохранять идентификаторы и контекст, а не основание добавлять eBPF в обязательный каталог. [Официальная программа ACSAC и аннотация](https://www.acsac.org/2024/program/final/s230.html), DOI 10.1109/ACSAC63791.2024.00024 |
| К4. Воздействие и условность checkpoint | `gharaibeh2024don`: ConPoint исследует извлечение свидетельств из контрольных точек. Его результаты нельзя выдавать за длительность checkpoint на нашем стенде. [Репозиторий университета авторов](https://repository.lsu.edu/eecs_pubs/2326/), DOI 10.1145/3664476.3670895 |

К5, сопровождаемость официальных интерфейсов, и К6, трудоёмкость реализации одним студентом, являются инженерными критериями данного выбора. Им не приписываются научно измеренные веса. Сначала проверяется соответствие извлекаемого объекта и ограничениям; удобство разработки сравнивается среди допустимых вариантов.

Docker официально предлагает Go и Python SDK. Сам Engine предоставляет версионированный HTTP API. Поэтому SDK и собственный небольшой HTTP адаптер обращаются к одному сервису; SDK не даёт особого доступа к исходным файлам. [Docker SDK](https://docs.docker.com/reference/api/engine/sdk/), [зафиксированная спецификация API v1.45 в Moby v26.1.0](https://raw.githubusercontent.com/moby/moby/v26.1.0/docs/api/v1.45.yaml).

Для Kubernetes существуют официально поддерживаемые клиентские библиотеки разных языков. Go не является единственным допустимым языком. client-go предоставляет типизированный доступ и средства REST, а его матрица совместимости отдельно описывает соответствие возможностей клиента и сервера. [Официальный список клиентов](https://kubernetes.io/docs/reference/using-api/client-libraries/), [client-go](https://github.com/kubernetes/client-go#compatibility-matrix).

CRI задаёт protobuf/gRPC контракт RuntimeService, в частности `ListContainers`, `ContainerStatus` и `PodSandboxStatus`. Native containerd API является другим интерфейсом: у него отдельно доступны сервисы Tasks и Snapshots. Не следует называть CRI и containerd API взаимозаменяемыми реализациями одного полного контракта. [CRI v1 proto](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto), [Tasks proto](https://raw.githubusercontent.com/containerd/containerd/main/api/services/tasks/v1/tasks.proto), [Snapshots proto](https://raw.githubusercontent.com/containerd/containerd/main/api/services/snapshots/v1/snapshots.proto).

### Сопоставление альтернатив на одинаковых задачах

| Задача | Нативный Go клиент/SDK | Прямой API | CLI fallback | Вывод для минимального стека |
|---|---|---|---|---|
| Docker: состояние и настройки контейнера | Удобный типизированный результат; повторный JSON не равен телу HTTP. В проверенном старом SDK есть `ContainerInspectWithRaw` | `GET /containers/{id}/json`: можно сохранить тело до разбора и неизвестные поля | `docker inspect`: JSON, сформированный CLI, с его оболочкой и форматированием | Прямой HTTP для оригинала ответа; SDK допустим только с перехватом тела либо честной маркировкой сериализации. [Исходник inspect](https://raw.githubusercontent.com/moby/moby/v26.1.0/client/container_inspect.go) |
| CRI: состояние контейнера и sandbox | Сгенерированные Go protobuf типы сохраняют контракт и избавляют от собственного описания полей | Прямой gRPC означает тот же protobuf контракт, не HTTP JSON | `crictl inspect`, `inspectp`, JSON-вывод списков | Go CRI v1. Резервный CLI сохраняется как самостоятельный источник представления. [CRI](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto), [crictl](https://github.com/kubernetes-sigs/cri-tools/blob/master/docs/crictl.md) |
| containerd: PID задачи, snapshotter и snapshot key | Native Go клиент и generated API соответствуют экосистеме проекта | Сервисы gRPC Tasks/Containers/Snapshots; нужен namespace containerd | `ctr` удобен для диагностики, но это дополнительный формат CLI | Узкий native адаптер, только если CRI не даёт достаточного основания; не второй полноценный runtime менеджер. [Клиент containerd](https://raw.githubusercontent.com/containerd/containerd/main/client/container.go), [Tasks](https://raw.githubusercontent.com/containerd/containerd/main/api/services/tasks/v1/tasks.proto) |
| Kubernetes: Pod, Events, RBAC, ServiceAccount, workloads | client-go: типизированные модели удобны, но не являются исходным JSON тела | HTTP JSON через аутентифицированный транспорт kubeconfig сохраняет тело ответа | `kubectl get -o json`: повторная сериализация; `get --raw` ближе к телу, но точность байтов требует проверки версии | Транспорт client-go плюс небольшой GET адаптер. Типизированное чтение только из сохранённой копии. [Клиенты](https://kubernetes.io/docs/reference/using-api/client-libraries/), [API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/) |
| Secret: только metadata без полного получения | Обычный typed Secret Get/List недопустим; metadata client нуждается в проверке fallback | Строгий `Accept` для PartialObjectMetadata, без обычного JSON fallback | Таблица, JSONPath и фильтрация `kubectl get secret -o json` не доказывают отсутствие получения данных | Отдельный строгий HTTP путь. [Metadata-клиент, Get/List](https://raw.githubusercontent.com/kubernetes/client-go/master/metadata/metadata.go) |

| Альтернативный стек | Решение тех же задач | Что меняется в сравнении |
|---|---|---|
| Python + Docker SDK + официальный Kubernetes Python client + generated CRI stub | Может читать те же Docker/Kubernetes endpoints; protobuf stub для CRI можно генерировать как инженерную альтернативу | Потребуется отдельно реализовать тот же контракт сохранения тела, строгий metadata-only запрос и containerd расширения. Нет данных, позволяющих объявить Python медленнее на данном наборе. [Docker SDK](https://docs.docker.com/reference/api/engine/sdk/), [официальный Python API client](https://raw.githubusercontent.com/kubernetes-client/python/master/kubernetes/client/api_client.py) |
| Другой официальный Kubernetes клиент, например Java | Получение объектов Kubernetes возможно; официальность не решает вопрос оригинальных байтов | В рамках единого Go стека вводит второй язык без выявленной функции, недоступной по HTTP. Полный аудит Java SDK здесь не проводился. [Список клиентов](https://kubernetes.io/docs/reference/using-api/client-libraries/) |
| Только CLI | Быстрое получение диагностических выгрузок через те же серверы | Отдельные процессы, stdout/stderr, версии и форматирование каждого инструмента; исходное тело сервера не гарантируется. Это инженерный вывод из приведённых контрактов, а не замер накладных расходов |

### Выводы исследователя

Для согласования с соседними заметками предлагается конкретный комплект:

1. Go `net/http` с Unix socket transport: Docker JSON и log response body. Минимум ручных GET endpoints, а не собственная копия Docker SDK.
2. Go generated CRI v1 client: обнаружение контейнеров, их статус, sandbox и `log_path`. Ответы сохраняются как явно обозначенная сериализация protobuf-сообщения адаптером.
3. Native containerd API: чтение container info/task info и описания mounts существующего snapshot. Не обращаться к Content store в рамках этого исследования. Для конфигурации/содержимого образов решение принимает соседнее направление; CRI RuntimeService не заменяет native Content API.
4. client-go для kubeconfig, TLS и аутентифицированного транспорта; GET JSON для оригиналов ответов. Поддерживать только необходимые ресурсы и строгий metadata-only путь Secret.
5. Файловое чтение Linux `/proc`, верхнего слоя и уже существующих audit/log файлов. Это отдельный способ получения, который не заменяется SDK.
6. Резервные `docker`, `crictl`, `kubectl` с фиксируемыми версиями, argv и независимыми потоками вывода. Резервный маршрут не должен незаметно менять смысл артефакта.

Это выбор по полноте объектов и единству реализации. Преимущество Go здесь заключается в согласованности с выбранными Go клиентами, а не в недоказанной производительности. Точные будущие версии не назначаются. После выбора конкретного релиза k3s необходимо закрепить зависимости и приложить протокол совместимости.

### Пробелы

- Context7 напрямую этому исследователю недоступен. Координатор передал справку Context7 по Docker ContainerLogs и version negotiation; она сверена с официальными исходником и pkg.go.dev. По другим библиотекам приведены официальные источники, но проверка через Context7 не заявляется выполненной.
- Метод client-go `DoRaw` отдельно по исходнику не проверен. Его нельзя включать в обязательный рецепт как уже подтверждённый. Достаточный рецепт: построить аутентифицированный HTTP транспорт через client-go и сохранить тело JSON ответа до декодирования. Точную функцию создания транспорта проверить при закреплении версии.
- Не проверены фактическая совместимость конкретного Go модуля containerd с будущим k3s, время разработки, память и длительность сбора. Это не недостаток технологии и не следствие отсутствия ПО на текущем ПК.

## 2. Какие объекты реально извлекают выбранные способы и где проходят границы?

### Краткий вывод

Метаданные API, файл журнала и upperdir являются разными объектами свидетельств. Для `ctr.upper` недостаточно извлечь строку пути: нужно подтвердить её связь с контейнером и доступность в пространстве имён сборщика. Для `ctr.logs` необходимо различать сырые файлы, отфильтрованный поток API и вывод CLI.

### Подтверждённые сведения

#### ctr.inspect: Docker, CRI и native containerd

Docker inspect получает JSON состояния/конфигурации контейнера. В проверенном Moby v26.1.0 обычный `ContainerInspect` декодирует HTTP тело в структуру; `ContainerInspectWithRaw` дополнительно возвращает прочитанные байты. Наличие второго метода в этом теге не означает наличие той же сигнатуры во всех будущих SDK. [Исходник](https://raw.githubusercontent.com/moby/moby/v26.1.0/client/container_inspect.go).

В CRI стандартный `ContainerStatus` включает идентификатор, состояние, времена, exit code, labels/annotations и `log_path`; дополнительные сведения возвращаются как `info` при verbose. Стандартный статус не задаёт универсальные host PID и upperdir. [Контракт CRI](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto).

В просмотренной реализации containerd verbose `info` содержит собственный JSON с `pid`, `sandboxID`, `snapshotKey`, `snapshotter`, runtime spec и конфигурацией. Это проверенное свойство реализации containerd, а не обещание переносимости этих полей на CRI-O. [container_status.go](https://raw.githubusercontent.com/containerd/containerd/main/internal/cri/server/container_status.go).

Native containerd разделяет сохранённый container object и исполняемую task. Для PID нужен контекст задачи, а не предположение, что контейнер всегда выполняется. `Tasks.Get`/`List` и `ListPids` определены отдельно от создания и запуска. [Tasks API](https://raw.githubusercontent.com/containerd/containerd/main/api/services/tasks/v1/tasks.proto), [Go container interface](https://raw.githubusercontent.com/containerd/containerd/main/client/container.go).

Вывод: у `ctr.inspect` нужен дискриминатор `docker_http`, `cri_status`, `containerd_native` или `cli_export`. Общее нормализованное представление строится дополнительно; оно не подменяет исходный объект. Для k3s связь container ID с pod UID следует подтверждать sandbox/labels и Pod status, не выводить из сокращённого имени. Это предложение на основе различия контрактов выше и действующей модели М6.

#### ctr.upper: upperdir, экспорт и список изменений

| Способ на одной задаче | Извлекаемый объект | Ограничение |
|---|---|---|
| Чтение Docker overlay2 upperdir | Дерево верхнего записываемого слоя на узле | Внутренний путь и формат драйвера, не универсальный Docker API. Официальная документация запрещает прямое манипулирование managed-каталогами. [Overlay2](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/) |
| containerd snapshotter `Mounts` для существующего snapshot | Описание mount: тип, source и options | Получение описания не равно mount и не равно архиву. В overlayfs реализации active snapshot имеет upperdir/workdir; другие snapshotter могут давать другой объект. [Snapshots API](https://raw.githubusercontent.com/containerd/containerd/main/api/services/snapshots/v1/snapshots.proto), [overlay implementation](https://raw.githubusercontent.com/containerd/containerd/main/plugins/snapshots/overlay/overlay.go) |
| `/proc/<pid>/mountinfo` | Наблюдение mount topology процесса | Требует установленного host PID и проверки namespace/пути. Само наличие текста `upperdir` ещё не подтверждает существование этого пути в корне сборщика. [Linux proc](https://docs.kernel.org/filesystems/proc.html), [семантика OverlayFS](https://docs.kernel.org/filesystems/overlayfs.html) |
| `docker diff` / ContainerDiff | Список путей A/D/C | Не содержит байты изменённых файлов, xattrs и полной структуры upperdir. [CLI diff](https://docs.docker.com/reference/cli/docker/container/diff/) |
| `docker export` / ContainerExport | Tar объединённой файловой системы | Это другой объект, не upperdir; содержимое volumes не экспортируется. [CLI export](https://docs.docker.com/reference/cli/docker/container/export/) |
| `docker cp`, чтение merged rootfs | Выбранные файлы видимой файловой системы | Не эквивалент верхнего слоя и не полная запись удалений. Такой вывод следует из семантики merged/upper OverlayFS. [OverlayFS](https://docs.kernel.org/filesystems/overlayfs.html) |

containerd `overlayfs` и Docker `overlay2` не являются одним названием драйвера. В документации containerd перечислены также native и block-based snapshotter. Поэтому правило «у любого containerd найдём overlay upperdir» недопустимо. [Snapshotters](https://github.com/containerd/containerd/blob/main/docs/snapshotters/README.md).

В реализации overlay snapshotter путь `upperdir` строится по внутреннему snapshot ID, а необязательная label `containerd.io/snapshot/overlay.upperdir` включается отдельной настройкой. Нельзя считать эту label обязательной или выводить ID каталога из container ID. [Исходник overlay snapshotter](https://raw.githubusercontent.com/containerd/containerd/main/plugins/snapshots/overlay/overlay.go).

OverlayFS кодирует удаления whiteout-объектами и opaque xattrs. При metacopy верхний файл может содержать лишь метаданные, а данные оставаться в нижнем слое. Обычная рекурсивная копия только регулярных файлов теряет часть семантики верхнего слоя. [Документация ядра, whiteouts и metadata-only copy up](https://docs.kernel.org/filesystems/overlayfs.html).

Предлагаемый предел обещания: `ctr.upper` поддерживается для проверенного rootful Linux overlay2/overlayfs с доступным backing directory. Не обещаются btrfs/devmapper/zfs/native/fuse-overlayfs и произвольные rootless схемы без отдельной проверки. Это ограничение предлагаемого адаптера, а не утверждение, что эти технологии вообще не позволяют собирать файловые артефакты.

#### ctr.logs: файлы, API и stdout/stderr

| Способ на одной задаче | Что сохраняется | Полнота и отличие |
|---|---|---|
| Docker `json-file`: чтение обнаруженных файлов и ротаций | Исходные байты файлов JSON lines | Поля `log`, `stream`, `time` принадлежат формату драйвера. Docker предупреждает о внешнем доступе к этим файлам; read-only копирование нельзя объявлять официально рекомендованным универсальным API. [JSON file driver](https://docs.docker.com/engine/logging/drivers/json-file/) |
| Docker Logs API | Тело ответа сервера по выбранным параметрам | Не исходный JSON file. Формат зависит от TTY и мультиплексирования. [ContainerLogs source](https://raw.githubusercontent.com/moby/moby/master/client/container_logs.go) |
| Docker local driver | Внутренние файлы драйвера либо поддерживаемая API-выгрузка | Формат не JSON lines; есть ротация и сжатие. Сырые бинарные файлы не удовлетворяют обещанию читать все артефакты через `jq`. [Local driver](https://docs.docker.com/engine/logging/drivers/local/) |
| Remote logging driver | Возможная выгрузка из локального dual-logging cache | Кэш ограничен и может отсутствовать; наличие Logs API не доказывает полноту удалённого журнала. [Dual logging](https://docs.docker.com/engine/logging/dual-logging/) |
| CRI log files по подтверждённому `log_path` и файлам ротации | Исходные файлы на узле | CRI-контракт задаёт log path; retention и ротация определяют доступную историю. [CRI](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto), [Kubernetes logging](https://kubernetes.io/docs/concepts/cluster-administration/logging/) |
| Kubernetes Pod logs / `kubectl logs` | Выгрузка содержимого доступного log endpoint | Через kubectl logs доступен только последний log file, а не все ротации. `previous` не означает все предыдущие запуски. [Logging architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/) |
| `crictl logs` | Потоки, полученные после чтения и разбора CRI log | Команда использует `logs.ReadLogs`, а не универсальный RPC получения сырых log-файлов; stdout/stderr разводятся по потокам процесса CLI. [Исходник crictl](https://raw.githubusercontent.com/kubernetes-sigs/cri-tools/master/cmd/crictl/logs.go), [reader CRI](https://raw.githubusercontent.com/kubernetes/cri-client/master/pkg/logs/logs.go) |

Проверка переданной справки Context7: в просмотренном официальном ContainerLogs Go API результат реализует `io.ReadCloser`, закрывается вызывающим кодом, а отмена context закрывает поток. При TTY поток общий; без TTY используется framing с заголовком 8 байт: тип потока, три нулевых байта, длина payload uint32 big endian. Демультиплексирование создаёт производные данные. Исходный log response body следует сохранить до него. [Официальный исходник](https://raw.githubusercontent.com/moby/moby/master/client/container_logs.go).

Есть расхождение источников: старая спецификация API v1.45 упоминает для ContainerLogs только `json-file`/`journald`, а действующая документация dual logging описывает local driver и cache для remote drivers. Поэтому ограничение старой страницы нельзя превращать в универсальное утверждение о всех Engine. Нужна проверка выбранного драйвера на закреплённом Engine. [Старая спецификация](https://raw.githubusercontent.com/moby/moby/v26.1.0/docs/api/v1.45.yaml), [документация dual logging](https://docs.docker.com/engine/logging/dual-logging/).

Для минимального стенда предлагается заранее выбрать Docker `json-file` и обычные CRI файлы k3s. В момент инцидента сборщик не меняет logging driver и не включает ротацию. Вариант Logs API сохраняется как честно обозначенная замена представления при недоступности файлов, а не как копия оригинального log-файла. Для local/remote/none драйверов нужна явная степень поддержки, а не фиктивный успешный сбор пустого журнала.

#### host.proc, host.audit и связанные наблюдения

| Объект | Предпочтительный способ | Альтернатива на той же задаче | Существенная граница |
|---|---|---|---|
| `host.proc`: PID, PPID, starttime, cgroup, namespace | Чтение `/proc/<pid>/stat`, `status`, `cgroup`, ссылок `ns/*`; boot ID узла | `ps` даёт форматированное представление и не заменяет все исходные записи | Неатомарный снимок; процесс может завершиться, доступ ограничивается правами. `start_time` отсчитывается от загрузки. [Proc documentation](https://docs.kernel.org/filesystems/proc.html) |
| `host.audit`: исторические syscall records | Копия существующих audit log и доступных ротаций | `ausearch --raw` как явно маркированная выборка | Одно событие может состоять из нескольких records с общим event ID; интерпретированный вывод отличается от исходного. [ausearch](https://raw.githubusercontent.com/linux-audit/audit-userspace/master/docs/ausearch.8) |
| Достаточность исторического аудита | Проверка предусловий регистрации до инцидента | Добавление правил после инцидента не восстанавливает историю | Правила auditctl определяют регистрируемые вызовы; `execve` не заменяет создание/завершение процесса. [auditctl](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8), локальная модель М6 |
| `ctr.net`: таблица сокетов сетевого namespace | `/proc/<pid>/net/*` для установленного процесса | Запуск команды в контейнере не нужен | Нельзя приписывать весь namespace одному контейнеру многоконтейнерного пода. Детальное сетевое направление здесь не исследуется. [Proc documentation](https://docs.kernel.org/filesystems/proc.html) |

Для host.proc рекомендуется сохранять необработанные прочитанные данные и результат `readlink`, а не только итоговую таблицу. Ключ процесса из действующей модели: узел, boot ID, PID, время старта. Перед и после чтения связанных файлов полезно повторно проверять identity; исчезновение процесса фиксировать как гонку чтения. Это проектное предложение, не доказательство атомарности `/proc`.

Для audit предпочтительна копия доступных файлов, а не узкая фильтрация по PID: при повторном использовании PID фильтр может смешать разные процессы. Если применяется `ausearch --raw`, сохраняются критерии, период, исходные файлы-основания и факт выборки. Не используются `auditctl -a`, перезагрузка auditd и включение новых правил во время сбора. Это граница read-only адаптера, не ограничение предварительной подготовки стенда.

#### Kubernetes: объекты, события, аудит и Secret

Для `pod.spec` нужен объект Pod вместе со status, UID, resourceVersion и container statuses. Для `k8s.objects` нужны конкретные типы RBAC/ServiceAccount/workloads, а не список названий всех ресурсов. Листинг является наблюдением состояния API, не историей всех удалённых объектов. Для `k8s.events` сохраняется полученный EventList и параметры запроса; полнота ограничена тем, что сохранил API-сервер. Семантика объектов и списков описана в [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/).

`k8s.audit` не получается обычным `kubectl get events`: это другой источник. Audit policy выбирает уровни Metadata, Request, RequestResponse и состав регистрируемых данных; log backend записывает события в локальные файлы. [Официальная документация аудита](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/).

Metadata-only Secret: серверная content negotiation поддерживает `PartialObjectMetadata` для отдельного объекта и `PartialObjectMetadataList` для списка. При отсутствии поддержки строгого partial представления сервер может вернуть 406. Добавление обычного `application/json` в Accept разрешает fallback к полному объекту. [API concepts, metadata-only fetches](https://kubernetes.io/docs/reference/using-api/api-concepts/).

В просмотренном client-go metadata Get/List в Accept присутствует завершающий обычный `application/json`. Поэтому имя metadata-клиента само по себе не доказывает, что полный Secret не мог попасть в процесс. [Проверенный исходник Get/List](https://raw.githubusercontent.com/kubernetes/client-go/master/metadata/metadata.go).

Рекомендуемый контракт запроса:

```http
GET /api/v1/namespaces/{namespace}/secrets/{name}
Accept: application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1
```

Для списка в просмотренной документации и исходнике используется `as=PartialObjectMetadataList`. Обычный JSON и `*/*` как альтернативы не добавляются. При 406 фиксируется недоступность способа; полный GET/List не выполняется. Сервер обязан соблюсти запрошенное представление; в доверенной модели узла/сервера дополнительно проверяются kind и отсутствие `data`/`stringData`. Такая проверка обнаруживает нарушение, но не отменяет факт уже полученных данных от некорректного сервера. Основание синтаксиса: [API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/).

RBAC разграничивает ресурсы и действия, а не поля представления ответа. Право list/get secrets само по себе не является правом «только метаданные». Строгость обеспечивается клиентским запросом, а не отдельным стандартным metadata-only RBAC. [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

### Выводы исследователя

Проверяемая процедура upperdir должна быть следующей:

1. Установить полный runtime container ID и актуальный host PID с проверкой времени старта; для остановленного контейнера не требовать `/proc` несуществующего процесса.
2. Docker overlay2: взять доступные сведения GraphDriver как кандидата; containerd: прочитать container info, snapshotter и snapshot key, затем mount description существующего snapshot. Обязательно фиксировать namespace containerd, выбранный endpoint и версии.
3. Сопоставить с наблюдением mountinfo: нужный root mount, fs type, namespace и backing path. Путь из текста не конкатенировать автоматически с `/proc/<pid>/root`: скрытый host backing directory может находиться вне корня контейнера.
4. Проверить разрешение пути в контексте сборщика, тип/идентичность каталога и соответствие runtime-основанию. Сохранять происхождение решения пути. При конфликте не выбирать первый найденный upperdir.
5. Собирать дерево без записи, разыменования произвольных symlink и открытия device/FIFO как обычных файлов; сохранять metadata, whiteouts, xattrs и перечень ошибок. Архив является созданным представлением дерева, а не исходным дисковым образом.
6. Не выполнять Prepare/View/Commit/Remove snapshot и не монтировать его для «чтения пути». Если доступного и подтверждённого upperdir нет, фиксировать причину неподдержки. Export merged filesystem не закрывает задачу `ctr.upper` без явного изменения контракта.

Эта процедура является выводом из контрактов и предлагаемым пределом реализации, а не уже испытанным алгоритмом. Для живой среды сохраняется интервал чтения и перечень изменившихся/исчезнувших файлов; без freeze невозможно обещать согласованный снимок одного момента.

Для журналов рекомендуется сначала перечислить доступные источники и поколения ротации, затем копировать уже открытые объекты с фиксацией dev/inode, размера и времени чтения. Запись может продолжаться или ротироваться. При изменении, усечении либо исчезновении файла фиксируется неполнота. Порядок имён `.1`, `.2` нельзя считать универсальным без знания драйвера. `crictl logs --reopen` исключается: в исходнике есть отдельный флаг reopen, то есть это не простая read-only выгрузка. [Исходник crictl](https://raw.githubusercontent.com/kubernetes-sigs/cri-tools/master/cmd/crictl/logs.go).

### Пробелы

- Универсальность фразы действующей спецификации «mountinfo даёт upperdir одинаково для обеих сред» не подтверждена. Особенно не проверены скрытые backing mounts, относительные/экранированные пути, rootless и недоступные namespace. Исходник OverlayFS частично получен, последующее чтение ограничено timeout/rate limit; конкретное поведение печати пути для будущего ядра не утверждается.
- Не испытаны архивирование xattrs/ACL, whiteouts, metacopy и защита от гонок в выбранной будущей библиотеке/утилите. Требуется небольшой целевой опыт, а не обещание «tar сохраняет всё».
- Не доказано отсутствие чувствительных данных в Secret metadata. Аннотация `kubectl.kubernetes.io/last-applied-configuration` потенциально может содержать конфигурационные данные; точная политика исключения полей требует согласования. Запрет получения `data` не эквивалентен запрету чувствительных байтов в произвольных annotations.
- Сырые `k8s.audit` при Request/RequestResponse и прочие артефакты могут содержать секреты независимо от отдельного metadata-only Secret endpoint. Глобальное утверждение «значения Secret нигде не собираются» не доказано. Нужны заранее согласованная audit policy и границы обещания, а не незаметная правка исходных журналов.
- Для реконструкции завершившихся процессов необходимый набор правил fork/clone/clone3/exit и обработка multi-arch должны быть проверены отдельно. Текущие четыре syscall-группы в спецификации не доказывают полноту родства. Отложенный host.ebpf для этого не возвращается.

## 3. Как сохранить происхождение, воспроизводимость и какие уточнения нужны спецификации?

### Краткий вывод

Фиксировать нужно байты выбранного объекта и способ его получения. Файл-оригинал, тело HTTP ответа и сериализованный gRPC ответ имеют разную природу; SHA-256 подтверждает сохранённые байты, но не делает эти представления эквивалентными. Ни packet capture, ни реализация полного runtime менеджера для этого не нужны.

### Подтверждённые сведения

| Категория результата | Корректное название | Что нельзя утверждать |
|---|---|---|
| Скопированный существующий файл | Локальная копия файла-источника с интервалом чтения | Что это атомарный снимок всех файлов живой среды |
| Прочитанный `/proc` pseudo-file | Сохранённое наблюдение ядра | Что на диске существовал постоянный файл с такими байтами. [Proc](https://docs.kernel.org/filesystems/proc.html) |
| HTTP тело Docker/Kubernetes до JSON decode | Сохранённое тело ответа API | Что это wire bytes, TLS/HTTP framing или оригинальный файл runtime. HTTP клиент может снять transfer/content encoding; режим декодирования нужно записывать. Контракт Docker основан на HTTP. [Engine API](https://raw.githubusercontent.com/moby/moby/v26.1.0/docs/api/v1.45.yaml) |
| JSON из typed SDK после marshal | Сериализованное представление ответа SDK | Что пробелы, порядок полей и неизвестные поля совпадают с исходным телом. Декодирование подтверждено в [ContainerInspect](https://raw.githubusercontent.com/moby/moby/v26.1.0/client/container_inspect.go) |
| gRPC CRI/containerd message, сохранённый как protobuf/JSON | Сериализация принятого сообщения адаптером | Что сохранён исходный HTTP/2 или gRPC wire frame. [CRI protobuf contract](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto) |
| stdout CLI | Побайтово сохранённый вывод конкретной команды | Что CLI не преобразовал серверный ответ до вывода |
| Tar дерева upperdir | Архивное представление собранного дерева | Что hash tar равен хешу rootfs или OCI layer digest |

У Docker сокет не имеет встроенного универсального режима «только GET» для клиента. Доступ к daemon является привилегированным доступом. Поэтому read-only здесь означает разрешённый набор операций конкретного адаптера, а не безопасный по определению socket. [Docker daemon attack surface](https://docs.docker.com/engine/security/).

Проверка версий: переданная Context7 справка о ContainerLogs соответствует просмотренному официальному исходнику. В просмотренной pkg.go.dev `WithAPIVersionNegotiation` помечен deprecated/no-op, поскольку negotiation включено по умолчанию. Эту информацию нельзя переносить на старые версии SDK. [Официальная документация Go package](https://pkg.go.dev/github.com/moby/moby/client), [исходник ContainerLogs](https://raw.githubusercontent.com/moby/moby/master/client/container_logs.go).

K3s официально указывает включение containerd 2.0 начиная с релизов февраля 2025 v1.31.6+k3s1 и v1.32.2+k3s1. Это проверенные исторические номера, не рекомендуемые будущие версии стенда. Не следует по одному условию «k3s >= 1.30» заключать, какой embedded containerd установлен. [K3s advanced configuration](https://docs.k3s.io/advanced).

Checkpoint является изменяющей операцией: Docker описывает freeze и экспериментальный характер функции, kubelet принимает POST `/checkpoint/{namespace}/{pod}/{container}` и просит runtime создать tar на узле. Доступность API не доказывает поддержку конкретного runtime. [Docker checkpoint](https://docs.docker.com/reference/cli/docker/checkpoint/), [Kubelet Checkpoint API](https://kubernetes.io/docs/reference/node/kubelet-checkpoint-api/).

### Выводы исследователя

Предлагаемый контракт происхождения для всех адаптеров:

- идентификатор задачи, тип артефакта, полный ID объекта и контекст узла/runtime/кластера;
- начало и окончание чтения в UTC, исходные времена объекта отдельно, известная точность/неопределённость;
- категория представления из таблицы выше, источник, выбранный основной или резервный адаптер и причина выбора;
- endpoint и containerd namespace либо безопасно записанный путь/argv; параметры HTTP/gRPC и effective API version;
- версия сборщика, SDK/схемы и CLI при применимости, способ сериализации, content type, статус HTTP/gRPC, диагностическая ошибка;
- число сохранённых байтов, SHA-256 именно этой последовательности, признак неполноты/таймаута/гонки и связь с исходными частями составного артефакта;
- для файлов dev/inode и metadata до/после чтения, перечень ротаций, symlink и фактически открытый объект;
- для CLI отдельные stdout и stderr в байтах, exit code/signal и timeout. Объединённый `2>&1` недопустим: crictl может писать журнал контейнера в оба потока, а ошибки тоже идут в stderr.

Не включать токены, приватные ключи, полное содержимое kubeconfig и HTTP Authorization в provenance. Это не новый тип host.config. Сведения о режиме доступа и версиях являются свойствами операции сбора.

Не требуется сохранять TCP/HTTP2 пакеты. Для HTTP выбранное тело читается один раз, сохраняется до разбора, затем разбирается копия. Для gRPC достаточно сообщения с версией схемы и документированной сериализацией. Typed SDK можно использовать для нормализации, если исходное тело уже сохранено, либо явно объявить его сериализованный результат первичным объектом конкретного адаптера.

SHA-256/JCS RFC 8785, локальные оригиналы, офлайн JSON/HTML, четыре вида правил и типизированный граф с временными связями принимаются как неизменные границы действующей модели. JCS применяется к манифесту, а не переписывает собранные файлы/HTTP тела. Здесь не выбираются библиотеки JCS, YAML, хранилище или механизм правил. При сборе сохраняются основания связей: процесс, cgroup, container, pod остаются различными объектами. Снимок не распространяется автоматически на прошлое; union-find для их приравнивания не применяется. Основание: актуальная `Part_2/1chap.typ`, разделы М4, М6 и М7.

#### Необходимые уточнения спецификации, отдельно от установленных фактов

Это предложения для согласования, не внесённые изменения.

| № | Уточнение | Причина и основание |
|---|---|---|
| У1 | Разделить «файл-оригинал», «HTTP body», «gRPC serialization», «CLI export» в контракте артефакта | Typed inspect десериализует; CRI является protobuf API. Нельзя одинаково называть все результаты исходными файлами. [Inspect source](https://raw.githubusercontent.com/moby/moby/v26.1.0/client/container_inspect.go), [CRI](https://raw.githubusercontent.com/kubernetes/cri-api/master/pkg/apis/runtime/v1/api.proto) |
| У2 | Для ctr.inspect задать набор обязательных полей и runtime-specific расширения | Host PID/snapshotter в verbose info containerd не являются общим стандартом CRI. [containerd status](https://raw.githubusercontent.com/containerd/containerd/main/internal/cri/server/container_status.go) |
| У3 | Заменить универсальность mountinfo на условный resolver верхнего слоя с подтверждением host path | Snapshotter отличаются; путь из namespace не гарантирует доступность backing directory. Условия и пробелы перечислены в разделе 2. [Snapshotters](https://github.com/containerd/containerd/blob/main/docs/snapshotters/README.md) |
| У4 | Указать поддержку overlay2/overlayfs и сохранение whiteouts/xattrs; при неподдержке не подменять upperdir экспортом | Export и diff дают другие объекты. [Diff](https://docs.docker.com/reference/cli/docker/container/diff/), [Export](https://docs.docker.com/reference/cli/docker/container/export/) |
| У5 | Для ctr.logs закрепить file-first профиль стенда, поколения ротации и маркировку API fallback | API выгрузка и файл различаются; история ограничена retention. [Kubernetes logging](https://kubernetes.io/docs/concepts/cluster-administration/logging/), [Docker json-file](https://docs.docker.com/engine/logging/drivers/json-file/) |
| У6 | Для Secret запретить полный fallback на уровне запроса; описать annotations и границу глобального запрета секретов | Metadata client допускает application/json fallback, а аудит может сохранять тела. [metadata source](https://raw.githubusercontent.com/kubernetes/client-go/master/metadata/metadata.go), [audit](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) |
| У7 | Read-only определить как allowlist операций и отсутствие exec/attach/изменений правил, но не как нулевое воздействие | Доступ к daemon привилегирован; чтение требует I/O и может влиять на metadata доступа. Эффект atime конкретной ФС не измерен. [Docker security](https://docs.docker.com/engine/security/) |
| У8 | Указать сбор живого состояния как best effort и явно фиксировать частичные чтения | `/proc` и журналы не замораживаются; успешный hash неполного файла не доказывает полноту. [Proc](https://docs.kernel.org/filesystems/proc.html), [rotation](https://kubernetes.io/docs/concepts/cluster-administration/logging/) |
| У9 | Уточнить audit предусловия для родства завершившихся процессов и отсутствие ретроспективной гарантии | В актуальной главе это уже оговорено, но перечень правил execve/setns/mount/ptrace сам по себе недостаточен. [auditctl](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8), локальная М6 |
| У10 | Для checkpoint сформулировать «без окончательной остановки, с временным freeze» и отдельно определить разрешающий доступ | Docker freeze и kubelet POST не являются обычным чтением; общие get/list/watch права не доказывают доступ к kubelet checkpoint. [Docker](https://docs.docker.com/reference/cli/docker/checkpoint/), [Kubelet](https://kubernetes.io/docs/reference/node/kubelet-checkpoint-api/) |
| У11 | Сузить НФТ об открытых форматах до поддерживаемых представлений, добавить описанный binary/protobuf вариант при необходимости | Docker local files не являются JSON; сырые файлы и сериализованные ответы требуют разных читателей. [Local driver](https://docs.docker.com/engine/logging/drivers/local/) |
| У12 | Разделить task success и качество/полноту источника | Для составного артефакта нужны политика частичного результата и детали ошибок; наличие одного скопированного файла не означает весь журнал. Это проектный вывод для ФТ-9 и cov |

#### Переносимый рецепт стенда и минимальная последующая проверка

Рецепт не зависит от установленного ПО текущего ПК: Linux x86_64 ВМ с rootful Docker Engine и одноузловым k3s/containerd; Docker overlay2 либо отдельно подтверждённый overlayfs backend, k3s overlayfs snapshotter; Docker json-file с заранее заданной ротацией; auditd и audit policy API-сервера подготовлены до сценария. По составу это действующий домашний стенд спецификации с уточнёнными предусловиями. Kubernetes identity сборщика получает только необходимые read permissions. Root на узле и read-only API identity являются разными основаниями доступа.

Для воспроизведения закрепляются фактические Linux/kernel, Docker/API, k3s/Kubernetes/embedded containerd, snapshotter, logging driver, настройки retention, зависимости сборщика и CLI. Не нужно фиксировать заранее неизвестный «самый новый» patch release. Подготовка и включение источников выполняются до инцидента; сбор не настраивает исследуемую среду.

Достаточные последующие пробы при реализации, пока не выполненные:

1. Сравнить побайтово сохранённый HTTP body и typed/remarshal для одного inspect; неизвестное поле/форматирование должны оставаться в body.
2. На обоих runtime подтвердить container ID → task PID → starttime → mount/snapshot → backing upperdir; отдельный отрицательный случай с остановленным объектом или неподдержанным snapshotter.
3. Проверить файл, удаление/whiteout, symlink и xattr в upperdir; получить явный отчёт о живой модификации во время чтения.
4. Проверить TTY и non-TTY Docker Logs API, оба потока, ротацию и отсутствие кэша. Сохранённое тело сравнивать с телом, а не с decoded JSON log file.
5. На тестовом API проверить строгий metadata-only Secret, отказ 406 без полного повторного запроса; проверить annotations и политику аудита на подготовленном стенде.
6. Проверить повторный PID, незавершённое чтение proc и отсутствие fork/exit истории: ожидается неизвестность, а не ложная историческая атрибуция.

### Пробелы и границы готовности

Документарное сравнение завершено для синтеза. Код прототипа, нагрузочные измерения, доказательство полного отсутствия побочных эффектов и приведённые стендовые пробы не выполнены. Числа скорости, памяти, процентов потерь и достижения НФТ-3 не приводятся.

Открыты четыре решения для реализации: конкретные закреплённые версии Go клиентов и серверов; способ сохранения xattrs/whiteouts; политика частичной успешности составного артефакта; граница запрета чувствительных данных в metadata и аудитах. Поддержка rootless и иных snapshotter не обещается в предлагаемом минимальном адаптере. Отсутствие их поддержки не является свойством текущего ПК.

Native containerd Content, получение образов и registry остаются за соседним направлением. Здесь подтверждено только, что CRI status и native containerd сервисы имеют разные контракты; утверждение о конкретной библиотеке чтения Content не делается. Метод DoRaw и точный вспомогательный API создания транспорта client-go остаются на проверку версии; выбранный HTTP-body контракт от них не зависит.

Материал предназначен для объединения с notes03 и notes04: граница этого результата заканчивается получением и маркировкой байтов/сообщений. Никакие новые движки анализа, хранилища, форматы правил или типы артефактов не предложены.
