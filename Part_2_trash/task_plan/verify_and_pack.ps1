$ErrorActionPreference = 'Stop'
$planRepo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$baselinePath = Join-Path $planRepo 'Part_2_trash/review_plan/baseline.json'
$baselineEntries = Get-Content -Raw -Encoding UTF8 -LiteralPath $baselinePath | ConvertFrom-Json
foreach ($baselineEntry in $baselineEntries) {
    $currentHash = (Get-FileHash -LiteralPath (Join-Path $planRepo $baselineEntry.Path) -Algorithm SHA256).Hash
    if ($currentHash -ne $baselineEntry.SHA256) { throw "Изменён файл отчёта: $($baselineEntry.Path)" }
}
Write-Output "Файлы отчётов без изменений: $($baselineEntries.Count)"

$portableFiles = @('AGENTS.md','CLAUDE.md','Part_2/AGENTS.md','Part_2/CLAUDE.md','docs/development-plan.md','docs/auxiliary-materials.md','Part_2_trash/notes/11_development_plan.md','Part_2_trash/notes/12_git_materials.md')
$planText = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $planRepo 'docs/development-plan.md')
$planRows = [regex]::Matches($planText, '(?m)^\| П(\d+) \|.*\| не начат \|\r?$')
if ($planRows.Count -ne 13) { throw "Неверное число исходных статусов: $($planRows.Count)" }
$catalogTypes = @('host.proc','host.audit','ctr.net','ctr.upper','ctr.inspect','ctr.logs','pod.spec','k8s.events','k8s.audit','k8s.objects','img.meta','img.registry','net.dns')
foreach ($catalogType in $catalogTypes) {
    if (-not $planText.Contains($catalogType)) { throw "Отсутствует тип: $catalogType" }
}
foreach ($portableFile in $portableFiles) {
    $absoluteFile = Join-Path $planRepo $portableFile
    $fileText = Get-Content -Raw -Encoding UTF8 -LiteralPath $absoluteFile
    foreach ($linkMatch in [regex]::Matches($fileText, '\]\(([^)]+)\)')) {
        $linkPath = $linkMatch.Groups[1].Value
        if ($linkPath -match '^[a-z]+:' -or $linkPath.StartsWith('#')) { continue }
        $linkTarget = Join-Path (Split-Path -Parent $absoluteFile) $linkPath
        if (-not (Test-Path -LiteralPath $linkTarget)) { throw "Битая ссылка: $portableFile -> $linkPath" }
    }
}
Write-Output 'Проверены П0–П12, 13 типов и локальные Markdown-ссылки'

$packageDir = Join-Path $planRepo 'Part_2_trash/review_plan/package'
$transferDir = Join-Path $planRepo 'Part_2_trash/transfer'
$unpackedDir = Join-Path $planRepo 'Part_2_trash/review_plan/unpacked'
New-Item -ItemType Directory -Force -Path $packageDir,$transferDir,$unpackedDir | Out-Null
foreach ($portableFile in $portableFiles) {
    $destinationFile = Join-Path $packageDir $portableFile
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationFile) | Out-Null
    Copy-Item -LiteralPath (Join-Path $planRepo $portableFile) -Destination $destinationFile
}
$transferText = @'
# Перенос плана разработки

Архив подготовлен 10.12.2026 для другой машины: i5-8400, 16 ГБ ОЗУ, VirtualBox, Ubuntu Server ВМ 4 vCPU/8 ГиБ/80 ГиБ на SSD. Он содержит инструкции и план, а не готовую систему, ВМ или полный отчёт.

1. Распаковать архив в отдельную временную папку и прочитать docs/development-plan.md.
2. Сравнить файлы из MANIFEST.json с местными файлами клона. Сохранить местные изменения; не распаковывать поверх них вслепую.
3. Перенести нужные файлы в корень клона с сохранением относительных путей, включая Part_2/AGENTS.md и docs/development-plan.md.
4. Прочитать AGENTS.md, Part_2/AGENTS.md и план; сверить актуальность исходников отчёта, которые не включены в архив.
5. Начать П0 и П1 по сообщению для агента в плане. Конкретные версии, наличие инструментов и сетевой доступ проверяются на новой машине.

MANIFEST.json содержит SHA-256 всех файлов содержимого, включая эту инструкцию. Сам манифест не является цифровой подписью. Коммит и push этим переносом не выполнялись. Авторские материалы Part_2_trash теперь доступны для Git; кеши, зависимости и временные копии исключаются точечно. Архив является дополнительным ручным способом переноса.
'@
$transferText | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $packageDir 'TRANSFER.md')
$manifestEntries = @()
foreach ($relativeFile in ($portableFiles + @('TRANSFER.md'))) {
    $manifestEntries += [pscustomobject]@{Path=$relativeFile; SHA256=(Get-FileHash -LiteralPath (Join-Path $packageDir $relativeFile) -Algorithm SHA256).Hash}
}
$manifestEntries | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $packageDir 'MANIFEST.json')
$archivePath = Join-Path $transferDir 'development-handoff.zip'
Compress-Archive -Path (Join-Path $packageDir '*') -DestinationPath $archivePath -CompressionLevel Optimal -Force
Expand-Archive -LiteralPath $archivePath -DestinationPath $unpackedDir -Force
$unpackedManifest = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $unpackedDir 'MANIFEST.json') | ConvertFrom-Json
foreach ($manifestEntry in $unpackedManifest) {
    $unpackedHash = (Get-FileHash -LiteralPath (Join-Path $unpackedDir $manifestEntry.Path) -Algorithm SHA256).Hash
    if ($unpackedHash -ne $manifestEntry.SHA256) { throw "Повреждение архива: $($manifestEntry.Path)" }
}
$checks = [pscustomobject]@{ProtectedReportFiles=$baselineEntries.Count; PlanSteps=$planRows.Count; ArtifactTypes=$catalogTypes.Count; PortableFiles=$portableFiles.Count; ArchiveEntriesVerified=$unpackedManifest.Count; Archive='Part_2_trash/transfer/development-handoff.zip'; ReportsChanged=$false; PrototypeCreated=$false; Committed=$false}
$checks | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $planRepo 'Part_2_trash/review_plan/checks.json')
$checks | Format-List



