$ErrorActionPreference = 'Stop'
$supportRepo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$supportFiles = @()
$supportFiles += Get-ChildItem -LiteralPath (Join-Path $supportRepo 'Part_2_trash/notes') -File -Filter '*.md'
$supportFiles += Get-ChildItem -LiteralPath (Join-Path $supportRepo 'Part_2_trash/drawio') -Recurse -File -Filter '*.drawio'
foreach ($supportRelative in @('Part_2_trash/drawio/normalize_diagrams.py','Part_2_trash/drawio/normalize_classes.py','Part_2_trash/drawio/2chap/gen_usecase.py','Part_2_trash/task_scope/export_diagrams.ps1','Part_2_trash/task3/01_stack_decisions.md','Part_2_trash/task3/02_spec_clarifications.md')) {
    $supportFiles += Get-Item -LiteralPath (Join-Path $supportRepo $supportRelative)
}
foreach ($supportFolder in @('Part_2_trash/task3/reports','Part_2_trash/task3/research_notes')) {
    $supportFiles += Get-ChildItem -LiteralPath (Join-Path $supportRepo $supportFolder) -Recurse -File -Filter '*.md'
}
foreach ($probeFolder in @('Part_2_trash/task3/experiments/integrity','Part_2_trash/task3/experiments/language')) {
    $supportFiles += Get-ChildItem -LiteralPath (Join-Path $supportRepo $probeFolder) -File | Where-Object { $_.Name -in 'probe.py','README.md' -or $_.Name -match '\.(input|expected)\.json$' }
}
$supportFiles = @($supportFiles | Sort-Object FullName -Unique)
$supportPackage = Join-Path $supportRepo 'Part_2_trash/review_plan/support-package'
$supportUnpacked = Join-Path $supportRepo 'Part_2_trash/review_plan/support-unpacked'
New-Item -ItemType Directory -Force -Path $supportPackage,$supportUnpacked | Out-Null
$supportManifest = @()
foreach ($supportFile in $supportFiles) {
    $supportRelative = $supportFile.FullName.Substring($supportRepo.Length+1).Replace('\','/')
    $supportDestination = Join-Path $supportPackage $supportRelative
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $supportDestination) | Out-Null
    Copy-Item -LiteralPath $supportFile.FullName -Destination $supportDestination
    $supportManifest += [pscustomobject]@{Path=$supportRelative;SHA256=(Get-FileHash -LiteralPath $supportDestination -Algorithm SHA256).Hash}
}
$supportInstruction = @'
# Вспомогательные материалы разработки

Архив дополняет development-handoff.zip. Сохраняет относительные пути заметок, исходников схем, генераторов, обоснований стека и собственных предварительных проб. Полный состав и SHA-256 находятся в MANIFEST.json. Кеши, зависимости, копии PDF и результаты рендера в этот архив не включены. Part_1_trash не включён.

Распаковать сначала отдельно от рабочего клона и сравнить местные изменения. Не запускать автоматически скрипты: пробы и экспорт могут содержать пути и предположения старой машины. Пробные результаты не являются готовыми коллекторами.

Приоритет решений: актуальные AGENTS и docs/development-plan.md, актуальный отчёт, затем notes/09_implementation_decisions.md и notes/10_scope_revision.md. Старые заметки и исследования могут описывать отменённые варианты checkpoint, четырёх видов правил и полугодового календаря. Рабочий MVP нужен примерно за 1,5 месяца; полный объём ВКР этим сроком автоматически не сокращён. Карту материалов читать в docs/auxiliary-materials.md из основного архива.

Авторские материалы Part_2_trash теперь доступны для версионирования в Git; исключения для кешей, зависимостей и временных копий остаются точечными. Новые необходимые исходники и сценарии хранить в отслеживаемых каталогах. Никаких файлов исходной рабочей папки при подготовке архива не удалялось и не перемещалось.
'@
$supportInstruction | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $supportPackage 'SUPPORT.md')
$supportManifest += [pscustomobject]@{Path='SUPPORT.md';SHA256=(Get-FileHash -LiteralPath (Join-Path $supportPackage 'SUPPORT.md') -Algorithm SHA256).Hash}
$supportManifest | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $supportPackage 'MANIFEST.json')
$supportArchive = Join-Path $supportRepo 'Part_2_trash/transfer/development-support.zip'
Compress-Archive -Path (Join-Path $supportPackage '*') -DestinationPath $supportArchive -CompressionLevel Optimal -Force
Expand-Archive -LiteralPath $supportArchive -DestinationPath $supportUnpacked -Force
foreach ($supportEntry in $supportManifest) {
    $supportHash = (Get-FileHash -LiteralPath (Join-Path $supportUnpacked $supportEntry.Path) -Algorithm SHA256).Hash
    if ($supportHash -ne $supportEntry.SHA256) { throw "Повреждён файл архива: $($supportEntry.Path)" }
}
Write-Output "Проверено файлов содержимого: $($supportManifest.Count)"
Get-Item -LiteralPath $supportArchive | Select-Object Name,Length


