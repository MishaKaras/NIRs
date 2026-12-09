param([switch]$Fast)
$ErrorActionPreference = 'Stop'
$repo = 'D:/mephi/NIR_s'
$py = 'C:/Users/Mikle/AppData/Local/Programs/Python/Python311/python.exe'
$typst = 'C:/Users/Mikle/AppData/Local/Microsoft/WinGet/Packages/Typst.Typst_Microsoft.Winget.Source_8wekyb3d8bbwe/typst-x86_64-pc-windows-msvc/typst.exe'
$env:PYTHONIOENCODING = 'utf-8'
Set-Location $repo
if (!(Select-String -LiteralPath Part_2/1chap.typ -Pattern 'Основания модели и границы заимствования' -Quiet)) {
    & $py Part_2_trash/task1/apply_supervisor_revision.py
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка применения правок' }
}
& $py Part_2_trash/drawio/normalize_classes.py
if ($LASTEXITCODE -ne 0) { throw 'Ошибка нормализации схем' }
Push-Location Part_2_trash/drawio/2chap
& $py gen_usecase.py
if ($LASTEXITCODE -ne 0) { throw 'Ошибка диаграммы вариантов использования' }
Pop-Location
Push-Location Part_2_trash/drawio/1chap
$names = @('state_artifact','collect_algorithm','correlation','pipeline_flow','prepare_flow','verify_flow','attribute_flow','timeline_flow','detection_flow','report_flow','class_collect','class_evidence','class_analysis','class_rules')
if ($Fast) { $names = @('timeline_flow','class_evidence','report_flow') }
foreach ($name in $names) {
    $inputFile = Join-Path (Get-Location) "$name.drawio"
    $outputFile = "$repo/Part_2/assets/$name.png"
    $proc = Start-Process -FilePath 'C:/Program Files/draw.io/draw.io.exe' -ArgumentList @('-x','-f','png','-s','2','--border','10','-o',"`"$outputFile`"","`"$inputFile`"") -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode -ne 0 -or !(Test-Path -LiteralPath $outputFile)) { throw "Ошибка экспорта $name" }
    Write-Output "Экспортирован $name"
}
Pop-Location
$usecase = Start-Process -FilePath 'C:/Program Files/draw.io/draw.io.exe' -ArgumentList @('-x','-f','png','-s','2','--border','10','-o',"`"$repo/Part_2/assets/usecase.png`"","`"$repo/Part_2_trash/drawio/2chap/usecase.drawio`"") -WindowStyle Hidden -Wait -PassThru
if ($usecase.ExitCode -ne 0) { throw 'Ошибка экспорта UML use case' }
Push-Location Part_2
& $typst compile main.typ
if ($LASTEXITCODE -ne 0) { throw 'Ошибка сборки Typst' }
Pop-Location
& $py Part_2_trash/task1/verify_revision.py
if ($LASTEXITCODE -ne 0) { throw 'Ошибка проверки PDF' }
