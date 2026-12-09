$ErrorActionPreference = 'Stop'
$repoPath = 'D:\mephi\NIR_s'
$drawioExe = 'C:\Program Files\draw.io\draw.io.exe'
$diagramSources = @(
  '1chap\attribute_flow.drawio',
  '1chap\detection_flow.drawio',
  '1chap\correlation.drawio',
  '1chap\class_collect.drawio',
  '1chap\class_analysis.drawio',
  '1chap\class_rules.drawio',
  '2chap\usecase.drawio'
)
foreach ($relativeSource in $diagramSources) {
  $sourcePath = Join-Path $repoPath "Part_2_trash\drawio\$relativeSource"
  $stem = [IO.Path]::GetFileNameWithoutExtension($sourcePath)
  $outputPath = Join-Path $repoPath "Part_2\assets\$stem.png"
  $stdoutPath = Join-Path $repoPath "Part_2_trash\review_scope\export_$stem.log"
  $stderrPath = Join-Path $repoPath "Part_2_trash\review_scope\export_${stem}_stderr.log"
  $arguments = @('-x', '-f', 'png', '-s', '2', '--border', '10', '-o', ('"' + $outputPath + '"'), ('"' + $sourcePath + '"'))
  $process = Start-Process -FilePath $drawioExe -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
  if ($process.ExitCode -ne 0) { throw "Ошибка экспорта $relativeSource : $($process.ExitCode)" }
  if (-not (Test-Path -LiteralPath $outputPath)) { throw "Изображение не создано: $outputPath" }
  Write-Output "Экспортирован $stem"
}
