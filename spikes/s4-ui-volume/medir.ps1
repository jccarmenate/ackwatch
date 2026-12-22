# Ejecuta un modo de principio a fin (unos 75 s) y muestra el informe y la memoria.
param([ValidateSet('ventana', 'empuje')][string]$Modo = 'ventana', [int]$PorSegundo = 20000, [switch]$Maximizada)
$salida = Join-Path $PSScriptRoot "src-tauri\target\informe-$Modo.json"
if (Test-Path $salida) { Remove-Item $salida -Confirm:$false }
$app = Start-Process "$PSScriptRoot\src-tauri\target\release\s4-ui-volume.exe" -ArgumentList $Modo, "`"$salida`"", $PorSegundo, $($Maximizada ? "max" : "normal") -PassThru
$medir = { $m = & "$PSScriptRoot\..\tools\Measure-Tree.ps1" -Id $app.Id; "t=$([int]$reloj.Elapsed.TotalSeconds)s procesos=$($m.Procesos) privada=$($m.PrivadaMB)MB ram=$($m.EnRamMB)MB cpu=$($m.CpuS)s $($m.Detalle)" }
$reloj = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Milliseconds 1500
& $medir
while (-not (Test-Path $salida) -and -not $app.HasExited -and $reloj.Elapsed.TotalSeconds -lt 110) { Start-Sleep 8; & $medir }
Start-Sleep 2
"FINAL $(& $medir)"
Get-Content $salida
if (-not $app.HasExited) { $app.CloseMainWindow() | Out-Null }
