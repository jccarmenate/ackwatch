# Procesador y memoria de Vigía y de todos sus procesos (WebView2 usa varios).
# Uso, con Vigía abierta: .\tools\medir.ps1 [-Segundos 60]
param(
    [int]$Id = (Get-Process vigia-app -ErrorAction Stop | Select-Object -First 1).Id,
    [int]$Segundos = 60
)

function Get-Tree {
    $all = Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object IDProcess
    $tree = @($all | Where-Object IDProcess -eq $Id)
    if (-not $tree) { throw "No hay ningún proceso $Id" }
    for ($i = 0; $i -lt $tree.Count; $i++) {
        $tree += @($all | Where-Object { $_.CreatingProcessID -eq $tree[$i].IDProcess -and $_.IDProcess -notin $tree.IDProcess })
    }
    $tree
}

$before = Get-Tree
if ($Segundos) { Start-Sleep $Segundos }
$after = Get-Tree
# Solo los que están en las dos fotos: el acumulado de uno que se va restaría.
$ticks = 0
foreach ($p in $after) {
    $old = $before | Where-Object IDProcess -eq $p.IDProcess
    if ($old) { $ticks += $p.PercentProcessorTime - $old.PercentProcessorTime }
}
$elapsed = $after[0].Timestamp_Sys100NS - $before[0].Timestamp_Sys100NS
[pscustomobject]@{
    # Del total del equipo, como la columna "Procesos" del Administrador de tareas.
    CpuPct    = if ($Segundos) { [math]::Round(100 * $ticks / $elapsed / [Environment]::ProcessorCount, 2) }
    PrivadaMB = [math]::Round(($after | Measure-Object PrivateBytes -Sum).Sum / 1MB, 1)
    EnRamMB   = [math]::Round(($after | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB, 1)
    Procesos  = ($after | ForEach-Object { "$($_.Name)=$([math]::Round($_.PrivateBytes / 1MB))" }) -join ' '
}
