# Memoria de un proceso y de todos sus descendientes (WebView2 usa varios procesos hijos).
param([Parameter(Mandatory)][int]$Id)
$todos = Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object IDProcess
$arbol = @($todos | Where-Object IDProcess -eq $Id)
for ($i = 0; $i -lt $arbol.Count; $i++) {
    $arbol += @($todos | Where-Object { $_.CreatingProcessID -eq $arbol[$i].IDProcess -and $_.IDProcess -notin $arbol.IDProcess })
}
[pscustomobject]@{
    Procesos       = $arbol.Count
    PrivadaMB      = [math]::Round(($arbol | Measure-Object PrivateBytes -Sum).Sum / 1MB)
    # Lo que enseña el Administrador de tareas.
    EnRamMB        = [math]::Round(($arbol | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB)
    CpuS           = [math]::Round(($arbol | Measure-Object PercentProcessorTime -Sum).Sum / 1e7, 1)
    Detalle        = ($arbol | ForEach-Object { "$($_.Name)=$([math]::Round($_.PrivateBytes / 1MB))" }) -join ' '
}
