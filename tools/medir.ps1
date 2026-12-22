# Procesador y memoria de Vigía. Uso, con Vigía abierta: .\tools\medir.ps1 [-Segundos 60]
param(
    [int]$Id = (Get-Process vigia -ErrorAction Stop | Select-Object -First 1).Id,
    [int]$Segundos = 60
)

# Por ciclos: el tiempo de procesador que da Windows puede quedarse corto.
Add-Type -Namespace Vigia -Name Ciclos -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int id);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool QueryProcessCycleTime(IntPtr process, out ulong cycles);
'@
# PROCESS_QUERY_LIMITED_INFORMATION: sirve también para una Vigía con administrador.
$process = [Vigia.Ciclos]::OpenProcess(0x1000, $false, $Id)
if ($process -eq [IntPtr]::Zero) { throw "No se puede leer el proceso $Id" }
$hz = (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0').'~MHz' * 1e6

[ulong]$before = 0
[ulong]$after = 0
$null = [Vigia.Ciclos]::QueryProcessCycleTime($process, [ref]$before)
$clock = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep $Segundos
$null = [Vigia.Ciclos]::QueryProcessCycleTime($process, [ref]$after)
$seconds = $clock.Elapsed.TotalSeconds

$now = Get-Process -Id $Id
[pscustomobject]@{
    # Del total del equipo, como la columna "Procesos" del Administrador de tareas.
    CpuPct    = [math]::Round(100 * ($after - $before) / $hz / $seconds / [Environment]::ProcessorCount, 2)
    PrivadaMB = [math]::Round($now.PrivateMemorySize64 / 1MB, 1)
    EnRamMB   = [math]::Round($now.WorkingSet64 / 1MB, 1)
}
