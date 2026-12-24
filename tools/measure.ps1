# Net Controller's processor and memory. Usage, with Net Controller open: .\tools\measure.ps1 [-Seconds 60]
param(
    [int]$Id = (Get-Process net-controller -ErrorAction Stop | Select-Object -First 1).Id,
    [int]$Seconds = 60
)

# By cycles: the processor time Windows gives may fall short.
Add-Type -Namespace Controller -Name Cycles -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int id);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool QueryProcessCycleTime(IntPtr process, out ulong cycles);
'@
# PROCESS_QUERY_LIMITED_INFORMATION: also works when Net Controller runs as administrator.
$process = [Controller.Cycles]::OpenProcess(0x1000, $false, $Id)
if ($process -eq [IntPtr]::Zero) { throw "Cannot read process $Id" }
$hz = (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0').'~MHz' * 1e6

[ulong]$before = 0
[ulong]$after = 0
$null = [Controller.Cycles]::QueryProcessCycleTime($process, [ref]$before)
$clock = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep $Seconds
$null = [Controller.Cycles]::QueryProcessCycleTime($process, [ref]$after)
$elapsed = $clock.Elapsed.TotalSeconds

$now = Get-Process -Id $Id
[pscustomobject]@{
    # Of the machine's total, like the "Processes" column in Task Manager.
    CpuPct    = [math]::Round(100 * ($after - $before) / $hz / $elapsed / [Environment]::ProcessorCount, 2)
    PrivateMB = [math]::Round($now.PrivateMemorySize64 / 1MB, 1)
    InRamMB   = [math]::Round($now.WorkingSet64 / 1MB, 1)
}
