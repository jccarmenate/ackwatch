# Mide S1: tres descargas con curl comparadas con lo que ETW atribuye a cada una.
# Lanzar desde una terminal de administrador. Dura unos dos minutos.
param(
    [string]$Url = 'https://proof.ovh.net/files/10Mb.dat',
    # El curl de Git: en esta máquina simplewall no deja salir al de System32.
    [string]$Curl = 'C:\Program Files\Git\mingw64\bin\curl.exe',
    [int]$Seconds = 100
)
$ErrorActionPreference = 'Stop'
$spikes = Split-Path $PSScriptRoot
$exe = "$spikes\target\release\s1-etw-usage.exe"
$log = "$spikes\target\s1-medicion.txt"
$err = "$spikes\target\s1-error.txt"

$spike = Start-Process $exe -ArgumentList '--seconds', $Seconds -RedirectStandardOutput $log -RedirectStandardError $err -NoNewWindow -PassThru
$null = $spike.Handle # sin esto PowerShell no conserva los datos del proceso al terminar
while (-not (Select-String -Path $log -Pattern '^READY' -Quiet)) {
    if ($spike.HasExited) { Get-Content $err; exit 1 }
    Start-Sleep -Milliseconds 200
}

$descargas = foreach ($i in 1..3) {
    Write-Host "Descarga $i de 3..."
    $out = "$spikes\target\s1-curl.txt"
    $p = Start-Process $Curl -ArgumentList '-s', '-f', '-o', 'NUL', '--max-time', '30', '-w', '%{size_download}', "`"$Url`"" -RedirectStandardOutput $out -NoNewWindow -PassThru -Wait
    if ($p.ExitCode -ne 0) { Write-Warning "curl ha salido con $($p.ExitCode): descarga incompleta o rechazada" }
    [pscustomobject]@{ Pid = $p.Id; Bytes = [long](Get-Content $out) }
}

Write-Host 'Esperando a que termine la medición...'
$spike.WaitForExit()
$resumen = @(foreach ($d in $descargas) {
    $total = Select-String -Path $log -Pattern "^TOTAL pid=$($d.Pid) .*rx_bytes=(\d+)"
    $etw = if ($total) { [long]$total.Matches[0].Groups[1].Value } else { 0 }
    $e = if ($d.Bytes) { [math]::Abs($etw - $d.Bytes) / $d.Bytes * 100 } else { [double]::NaN }
    'DESCARGA pid={0} curl={1} etw={2} error_pct={3:N3}' -f $d.Pid, $d.Bytes, $etw, $e
    Select-String -Path $log -Pattern "^CONN pid=$($d.Pid) " | ForEach-Object Line
})
$resumen += Select-String -Path $log -Pattern '^EVENTS' | ForEach-Object Line
$resumen += 'CPU segundos={0:N2} de {1}' -f $spike.TotalProcessorTime.TotalSeconds, $Seconds
$resumen | Tee-Object -FilePath "$spikes\target\s1-resumen.txt"
