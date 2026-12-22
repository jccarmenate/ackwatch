# Compara pktmon con Npcap (dumpcap) sobre el mismo tráfico. Pide permiso de administrador.
param(
    [Parameter(Mandatory)][string]$Router,
    [string]$Wifi = 'Wi-Fi',
    [string]$Vpn = 'Local Area Connection 2',
    [string]$Descarga = 'https://proof.ovh.net/files/1Gb.dat',
    [string]$Curl = 'C:\Program Files\Git\mingw64\bin\curl.exe',
    [string]$Dumpcap = 'C:\Program Files\Wireshark\dumpcap.exe'
)
$raiz = Split-Path $PSScriptRoot
$dir = Join-Path $raiz "target\s3-$(Get-Date -Format HHmmss)"
New-Item -ItemType Directory $dir | Out-Null
$s3 = Start-Process "$raiz\target\release\s3-pktmon.exe" -Verb RunAs -WindowStyle Minimized -ArgumentList '32', "`"$dir`"" -PassThru -ErrorAction Stop
$informe = "$dir\informe.txt"
$fin = (Get-Date).AddSeconds(90)
# Test-Path primero: Select-String aborta el bucle si el fichero aún no existe.
while (-not ((Test-Path $informe) -and (Select-String $informe -Pattern '^READY|^ERROR' -Quiet)) -and (Get-Date) -lt $fin) { Start-Sleep -Milliseconds 200 }
if (-not ((Test-Path $informe) -and (Select-String $informe -Pattern '^READY' -Quiet))) { "no arrancó: $informe"; exit 1 }

$ref = foreach ($par in @(@($Wifi, 'wifi'), @($Vpn, 'vpn'))) {
    Start-Process $Dumpcap -ArgumentList '-q', '-B', '64', '-i', "`"$($par[0])`"", '-a', 'duration:28', '-w', "`"$dir\ref-$($par[1]).pcapng`"" -NoNewWindow -PassThru -RedirectStandardError "$dir\dumpcap-$($par[1]).txt"
}
Start-Sleep 3
& $Curl -s -f -o NUL --max-time 8 -w "CURL bytes=%{size_download} vel=%{speed_download} local=%{local_port} ip=%{remote_ip}\n" $Descarga
node "$PSScriptRoot\enviar-udp.js" $Router 13 50
$ref | Wait-Process
while (-not (Select-String $informe -Pattern '^END' -Quiet)) { Start-Sleep 1 } # Wait-Process no puede esperar a un proceso elevado
"DIR $dir"
