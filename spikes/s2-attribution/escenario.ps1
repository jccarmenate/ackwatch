# Tráfico variado durante menos de un minuto, sin permisos de administrador.
# Chrome va sin ventana y con un perfil temporal: no toca el del usuario.
param(
    [string[]]$Sitios = @('https://es.wikipedia.org', 'https://www.mozilla.org', 'https://www.rust-lang.org'),
    [string]$SitioQuic = 'https://www.google.com',
    [string]$Descarga = 'https://proof.ovh.net/files/10Mb.dat',
    [string]$Curl = 'C:\Program Files\Git\mingw64\bin\curl.exe',
    [string]$Chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
)
$perfil = Join-Path $env:TEMP "vigia-s2-$PID"
$comunes = '--headless=new', "--user-data-dir=$perfil", '--no-first-run', '--virtual-time-budget=5000', '--dump-dom'

$bajada = Start-Process $Curl -ArgumentList '-s', '-o', 'NUL', '--max-time', '30', $Descarga -NoNewWindow -PassThru
foreach ($sitio in $Sitios) { "$sitio -> $((& $Chrome @comunes $sitio 2>$null | Out-String).Length) caracteres" }
$servidor = ([uri]$SitioQuic).Host
"QUIC $SitioQuic -> $((& $Chrome @comunes "--origin-to-force-quic-on=${servidor}:443" $SitioQuic 2>$null | Out-String).Length) caracteres"

foreach ($i in 1..20) { Resolve-DnsName "vigia-$i.example.com" -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Out-Null }
ping.exe -n 10 1.1.1.1 | Out-Null
$bajada.WaitForExit()
Remove-Item -Recurse -Force $perfil -ErrorAction SilentlyContinue
