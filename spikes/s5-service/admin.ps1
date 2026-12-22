# Parte con privilegios de S5. La lanza medir.ps1; no hace falta ejecutarla a mano.
# Instala el servicio temporal VigiaSpike y lo desinstala siempre, también si algo falla.
param([string]$Dir, [string]$Sid)
$bin = Join-Path (Split-Path $PSScriptRoot) 'target\release'
$app = Join-Path (Split-Path $PSScriptRoot) 's4-ui-volume'
$log = "$Dir\admin.txt"
function Write-Log($texto) { $texto | ForEach-Object { "$_" } | Add-Content $log }
function Remove-Spike {
    sc.exe stop VigiaSpike | Out-Null
    foreach ($i in 1..25) { if ((sc.exe query VigiaSpike | Out-String) -notmatch 'RUNNING|PENDING') { break }; Start-Sleep -Milliseconds 200 }
    sc.exe delete VigiaSpike | Out-Null
}
function Test-Client($quien) {
    foreach ($prueba in @('ping', '1000'), @('stream', '104857600'), @('suplantar')) {
        Write-Log "$quien $($prueba -join ' '): $(& "$bin\client.exe" @prueba 2>&1)"
    }
}
$base = 'D:(A;;GA;;;SY)(A;;GA;;;BA)'
$listas = [ordered]@{
    'solo-admins'     = $base
    'usuario-GRGW'    = "$base(A;;GRGW;;;$Sid)"
    'usuario-minimo'  = "$base(A;;0x12019b;;;$Sid)"
}
try {
    foreach ($nombre in $listas.Keys) {
        Write-Log "=== $nombre"
        New-Service VigiaSpike -BinaryPathName "`"$bin\svc.exe`" --sddl $($listas[$nombre])" -StartupType Manual -ErrorAction Stop | Out-Null
        Start-Service VigiaSpike -ErrorAction Stop
        Start-Sleep -Milliseconds 500
        Test-Client 'elevado'
        New-Item "$Dir\listo-$nombre" -ItemType File | Out-Null
        foreach ($i in 1..150) { if (Test-Path "$Dir\hecho-$nombre") { break }; Start-Sleep -Milliseconds 200 }
        Remove-Spike
    }
} catch { Write-Log "ERROR $_" } finally {
    Remove-Spike
    Start-Sleep -Milliseconds 500
    Write-Log "=== limpieza: $(sc.exe query VigiaSpike)"
}
Get-Process elevada -ErrorAction SilentlyContinue | Stop-Process # la del "doble clic" de medir.ps1
# Arranques de la app desde una terminal elevada.
Set-Location $app
$env:CARGO_TERM_COLOR = 'never'
foreach ($caso in 'cargo', 'dev') {
    $json = "$Dir\$caso-elevado.json"
    $orden = if ($caso -eq 'cargo') { "cargo run --release --features elevated,tauri/custom-protocol --manifest-path src-tauri\Cargo.toml -- elevacion `"$json`"" } else { "npx tauri dev --features elevated -- -- elevacion `"$json`"" }
    $p = Start-Process cmd -ArgumentList '/c', "$orden > `"$Dir\$caso-elevado.txt`" 2>&1" -PassThru -WindowStyle Hidden
    foreach ($i in 1..80) { if (Test-Path $json) { break }; Start-Sleep -Milliseconds 500 }
    if ($caso -eq 'dev' -and (Test-Path $json)) {
        # Recarga en caliente: al tocar el fuente, la página vuelve a cargar y a escribir el informe.
        $antes = (Get-Content $json -Raw | ConvertFrom-Json).loaded_at
        Start-Sleep 2
        (Get-Item src\main.tsx).LastWriteTime = Get-Date
        foreach ($i in 1..20) { Start-Sleep -Milliseconds 500; $despues = (Get-Content $json -Raw | ConvertFrom-Json).loaded_at; if ($despues -ne $antes) { break } }
        Write-Log "recarga en caliente: $($despues -ne $antes)"
    }
    Write-Log "app $caso elevado: $(if (Test-Path $json) { Get-Content $json -Raw } else { 'no arrancó' })"
    taskkill.exe /T /F /PID $p.Id 2>&1 | Out-Null # solo el árbol que se acaba de lanzar
    Start-Sleep 1
}
Write-Log 'END'
