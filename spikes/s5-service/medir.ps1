# S5: pide permiso de administrador dos veces, una para la app elevada y otra para el servicio.
$bin = Join-Path (Split-Path $PSScriptRoot) 'target\release'
$app = Join-Path (Split-Path $PSScriptRoot) 's4-ui-volume\src-tauri\target\elevada.exe'
$dir = Join-Path (Split-Path $PSScriptRoot) "target\s5-$(Get-Date -Format HHmmss)"
New-Item -ItemType Directory $dir | Out-Null
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Wait-File($ruta, $segundos) {
    $fin = (Get-Date).AddSeconds($segundos)
    while (-not (Test-Path $ruta) -and (Get-Date) -lt $fin) { Start-Sleep -Milliseconds 200 }
    Test-Path $ruta
}

# Equivale al doble clic: el Explorador también lanza por ShellExecute.
Start-Process $app -ArgumentList 'elevacion', "`"$dir\doble-clic.json`""
"doble clic: $(if (Wait-File "$dir\doble-clic.json" 60) { Get-Content "$dir\doble-clic.json" -Raw } else { 'no arrancó' })"

Start-Process pwsh -Verb RunAs -WindowStyle Minimized -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSScriptRoot\admin.ps1`"", '-Dir', "`"$dir`"", '-Sid', $sid
foreach ($nombre in 'solo-admins', 'usuario-GRGW', 'usuario-minimo') {
    if (-not (Wait-File "$dir\listo-$nombre" 60)) { "sin servicio: $nombre"; break }
    foreach ($prueba in @('ping', '1000'), @('stream', '104857600'), @('suplantar')) {
        "$nombre normal $($prueba -join ' '): $(& "$bin\client.exe" @prueba 2>&1)"
    }
    New-Item "$dir\hecho-$nombre" -ItemType File | Out-Null
}
"DIR $dir"
