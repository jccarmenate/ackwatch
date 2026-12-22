# S5 — privilegios, servicio y named pipe

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · WebView2 158

## Veredicto: PASA

La app elevada funciona con WebView2, y un cliente sin elevar habla con un servicio que corre
como SYSTEM.

## Arranque de la app elevada

La versión elevada incrusta un manifiesto con `requireAdministrator` (feature `elevated`).

| Arranque | Resultado |
| --- | --- |
| Doble clic (1) | Aparece UAC. WebView2 carga, habla con Rust e `is_elevated` es `true` |
| `cargo run` desde terminal normal | Falla: `The requested operation requires elevation. (os error 740)` |
| `tauri dev` desde terminal normal | Compila y falla al lanzar, con el mismo error 740 |
| `cargo run` desde terminal elevada | Funciona, sin otro UAC |
| `tauri dev` desde terminal elevada | Funciona. La interfaz se recarga al tocar su código |

(1) Lanzado con `Start-Process`, que pasa por ShellExecute igual que el Explorador.

## Acceso al servicio

Servicio `VigiaSpike` como SYSTEM. 1.000 mensajes de ida y vuelta y 100 MB por cada caso.

| Lista de acceso | Cliente normal | Cliente elevado | ¿Puede un programa normal suplantar el servicio? |
| --- | --- | --- | --- |
| Solo SYSTEM y Administradores | DENEGADO | PERMITIDO | No |
| + usuario con `GRGW` (genérico) | PERMITIDO | PERMITIDO | **Sí** |
| + usuario con `0x12019b` (mínimo) | PERMITIDO | PERMITIDO | No |

| Rendimiento, cliente normal | `GRGW` | Mínimo |
| --- | --- | --- |
| Ida y vuelta, p50 / p99 | 13 / 60 µs | 12 / 76 µs |
| Transferencia | 6.461 MB/s | 5.887 MB/s |

El canal no será un cuello de botella. La transferencia es de bytes sin interpretar.

## Cómo se midió

```powershell
.\s5-service\medir.ps1
```

Pide UAC dos veces: para la app y para `admin.ps1`, que instala el servicio, mide y lo
desinstala. Al final `sc.exe query VigiaSpike` da el error 1060: no queda instalado.

Añadido al plan: la tercera lista de acceso y la prueba de suplantación.

**No medido:**

- **Arrastrar un fichero del Explorador a la ventana elevada.** Hay que hacerlo a mano. Lo
  esperable es que Windows lo bloquee, porque el Explorador no está elevado.
- Recarga al cambiar código Rust con `tauri dev` elevado.
- Varios usuarios con sesión abierta a la vez.

## Hallazgos que afectan al diseño

- **El permiso genérico de escritura permite suplantar al servicio.** `GENERIC_WRITE` incluye el
  derecho a crear instancias del pipe. Con él, cualquier programa del usuario puede recibir
  conexiones de la interfaz. La máscara `0x12019b` lo quita sin perder nada.
- **El cliente no necesita nada especial.** Con la lista mínima también conecta uno que pide
  escritura genérica al abrir (probado con el cliente de .NET).
- **La primera instancia debe exigir ser la primera** (`first_pipe_instance`). Si otro programa
  ya ha creado el pipe, el servicio falla al arrancar en vez de compartirlo. Comprobado.
- **La lista de acceso identifica al usuario, no al programa.** Cualquier programa suyo podrá
  enviar órdenes al servicio. Las órdenes que cambian el sistema (bloquear una app, cerrar
  conexiones) necesitan otra comprobación.
- El servicio debe limitar la longitud de cada mensaje. El prototipo no lo hace.

## Decisión

- **Desarrollo:** sin manifiesto elevado. Lo que exija administrador se prueba con `tauri dev`
  desde una terminal elevada. Así el trabajo normal de interfaz no pide permisos.
- **Versiones previas al servicio:** compiladas con `elevated`; piden UAC al abrir. Se ofrecerá
  un botón "Abrir" además del arrastre.
- **Producción:** interfaz sin elevar y servicio como SYSTEM.
- **Lista de acceso de partida:** `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;<SID del usuario>)`.
