# Vigía

Diagnóstico de red para Windows: qué proceso habla con quién, por dónde, y qué se dicen. "Vigía" es un nombre de trabajo.

**Estado:** versión 0.1 en pruebas, para uso propio. Enseña quién usa la red y, si se activa, decide quién puede usarla. Lo que falta está en el [plan de acción](docs/plan-de-accion.md).

## Qué hace la 0.1

Enseña en vivo qué programas usan la red: velocidad y bytes por proceso, conexiones con su RTT y sus retransmisiones, y puertos a la escucha, con la marca de si se ven desde la red o solo desde este equipo. Cada programa enseña su firma, su usuario y los servicios que contiene.

- **Velocidad en pantalla**: una ventana pequeña, siempre encima, con la velocidad total y la aplicación que más consume. Los clics la atraviesan. La esquina se elige en el icono junto al reloj; se quita desde ahí o desde el pie de la ventana.
- **Cerrar** la ventana principal deja la flotante y el icono en marcha. Con la flotante quitada, termina el programa, salvo que el cortafuegos esté activado: entonces sigue en el icono para poder avisar.
- **Doble clic o Entrar** sobre una fila abre el detalle de su proceso. **Ctrl+F** busca por nombre, PID, dirección o puerto. Un clic en una cabecera ordena. **Ctrl+C** copia la fila.
- **Exportar a CSV** guarda todo lo buscado, no solo lo visible, con el separador de tu región para que Excel lo abra en columnas.
- **Sin administrador** se ven procesos, conexiones y puertos, y la velocidad total, pero no los bytes, las velocidades ni el RTT de cada programa: Windows no los da. "Reiniciar como administrador" los activa.

## Cortafuegos

Apagado de fábrica. Se activa en su pestaña, como administrador. Desde ese momento **ningún programa se conecta sin permiso**:

- La primera vez que uno lo intenta sale un aviso con su nombre, quién lo firma y adónde va: Permitir, Bloquear o Más tarde. Sin respuesta en un minuto sigue bloqueado, y vuelve a preguntar si lo intenta pasados 15 minutos.
- La pestaña enseña quién espera, quién tiene permiso y quién no, y cuántas veces lo ha intentado.
- Cada hora se borran los programas que ya no existen. Si uno se actualiza y cambia de carpeta, la versión nueva hereda la decisión, siempre que la firme la misma empresa y la ruta solo cambie en los números. Lo que está en un USB o en la red no se borra.
- Bloquea también con Vigía cerrada y mientras arranca Windows. Al activarlo, Vigía se copia a `Archivos de programa\Vigía` y se abre sola, oculta, al iniciar sesión un administrador.
- Lo que Windows necesita para la red viene permitido, y Windows Update no. Se cambia en "Reglas de Windows".

Antes de activarlo:

- **Con una VPN, permite primero la VPN**: hasta entonces nada se conecta, ni se resuelven los nombres.
- **Con simplewall a la vez**, cada programa necesita permiso en los dos.
- A pantalla completa no sale el aviso: queda en la pestaña.
- **Desactívalo antes de borrar Vigía**, porque los filtros se quedan en Windows. Si algo va mal, esto los quita sin abrir la ventana (cierra Vigía antes):

  ```powershell
  & "$env:ProgramFiles\Vigía\vigia.exe" --desactivar-cortafuegos
  ```

## Límites conocidos

- Con una VPN activa, el tráfico aparece en cada programa y otra vez en el proceso del túnel. El total no lo cuenta dos veces: sale de los adaptadores físicos, con cabeceras incluidas, y por eso no cuadra al byte con la suma de los programas.
- Abrirla otra vez trae delante la que ya está en marcha.
- La ventana flotante no se ve sobre juegos en pantalla completa exclusiva.
- Nada se guarda al cerrar: el historial llega en la Fase 5.
- El programa no está firmado y todavía no tiene instalador. Windows puede avisar al abrirlo: es solo para uso propio.
- No ve el contenido de los paquetes, y nada sale del equipo.

## Compilar

```powershell
cargo build --release -p vigia
```

Queda en `target\release\vigia.exe`, un solo fichero.

## Entorno

Windows 10 22H2 o Windows 11, x64.

1. **Herramientas de compilación C++** (Rust en Windows las usa para enlazar). En una terminal de administrador:

   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```

2. **Toolchain MSVC de Rust, solo en esta carpeta.** No cambia el toolchain por defecto de la máquina:

   ```powershell
   rustup override set stable-x86_64-pc-windows-msvc
   rustup component add rustfmt clippy --toolchain stable-x86_64-pc-windows-msvc
   ```

   Comprobación: `rustc -vV` dentro del repo muestra `host: x86_64-pc-windows-msvc`.

3. **SDK de Npcap**, solo para capturar paquetes (los spikes ya retirados y, más adelante, la Fase 3). Descargar "Npcap SDK" de <https://npcap.com/#download>, extraer en `C:\npcap-sdk` y ejecutar `setx NPCAP_SDK_DIR C:\npcap-sdk`. La variable existe en las terminales abiertas después.

Npcap (el runtime) no se incluye ni se redistribuye con Vigía. Quien quiera capturar paquetes lo instala por su cuenta desde npcap.com.

## Terminal de administrador

ETW, pktmon y los servicios necesitan una terminal elevada. Npcap no, salvo que se instalara solo para administradores. Las pruebas del workspace de producto no: pasan sin administrador y sin Npcap.

## Qué hay en cada sitio

| Carpeta | Qué es |
| --- | --- |
| `crates/vigia-app` | La interfaz: ventana, flotante, icono y aviso. Genera `vigia.exe` |
| `crates/vigia-engine` | El motor: decide y calcula sin conocer Windows |
| `crates/vigia-win` | Todo lo que habla con Windows, incluidos los filtros del cortafuegos |
| `crates/vigia-protocol` | Los mensajes entre motor e interfaz |
| `crates/vigia-cli` | El motor sin interfaz, para desarrollo |
| `crates/vigia-dissect`, `crates/vigia-filter` | Vacíos: su sitio está reservado para las fases 3 y 4 |
| `tools/medir.ps1` | Mide el procesador y la memoria de Vigía |

| Documento | Para qué |
| --- | --- |
| [Plan de acción](docs/plan-de-accion.md) | Qué se construye, en qué orden y dónde estamos |
| [Lista de comprobación](docs/lista-de-comprobacion.md) | Lo que se prueba a mano antes de cada versión |
| Diseños: [interfaz](docs/interfaz-rust-diseno.md), [cortafuegos](docs/cortafuegos-diseno.md) | Cómo funciona cada parte y por qué |
| [Mediciones](docs/fase-1-mediciones.md) | Rendimiento y contraste con otras herramientas |
| [Prototipos](docs/spikes/RESUMEN.md) | Resultados de la Fase 0. Su código está en la etiqueta `spikes-fase-0` |
| [Planes](docs/planes/) | Los de cada fase, ya hechos, como registro |

## Antes de subir cambios

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

GitHub pasa lo mismo, y además el rendimiento del motor y las licencias de las dependencias. Las pruebas del cortafuegos que necesitan administrador solo se pasan a mano: `cargo test -p vigia-win --lib -- --ignored --test-threads 1 live_`, con `VIGIA_SIMPLEWALL` en `si` o `no`. Una de ellas bloquea durante unos segundos lo que se abra en ese momento; lo que ya esté abierto sigue conectado.

## De terceros

La lista de direcciones de telemetría de Windows es de [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker), con licencia MIT ([texto](crates/vigia-win/src/firewall/LICENSE-WindowsSpyBlocker)). Vigía todavía no tiene licencia propia: es una decisión abierta del plan.
