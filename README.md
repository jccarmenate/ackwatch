# Vigía

Diagnóstico de red para Windows: qué proceso habla con quién, por dónde, y qué se dicen. "Vigía" es un nombre de trabajo.

- Plan de acción: [docs/plan-de-accion.md](docs/plan-de-accion.md)
- Fase en curso: [docs/fase-1-plan.md](docs/fase-1-plan.md)
- Mediciones: [docs/fase-1-mediciones.md](docs/fase-1-mediciones.md)
- Antes de cada versión: [docs/lista-de-comprobacion.md](docs/lista-de-comprobacion.md)

## Qué hace la 0.1

Enseña en vivo qué programas usan la red: velocidad y bytes por proceso, conexiones con su RTT y sus retransmisiones, y puertos a la escucha, con la marca de si se ven desde la red o solo desde este equipo. Cada programa enseña su firma, su usuario y los servicios que contiene.

- **Doble clic o Entrar** sobre una fila abre el detalle de su proceso. **Ctrl+F** busca por nombre, PID, dirección o puerto. Un clic en una cabecera ordena. **Ctrl+C** copia la fila.
- **Exportar a CSV** guarda todo lo buscado, no solo lo visible, con el separador de tu región para que Excel lo abra en columnas.
- **Sin administrador** se ven procesos, conexiones y puertos, pero no bytes, velocidades ni RTT: Windows no los da. "Reiniciar como administrador" los activa.

Límites conocidos:

- Con una VPN activa, el tráfico aparece en cada programa y otra vez en el proceso del túnel. El total de arriba no lo cuenta dos veces.
- Solo una ventana a la vez puede medir. Las demás funcionan sin bytes.
- Nada se guarda al cerrar: el historial llega en la Fase 5.
- El instalador no está firmado. Windows avisará al abrirlo: es solo para uso propio.
- No ve el contenido de los paquetes, y nada sale del equipo.

## Compilar

```powershell
npm --prefix app ci
npm --prefix app run tauri build
```

El instalador queda en `target\release\bundle\`.

## Entorno

Windows 10 22H2 o Windows 11, x64.

1. **Herramientas de compilación C++** (Tauri en Windows necesita MSVC). En una terminal de administrador:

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

4. **Node y npm** para la interfaz.

Npcap (el runtime) no se incluye ni se redistribuye con Vigía. Quien quiera capturar paquetes lo instala por su cuenta desde npcap.com.

## Terminal de administrador

ETW, pktmon y los servicios necesitan una terminal elevada. Npcap no, salvo que se instalara solo para administradores. Las pruebas del workspace de producto no: pasan sin administrador y sin Npcap.

## Prototipos de la Fase 0

El código se retiró; está en la etiqueta `spikes-fase-0`. Los resultados y las decisiones, en [docs/spikes/RESUMEN.md](docs/spikes/RESUMEN.md).
