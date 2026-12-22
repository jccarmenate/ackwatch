# Vigía

Diagnóstico de red para Windows: qué proceso habla con quién, por dónde, y qué se dicen. "Vigía" es un nombre de trabajo.

- Plan de acción: [docs/plan-de-accion.md](docs/plan-de-accion.md)
- Fase en curso: [docs/fase-0-plan.md](docs/fase-0-plan.md)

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
