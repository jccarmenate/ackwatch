# Fase 0 — resumen de los spikes

2026-12-22 · un solo equipo: Intel Core Ultra 9 185H, 16 GB, Windows 11 Home 22631, ExpressVPN activa

Los cinco pasan. El código está en la etiqueta de git `spikes-fase-0`, carpeta `spikes/`.

| Spike | Veredicto | Número principal | Decisión tomada |
| --- | --- | --- | --- |
| [S1 · Uso por proceso](S1-uso-por-proceso.md) | PASA | Error de 0,21–0,29 % (umbral 5 %) | Fuente: proveedor de manifiesto `Microsoft-Windows-Kernel-Network`. No hace falta el NT Kernel Logger |
| [S2 · Paquete ↔ proceso](S2-paquete-proceso.md) | PASA | 100 % de 25.181 paquetes atribuidos, 0 contradicciones | Tabla de conexiones y ETW a la vez; gana la primera que responda. La interfaz tolera hasta 1 s de retraso |
| [S3 · Captura sin Npcap](S3-captura-nativa.md) | PASA | 0 pérdidas en 58.036 paquetes a 50 Mbit/s | El backend nativo (pktmon) entra en la Fase 3 como alternativa. Npcap, si está, tiene preferencia |
| [S4 · Interfaz con volumen](S4-interfaz-volumen.md) | PASA con `--disable-gpu` | 210 MB y 99,5 % de fotogramas ≤ 20 ms; por defecto, 384 MB | JSON por páginas, con las filas en Rust. Sin tope de filas. WebView2 dibuja sin tarjeta gráfica |
| [S5 · Privilegios](S5-privilegios.md) | PASA | 12 µs de ida y vuelta (p50) con un servicio SYSTEM | Desarrollo sin manifiesto elevado, desde terminal de administrador si hace falta. Pipe: `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;<SID del usuario>)` |

## Lo que sigue sin comprobarse

| Pendiente | Spike | Cuándo |
| --- | --- | --- |
| Atribución sin VPN, con muchos flujos sobre Wi-Fi o Ethernet | S2 | Antes de dar por buena la Fase 1 |
| Fluidez con `--disable-gpu` en un equipo modesto y con gráficas | S4 | Fase 1, al tener la primera gráfica |
| Memoria real de pktmon (anuncia 704 MB) y su uso de CPU | S3 | Inicio de la Fase 3 |
| Windows 10 22H2 | S3 y todos | Fase 1 para el Monitor, Fase 3 para pktmon |
| Arranque en un equipo sin Npcap | S2 | Fase 3 |
| Más de 50 Mbit/s, entrada rápida, QUIC a fondo y Ethernet | S2, S3 | Fase 3 |
| Arrastrar un fichero a la ventana elevada | S5 | Fase 3 |
| Varios usuarios con sesión abierta | S5 | Fase 5 |
