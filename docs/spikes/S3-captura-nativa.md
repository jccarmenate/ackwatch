# S3 — ¿sirve pktmon en tiempo real para capturar sin Npcap?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · Wi-Fi Intel AX211 y adaptador de ExpressVPN (TUN) · pktmon 10.0.22621.4036

## Veredicto: PASA

Medido en un solo equipo con Windows 11. Falta Windows 10, que también es objetivo.

## Números

Npcap (`dumpcap`) y pktmon capturaron a la vez el mismo tráfico.

| Tráfico | Npcap | pktmon | Pérdida |
| --- | --- | --- | --- |
| UDP numerado por Wi-Fi, 13 s a 50,1 Mbit/s | 58.036 paquetes | 58.036 paquetes | 0 % (umbral < 1 %) |
| Todo el tráfico de la VPN, ventana común | 26.772 paquetes | los mismos 26.772 | 0 % |
| Descarga TCP por la VPN | 11.273 paquetes, 10.187.113 bytes | 11.273 paquetes, 10.187.113 bytes | 0 % |
| Túnel de la VPN por Wi-Fi, 26 s | 29.822 paquetes, 23.508.969 bytes | 29.822 paquetes, 23.508.969 bytes | 0 % |

Los 58.036 paquetes UDP son todos los enviados, y su contenido es idéntico en ambas capturas.

| Comprobación | Umbral | Medido |
| --- | --- | --- |
| Paquetes recortados | 0 | 0 de 135.178 |
| Eventos perdidos | — | 0 |
| Wireshark abre los ficheros | sin errores | sí (1) |
| Dirección e interfaz por paquete | sí | sí |

(1) Marca un paquete como mal formado, pero está completo: usa el puerto 3724 y Wireshark lo
interpreta como World of Warcraft.

## Cómo se midió

```powershell
.\s3-pktmon\medir.ps1 -Router <ip del router>
```

El programa abre una sesión ETW propia con el proveedor de PktMon (palabras clave `0x12`) y
ejecuta `pktmon start --capture --comp nics --pkt-size 0 --flags 0x12`. La primera
combinación del plan bastó.

Desviaciones del plan:

- **Los 50 Mbit/s no son de una descarga.** Internet no pasó de unos 11 Mbit/s con la VPN.
  Se enviaron paquetes UDP numerados al router: 50 Mbit/s de **salida**. En entrada solo se
  ha comprobado la velocidad de la descarga, unos 9 Mbit/s.
- El programa guarda un fichero por adaptador y dirección, que se unen con `mergecap`, en vez
  de un único `s3.pcap`.

**No medido:**

- **Windows 10 22H2** y adaptadores Ethernet (tipo de paquete 1).
- **CPU.** El contador dio 0,00 s en 32 s, con 120 MB escritos. No es creíble; hay que medirlo
  de otra forma.
- **Bucle local** (127.0.0.1): `--comp nics` solo incluye adaptadores de red.
- Velocidades superiores a 50 Mbit/s.

## Hallazgos que afectan al diseño

- **Significado de los campos:** `DirTag` 3 es entrada y 4 es salida. `PacketType` 3 es IP
  sin cabecera de enlace (VPN) y 2 es una trama 802.11 (Wi-Fi).
- **Con `--comp nics` no hay duplicados:** cada paquete aparece una vez por adaptador, siempre
  con `EdgeId` 1. No hace falta la eliminación de repetidos que preveía el plan.
- **El Wi-Fi llega como 802.11**, no como Ethernet, que es lo que da Npcap. `vigia-dissect`
  tiene que entender 802.11 + LLC para usar este backend.
- **Exige administrador siempre.** Npcap, en este equipo, no.
- **Solo hay una captura de pktmon en todo el sistema.** Un segundo `pktmon start` no
  interrumpe la primera, pero responde "already started" con **código de salida 0**. Hay que
  consultar el estado antes, y no detener una captura ajena.
- **`pktmon start` anuncia 704 MB de memoria.** No se ha comprobado cuánta ocupa de verdad ni
  si se puede bajar. Hay que resolverlo antes de llevarlo al producto.
- El fichero `.etl` que exige pktmon se quedó en 13 KB. No se ha averiguado por qué.
- `PktMonApi.dll` no ofrece captura en tiempo real en esta versión de Windows: leer los
  eventos ETW es la única vía aquí.
- `pktmon stop` deja el controlador PktMon cargado. Antes de la prueba estaba detenido.

## Decisión

El backend nativo entra en la Fase 3 como alternativa cuando no hay Npcap. Npcap sigue siendo
la opción preferente si está instalado: no exige elevar y entrega Ethernet también en Wi-Fi.
Condiciones para darlo por bueno: probar Windows 10 22H2 y acotar la memoria.
