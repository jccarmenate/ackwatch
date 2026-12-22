# S1 — ¿ETW da bytes por proceso fiables desde Rust?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · Wi-Fi Intel AX211, con ExpressVPN activa (protocolo Lightway) · programa en `ab9a96c`

## Veredicto: PASA

## Números

| Métrica | Umbral | Medido |
| --- | --- | --- |
| Error, descarga completa de 10.485.760 bytes | < 5 % | 0,21 % |
| Error, descarga cortada en 10.332.608 bytes | < 5 % | 0,26 % |
| Error, descarga cortada en 7.124.464 bytes | < 5 % | 0,29 % |
| Puerto remoto de las tres | 443 | 443 |
| Eventos perdidos / búferes perdidos | — | 0 / 0 de 48.580 eventos |
| Eventos que no se pudieron interpretar | — | 0 |
| Latencia hasta el callback, p50 / p99 | — | 181 ms / 981 ms |
| CPU del programa | — | 0,05 s en 110 s |

El error es siempre por exceso: ETW cuenta los bytes de TCP, que incluyen TLS y
cabeceras HTTP; `curl` cuenta solo el contenido del fichero.

## Cómo se midió

Sesión de 110 s con `spikes/s1-etw-usage/medir.ps1` como administrador, y mientras tanto:

```powershell
curl.exe -s -o NUL --max-time 9 -w '%{size_download}' https://proof.ovh.net/files/10Mb.dat
curl.exe -s -o NUL --max-time 9 -w '%{size_download}' https://nodejs.org/dist/v24.0.0/node-v24.0.0-x64.msi
curl.exe -s -o NUL --max-time 30 -w '%{size_download}' https://proof.ovh.net/files/10Mb.dat
```

Desviaciones del plan:

- Las tres descargas se lanzaron a mano. Las del guion fallaron porque su dirección
  respondía 403; el guion ya está corregido, pero no se ha vuelto a ejecutar elevado.
- Entre 7 y 10 MB en vez de 100 MB: la conexión iba a cerca de 1 MB/s.
- Se usó el `curl` de Git: el cortafuegos del equipo no deja salir al de Windows.

**No medido:** la comparación con el Monitor de recursos. El envío y UDP/QUIC aparecen
en los datos con valores verosímiles, pero sin contrastar. S2 los contrasta con Npcap.
Tampoco se ha probado a alta velocidad, así que "0 perdidos" vale para ~1 MB/s.

## Hallazgos que afectan al diseño

- **La VPN duplica el tráfico.** El proceso del túnel (`lightway.exe`) recibió 31,3 MB
  mientras el resto de programas sumaba 28,9 MB: es el mismo tráfico, dentro y fuera
  del túnel. Sumar por procesos daría el doble. Hay que reconocer los túneles y no
  sumarlos en el total.
- **Los procesos breves se quedan sin nombre.** 2 de 30 ya habían terminado cuando llegó
  su primer evento. Preguntar a Windows por el PID no basta: hay que registrar los
  arranques de proceso (proveedor `Microsoft-Windows-Kernel-Process`).
- **El tráfico local también cuenta.** Las conexiones a 127.0.0.1 generan eventos, y en
  los dos extremos. Deben separarse del uso de red.
- **Los extremos cambian según el protocolo.** En TCP `saddr` es siempre el local, también al
  recibir. En UDP recibido (43 y 59) `saddr` es el remoto y hay que intercambiarlos. El
  programa de S1 no lo hace: sus totales por proceso son correctos, pero parte cada flujo
  UDP en dos líneas `CONN`.
- **Los puertos llegan en orden de red** y `ferrisetw` no los convierte.
- **Hasta 1 s de retraso** (p99), por el vaciado de búferes de ETW. La atribución de cada
  paquete tiene que admitir que el dueño llegue tarde.
- `ferrisetw` no da los eventos perdidos; se obtienen con `ControlTraceW`.

## Decisión

Fuente de uso por proceso: el proveedor de manifiesto `Microsoft-Windows-Kernel-Network`.
No hace falta el NT Kernel Logger.
