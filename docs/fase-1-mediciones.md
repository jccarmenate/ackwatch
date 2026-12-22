# Fase 1 · Mediciones

En el equipo de desarrollo (Core Ultra 9 185H, Windows 11, ExpressVPN activa), el 2026-12-22.

## Contraste con la realidad

`vigia-cli monitor --seconds 40 --json`, con administrador, mientras el `curl` de Git descargaba `10Mb.dat` de `proof.ovh.net`. Dos pasadas.

| Qué | Vigía | Referencia | Diferencia |
| --- | --- | --- | --- |
| Bytes recibidos por `curl.exe` | 10.507.414 | 10.485.760 según `curl` | +0,21 % (cabeceras HTTP y TLS); igual en las dos pasadas |
| Conexiones TCP establecidas, 8 comparaciones por pasada | 54-57 | 54-57 según `netstat -ano` | Ninguna sobra ni falta |
| Total de red en el segundo de más tráfico | 3.102.729 B/s | 3.103 KB/s de `lightway.exe`, el túnel | Sumar procesos daría 6.049.785 B/s, casi el doble |
| Eventos perdidos | 0 | — | — |

El total de los 37 s fue 1,60 y 1,67 veces la descarga porque había una llamada de Discord en marcha (120-360 KB/s): el resto por segundo cuadra.

Se usó `netstat` en lugar de `Get-NetTCPConnection` porque es más rápido, y así las dos fotos están más cerca.

## Coste de cada fuente

| Fuente | Coste | Cadencia |
| --- | --- | --- |
| Tablas de conexiones, 642 filas | 0,68 ms | 500 ms |
| Lista de procesos con identidad, 265 procesos, leyéndolos todos | 19,5 ms | Solo la primera vez: después se leen los nuevos |
| Servicios | 0,7 ms | 5 s |
| RTT de 20 conexiones | 0,3 ms | 2 s |
| Firma | 5 ms incrustada, 23 ms por catálogo | Una vez por programa, en su hilo |
| Motor: 1.000.000 de eventos | 88 ms | — |
| Motor: consulta ordenada sobre 10.000 conexiones y 300 procesos | 5,6 ms | — |

## Qué se ve con y sin administrador

| | Sin administrador | Con administrador |
| --- | --- | --- |
| Procesos sin ruta, usuario ni línea de comandos | 123 de 265 | 5 de 262 |
| RTT | No | 19 de 20 conexiones a Internet |
| Bytes y velocidades | No | Sí |

## Rendimiento de la interfaz web

Con administrador. Medición interrumpida en el minuto 20 porque se cerró la ventana; no se repite, porque esta interfaz se sustituye por una en Rust.

| Qué | Resultado | Límite |
| --- | --- | --- |
| Memoria privada, en reposo / minuto 5 / 10 / 15 | 165 / 213,5 / 217,7 / 219,5 MB | 250 MB |
| De ella, el programa en Rust | 13 / 16 / 18 / 19 MB | — |
| Procesador, por ciclos | 0,39 % | 2 % |
| Eventos perdidos bajando 200 MB | 0 | 0 |
| Fotogramas en 20 ms o menos, con el detalle abierto | 100 % de 3.592 | 95 % |
| Crecimiento entre los minutos 5 y 30 | sin dato; 6 MB hasta el 15 | 10 MB |

El tiempo de procesador que da Windows se queda corto en este equipo (24 % para un núcleo ocupado al 98 %), así que las cifras valen solo por ciclos.

## Rendimiento de la interfaz en Rust

Con administrador, el 2026-12-22, con VPN. Medido con `tools/medir.ps1`; el procesador es sobre el total del equipo. Había un juego en pantalla que quizá tapaba la ventana; una medida anterior, sin administrador, dio 1,34 %.

| Qué | Resultado | Límite |
| --- | --- | --- |
| Procesador, ventana y flotante, en reposo / descargando | 0,10 % / 0,10 % | 2 % |
| Procesador y memoria privada, solo la flotante | 0,05 % y 72,6 MB | 0,5 % y 100 MB |
| Memoria privada, ventana y flotante, en reposo / descargando | 67,6 / 68,4 MB | 250 MB |
| Memoria privada en los minutos 5 / 10 / 15 | 72,9 / 73,4 / 73,6 MB | crecer menos de 10 MB hasta el 30 |
| Fotogramas en 20 ms o menos al desplazar la tabla (sin administrador) | 100 % de 4.557; el 95 % en 4,9 ms | 95 % |
| Aplicación que más consume, durante una descarga | `curl.exe` en los 13 segundos en que bajaba | — |
| Eventos perdidos en una descarga de 60 s | 0 | 0 |
| Salir desde el icono, con administrador | 0,1-0,3 s, y no queda la sesión `vigia-monitor` | — |
| Una copia con administrador sustituye a la que no lo tiene | Sí | — |
| Una segunda copia sin administrador ante una con él | Se va en 153 ms | — |

La medida de memoria se cortó en el minuto 15; hasta el 30 no hay dato. La primera salida desde el icono falló porque el guion de la prueba usaba un número de menú que ya había cambiado; con el correcto, tres de tres.
