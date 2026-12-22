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
