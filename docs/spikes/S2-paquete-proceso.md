# S2 — ¿se puede unir cada paquete de Npcap con su proceso?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · adaptador de ExpressVPN (TUN) sobre Wi-Fi Intel AX211 · Npcap 1.88

## Veredicto: PASA

Medido una sola vez y con la VPN activa. Ver "No medido".

## Números

45 segundos, 25.181 paquetes, 128 flujos. Las tres columnas son del mismo tráfico.

| Métrica | Umbral (ambas) | Ambas | Solo ETW | Solo tabla |
| --- | --- | --- | --- | --- |
| Paquetes atribuidos | ≥ 95 % | 100,00 % | 99,98 % | 99,77 % |
| Bytes TCP atribuidos | ≥ 99 % | 100,00 % | 100,00 % | 99,98 % |
| Paquetes UDP atribuidos | — | 100,00 % | 100,00 % | 99,94 % |
| Del primer paquete al PID, p50 | — | 64 ms | 493 ms | 63 ms |
| Del primer paquete al PID, p95 | — | 497 ms | 959 ms | 125 ms |
| Del primer paquete al PID, máximo | — | 734 ms | 15.850 ms | 126 ms |

| Otras comprobaciones | Umbral | Medido |
| --- | --- | --- |
| PID distintos entre ETW y tabla | 0 | 0 de 110 flujos (88 TCP, 22 UDP) |
| Paquetes perdidos por la captura | — | 0 |
| Bytes TCP recibidos: Npcap / ETW | — | 15.543.357 / 15.389.939 (−1,0 %) |
| Bytes TCP enviados: Npcap / ETW | — | 211.049 / 210.802 (−0,1 %) |
| Bytes UDP recibidos: Npcap / ETW | — | 598.375 / 604.893 (+1,1 %) |
| Bytes UDP enviados: Npcap / ETW | — | 209.935 / 211.772 (+0,9 %) |

Los volúmenes cierran lo que S1 dejó pendiente: el envío y el UDP también cuadran, con un
margen del 1,1 %. No se ha investigado la causa de esa diferencia.

## Sin VPN

Repetido el 2026-12-22 en la Fase 1. De tres vueltas de 45 s solo vale la primera: la VPN estaba
apagada al empezar, pero se reconectó antes de que acabara. Las otras dos volvieron a medir el túnel.

| Métrica | Umbral | Wi-Fi directo | Túnel (vueltas 2 y 3) |
| --- | --- | --- | --- |
| Paquetes / flujos | — | 36.860 / 311 | 39.960 / 151 y 35.408 / 137 |
| Paquetes atribuidos, ambas fuentes | ≥ 95 % | 100,00 % (falta 1) | 100,00 % |
| Bytes TCP atribuidos, ambas fuentes | ≥ 99 % | 100,00 % | 100,00 % |
| Paquetes UDP atribuidos: ETW / tabla | — | 100,00 % / 98,77 % | 100,00 % / 99,98 % |
| PID distintos, TCP | 0 | 0 de 132 | 0 de 106 y 0 de 104 |
| PID distintos, UDP | 0 | **3 de 64** | 0 de 26 y 0 de 20 |
| UDP al puerto 443 (QUIC) | — | 1.577 de 1.577 | 33 de 33 en cada una |

**Las tres discrepancias son consultas DNS**, y en las tres ETW da el mismo PID. Lo más probable es
que se equivoque la tabla: el prototipo sigue buscando el dueño de un puerto UDP mientras no lo
encuentra, y si el socket ya se cerró acaba asignándolo al siguiente programa que usa ese puerto.
Encaja con que su peor retraso fuera de 10 s. No se pudo confirmar: ese proceso ya había terminado.

Al monitor no le afecta: el dueño de un flujo UDP lo toma solo de ETW. En la Fase 3, la tabla solo
debe valer para UDP si responde enseguida.

Se da por buena con esa vuelta (decisión del usuario): cubre el caso que faltaba. No dice cuánto
varía el resultado de una vez a otra.

## Cómo se midió

El programa como administrador y, a la vez, el tráfico de prueba sin elevar:

```powershell
.\target\release\s2-attribution.exe --seconds 45 --out target\s2-medicion.txt
.\s2-attribution\escenario.ps1
```

Desviaciones del plan:

- **Una medición en vez de tres.** El programa evalúa las tres fuentes sobre los mismos
  paquetes: compara mejor que tres ejecuciones con tráfico distinto, pero no dice cuánto
  varía el resultado de una vez a otra.
- Chrome sin ventana y con perfil temporal, para no abrir pestañas en el del usuario.
- El tráfico multicast y de difusión se cuenta aparte. No hubo.

**No medido:**

- **Sin VPN, más de una vez.** Hay una sola vuelta válida; ver "Sin VPN".
- **QUIC a fondo.** Hubo 60 paquetes UDP al puerto 443, todos atribuidos, pero la página
  forzada a QUIC falló (`ERR_QUIC_PROTOCOL_ERROR`). El resto del UDP usaba otros puertos.
- **ICMP.** `ping` fallaba en este equipo ("General failure"). Ninguna de las dos fuentes
  lo cubre, así que saldrá sin dueño.
- **Alta velocidad.** Fueron unos 560 paquetes por segundo.

## Hallazgos que afectan al diseño

- **Las dos fuentes se complementan.** La tabla responde antes y ETW recoge los flujos
  breves que ya no están en ella. Juntas no dejaron nada sin dueño.
- **La tabla sola ya da el 99,8 %** y aquí funcionó sin administrador, igual que la
  captura. Hace posible un modo sin elevar. Depende de que Npcap no se haya instalado con
  acceso solo para administradores.
- **ETW cuenta envíos que no llegan a salir.** En S1 hubo consultas DNS con origen en el
  Wi-Fi, pero al repetir consultas y capturar en ese adaptador no apareció ninguna.
  Probablemente las bloquea la VPN; no se ha confirmado. Si hay Npcap, conviene
  distinguir "intentado" de "enviado".
- **Npcap deja `wpcap.dll` fuera de la ruta de búsqueda.** Enlazar sin más impide arrancar.
  Se resuelve con `/DELAYLOAD:wpcap.dll` y `LoadLibraryExW`. Esto debería permitir también
  arrancar sin Npcap, pero falta probarlo en un equipo que no lo tenga.
- **El tipo de enlace cambia según el adaptador:** Ethernet (1) en el Wi-Fi, IP sin cabecera
  (12) en la VPN, 0 en el bucle local.
- En los eventos UDP recibidos hay que intercambiar los extremos (ver S1).

## Decisión

El motor usa las dos fuentes: la tabla al aparecer un flujo nuevo, como mucho cada 100 ms,
y ETW en continuo. Gana la primera que responda. La interfaz debe admitir que el nombre
del programa aparezca hasta un segundo después que el paquete.
