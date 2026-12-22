# S4 — ¿aguanta Tauri una tabla de un millón de filas en vivo?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · pantalla de 2560×1600 a 240 Hz, escala 150 %

## Veredicto: PASA, con WebView2 dibujando sin tarjeta gráfica

Con la configuración por defecto de Tauri **no cumple** el límite de memoria.

## Números

Un millón de filas a 20.000 por segundo. Memoria privada de la aplicación y todos sus procesos.

| Métrica | Umbral | Ventana, por defecto | **Ventana, `--disable-gpu`** | Empuje, `--disable-gpu` |
| --- | --- | --- | --- | --- |
| Memoria máxima | < 300 MB | 384 MB ✗ | **210 MB** ✓ | 1.365 MB |
| Fotogramas ≤ 20 ms, barrido | ≥ 95 % | 100 % | **99,5 %** ✓ | 99,76 % |
| Fotogramas ≤ 20 ms, siguiendo la cola | — | 100 % | 100 % | 100 % |
| Fotogramas ≤ 20 ms, velocidad de lectura | — | 99,89 % | 100 % | 100 % |
| Fotograma típico (p50) en el barrido | — | 4,2 ms | 9,7 ms | 8,1 ms |
| Procesador en los 77 s | — | 3,3 s | 4,8 s | 11,5 s |
| `get_rows` de 200 filas, p50 / p95 | — | 4,1 / 5,7 ms | 5,0 / 12,7 ms | — |

A pantalla completa y sin tarjeta gráfica (alimentación acelerada a 100.000 filas/s): 226 MB y
100 % de fotogramas ≤ 20 ms.

**Altura máxima de un elemento:** 22.369.620 px con escala del 150 %, es decir **932.067 filas**
de 24 px. Un millón no cabe.

## Cómo se midió

```powershell
npm run tauri build -- --no-bundle
.\medir.ps1 -Modo ventana      # o empuje; -Maximizada para pantalla completa
```

La prueba recorre sola las tres fases: seguir la cola, barrido completo en 10 s y lectura a unas
250 filas por segundo. La columna "por defecto" se midió antes de añadir `--disable-gpu` a
`tauri.conf.json`.

Desviaciones del plan:

- **Tabla propia en vez de `@tanstack/react-virtual`.** Con filas de altura fija, saber cuáles se
  ven es una división. Tampoco habría resuelto el límite de altura.
- **Rust guarda los datos compactos** (unos 30 MB por millón) y genera el texto al pedir la fila.
- **Sin repetir con lotes binarios**, que era el plan B. JavaScript usaba como mucho 25 MB: el
  exceso estaba fuera de él y cambiar el formato no lo habría quitado.
- Prueba automática en lugar de botones.

**No medido:**

- Equipos modestos. Sin tarjeta gráfica dibuja el procesador, y este es muy rápido. **Es el
  riesgo principal de esta decisión.**
- Gráficas y animaciones, que son lo que más usa la tarjeta gráfica.
- Desplazamiento con rueda o arrastrando la barra: la prueba mueve la tabla por programa.
- El equipo no estaba en reposo durante las pruebas: había otras aplicaciones abiertas.

## Hallazgos que afectan al diseño

- **Reutilizar los elementos de las filas.** La primera versión creaba y destruía todas las filas
  en cada fotograma, y el proceso de la página llegaba a 361 MB. Con la posición como clave de
  React, en vez del número de fila, bajó a 142 MB.
- **Pedir las páginas de una en una y solo las visibles.** Pidiéndolas todas, el barrido generaba
  4.140 peticiones y 17,7 ms de espera típica. Así son 1.646 y 5 ms.
- **En un barrido muy rápido la tabla se ve vacía** hasta que frena: pasan unas 100.000 filas por
  segundo y ninguna página llega a tiempo. A velocidad de lectura no hubo ninguna fila vacía.
- **Por encima de 932.067 filas hay que comprimir el recorrido de la barra.** El prototipo ya lo
  hace y llega bien a la última fila. El límite depende de la escala de la pantalla.
- **Cargar el final antes de anunciar el nuevo total** evita el parpadeo al seguir la cola.
- `additionalBrowserArgs` sustituye las opciones por defecto de Tauri: hay que volver a incluir
  `--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection`.

## Decisión

- Transporte en JSON por páginas, con las filas en Rust. No hace falta binario.
- Sin tope de filas en la interfaz, con la barra comprimida por encima del límite.
- `--disable-gpu` de partida. Antes de la primera versión pública hay que probarlo en un equipo
  modesto y con las gráficas. Si no va fluido, la alternativa es aceptar unos 400 MB.
