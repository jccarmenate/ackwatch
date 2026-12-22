# Interfaz en Rust y ventana flotante · diseño

Estado: aprobado por el usuario (2026-12-22).

## Qué y por qué

Pedido por el usuario: que toda la aplicación sea Rust, sin nada web, y que tenga una ventana flotante
con la velocidad de conexión y la aplicación que más consume en ese momento.

Interpretación nuestra: es para ver quién ocupa la red sin tener Vigía abierta. Por eso la ventana
flotante tiene que gastar poco: hoy la parte web ocupa unos 200 MB y la de Rust, 18 MB.

## Qué se verá

### Ventana flotante

```
┌──────────────────────────┐
│ ↓ 12,4 MB/s   ↑ 310 kB/s │
│ chrome.exe     11,8 MB/s │
└──────────────────────────┘
```

- Semitransparente, encima de las demás, sin salir en la barra de tareas. Los clics la atraviesan.
- Se actualiza cada segundo. Enseña lo que se usa ahora, no la velocidad máxima de la línea.
- La aplicación que más consume es la de mayor bajada más subida, con la media de 2 segundos que ya usa
  la tabla. Sin tráfico, la segunda línea queda vacía.
- Sin administrador: velocidad total, leída de los contadores del adaptador, y "Para ver la aplicación,
  abre Vigía como administrador".
- Con VPN, solo compite el tráfico de dentro del túnel, para no señalar siempre a la propia VPN. Límite:
  no señala una aplicación que vaya por fuera del túnel. Si el túnel no da eventos, compiten todas.
- No se ve sobre juegos en pantalla completa exclusiva.

### Icono junto al reloj

Menú: abrir Vigía, mostrar u ocultar la ventana flotante, esquina (cuatro) y salir. Se recuerdan la
esquina y si estaba visible. Con la flotante visible, cerrar Vigía deja solo la flotante y el icono;
con la flotante oculta, cerrar Vigía termina el programa, como ahora.

### Ventana principal

Lo mismo que hoy: procesos en árbol, conexiones, puertos, filtro, orden, detalle con gráfica de cinco
minutos, copiar, exportar a CSV, reiniciar como administrador, español e inglés, claro y oscuro, manejo
completo con teclado y lector de pantalla.

## Alternativas

| Forma | A favor | En contra |
| --- | --- | --- |
| Tauri y la flotante en Rust | Nada que rehacer | Sigue habiendo web. **Descartada por el usuario** |
| **egui** (elegida por nosotros) | Rust puro, licencia MIT/Apache, tablas, varias ventanas y accesibilidad | Aspecto propio, no el de Windows. Al dejar pasar los clics la ventana puede no verse ([egui 2537](https://github.com/emilk/egui/issues/2537)); se evita activándolo tras crearla |
| Slint | Aspecto más cuidado | Idioma propio para las pantallas; gratis solo si se anuncia Slint |
| Win32 directo | Lo más ligero | Habría que construir a mano tablas, gráfica y accesibilidad |

## Cómo

- El motor, `vigia-win`, el protocolo y el CLI se quedan. La interfaz habla con el motor con los mismos
  mensajes, para poder separarlos en un servicio más adelante.
- `app/` pasa a ser un programa de Rust. Se borran Tauri, React, TypeScript, npm y sus pasos en GitHub.
- Nuevo en el motor: la aplicación que más consume. Nuevo en `vigia-win`: contadores del adaptador.
- Un solo `.exe`. El instalador vuelve al preparar la distribución (Fase 9).

## Primero, una prueba de usar y tirar

Antes de rehacer nada, un prototipo con una tabla en vivo de 100.000 filas y la ventana flotante. Sigue
adelante si, en este equipo:

| Qué | Límite |
| --- | --- |
| La flotante se ve, es semitransparente, queda encima y deja pasar los clics | sí |
| Solo la flotante: memoria y procesador | menos de 100 MB y del 0,5 % |
| Ventana principal abierta: memoria y procesador | menos de 250 MB y del 2 % |
| Desplazar la tabla: fotogramas en 20 ms o menos | 95 % |

Si egui no cumple, se prueba Slint antes de escribir más código.

**Resultado (2026-12-22): cumple.** Con datos inventados y sin el motor, que añade unos 19 MB:

| Qué | Medido |
| --- | --- |
| Flotante visible, encima y con clics que la atraviesan | sí; el arreglo de egui 2537 funciona |
| Solo la flotante | 58 MB y 0,02 % |
| Tras abrir y cerrar la principal | 60 MB y 0,02 % |
| Ventana principal abierta | 62 MB y 0,45 % |
| Desplazar 100.000 filas | 100 % de 3.078 fotogramas en 20 ms o menos; el peor, 16,4 ms |

Aprendido: las fuentes de egui no traen las flechas, hay que usar las de Windows; con fondo al 67 % se lee mal y al
85 % bien; y mientras la tabla se desplaza sin pausa, la flotante no se actualiza (2,5 s de retraso en
desplazamientos a ráfagas).

## Hecho cuando

- No queda nada web en el repositorio y cada punto de "Ventana principal" funciona.
- Cada regla de la ventana flotante tiene su prueba o su línea en la lista de comprobación.
- Se cumplen los límites de arriba con el programa real.
- La semana de uso en lugar de TCPView, que cierra la Fase 1, se hace ya con esta interfaz.

## Fuera

Arrancar con Windows, test de velocidad, elegir colores o tamaño, arrastrar la flotante y varias
aplicaciones en ella.
