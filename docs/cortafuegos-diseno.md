# Cortafuegos · diseño

Estado: aprobado por el usuario (2026-12-23). Lo marcado con † se decidió después, al escribirlo.

## Qué y por qué

Pedido por el usuario: un cortafuegos parecido a simplewall; saber qué se está intentando conectar; que se limpie
solo cuando un programa ya no existe (se actualizó); y lo demás, como viene simplewall de fábrica. Interpretación
nuestra: es para dejar simplewall y tenerlo todo en Vigía.

En su equipo, simplewall 3.8.5 guarda 470 programas y 237 ya no existen: 44 entradas de `claude.exe` (existen 3) y
22 de Discord (existe 1). De esos 237, 173 siguen permitidos: quien ocupe esa ruta tendría conexión.

Adelanta la Fase 8 y cambia su base: el plan usaba el Firewall de Windows, que no pregunta por lo saliente.

## Qué se verá

### Aviso

```
Discord.exe quiere conectarse
Discord Inc. (firma válida)
162.159.135.232:443 · TCP · saliente
[Permitir]  [Bloquear]  [Más tarde]
```

- Encima de las demás ventanas, sin quitar el foco. Uno cada vez, con cuántos esperan.
- Sin respuesta en 60 s se va y el programa sigue bloqueado y pendiente. "Más tarde" hace lo mismo al momento.
- Con un juego o una presentación a pantalla completa no sale; el intento queda en la lista.
- Un aviso por programa, no por conexión. Se vuelve a avisar de un pendiente pasados 15 minutos †.
- Permitir y Bloquear valen para entrada y salida, y para cualquier destino. Bloquear no vuelve a avisar.

### Pestaña Cortafuegos

- Apagado: qué hace y un botón "Activar". Sin administrador, el botón lo pide.
- Encendido: tabla de programas con estado (pendiente, permitido, bloqueado), último destino, intentos, última vez,
  firma y ruta. Primero los pendientes. Botones para permitir, bloquear y olvidar lo elegido. Los mismos filtro,
  orden, teclado y copia que en las otras tablas.
- Reglas de Windows: lista con casillas, con los mismos valores de fábrica que simplewall.
- "Desactivar" quita todos los filtros y el arranque automático. No toca los de otros programas.
- Si simplewall tiene filtros puestos, un aviso: con los dos, un programa necesita permiso en ambos.

## Reglas

| De fábrica, como simplewall | |
| --- | --- |
| Entrada y salida | bloqueadas, salvo lo permitido |
| Conexiones internas del equipo | permitidas |
| Durante el arranque de Windows y con Vigía cerrada | bloqueado igual |
| Puertos cerrados | no contestan (modo sigiloso) |
| DNS, DHCP, IGMP, LLMNR, mDNS, NetBIOS, hora, SSDP, UPnP, WS-Discovery, indicador de Internet, certificados, seguridad local (`lsass`), KMS | permitido |
| Windows Update, cuenta de Microsoft, impresoras de red, RDP, SMB, SNMP, IPsec | bloqueado, con casilla |
| Telemetría de Windows | bloqueada antes que cualquier permiso |

La lista de telemetría es `data/firewall/spy.txt` de WindowsSpyBlocker (MIT, 167 direcciones), con su aviso de
licencia. De simplewall (GPL-3) no se copia código ni ficheros.

**Limpieza.** Al abrir y cada hora se borran los programas cuyo fichero ya no existe, con sus filtros. Solo si Windows
dice "no existe": si falta la unidad o no hay permiso para mirar, no se toca.

**Actualizaciones.** Un programa nuevo hereda la decisión, permitido o bloqueado †, de otro si coinciden:

- el nombre del fichero;
- la carpeta, sin contar los números: `app-1.0.9170` y `app-1.0.9171` son la misma;
- el firmante, con firma válida en los dos. El del antiguo se guarda al decidir, porque luego ya no está.

Si no, pregunta. Sin firma no se hereda nunca. El primer intento de la versión nueva falla, porque se comprueba al
verlo bloqueado; el siguiente ya pasa.

## Alternativas

| Forma | A favor | En contra |
| --- | --- | --- |
| **Filtros de Windows (WFP)** (elegida) | Bloquea y avisa de lo bloqueado; es lo que usa simplewall; no hay que instalar un controlador | Hay que programar cada filtro |
| Firewall de Windows | Poco código | No avisa de lo saliente; en este equipo está apagado |
| Controlador propio | Podría parar la conexión hasta que se conteste | Firma de Microsoft y riesgo de pantallazo; descartado desde el principio |

## Cómo

- **Motor** (`vigia-engine`): decisiones, herencia, limpieza y cola de avisos, sin nada de Windows.
- **`vigia-win`**: filtros, aviso de bloqueos, arranque automático y pantalla completa.
- **Filtros en grupo propio.** Se ponen y se quitan en una sola operación: o todo o nada. Un bloqueo de otro
  cortafuegos sigue mandando, y el nuestro también.
- **Arranque automático †.** Al activar, `vigia.exe` se copia a `Archivos de programa\Vigía` y una tarea de Windows lo
  abre al iniciar sesión, como administrador y sin ventana, solo con la flotante y el icono. La copia es obligatoria:
  una tarea elevada que apunta a una carpeta del usuario daría administrador a cualquier programa que cambie el
  fichero. Por lo mismo, las decisiones se guardan ahí y no en la carpeta del usuario.
- **Salida de emergencia †.** `vigia.exe --desactivar-cortafuegos` lo quita todo sin abrir la ventana.

## Límites conocidos

- No se puede retener la conexión hasta que contestes: el primer intento falla y el programa tiene que reintentar.
- El aviso dice `svchost.exe`, no qué servicio de dentro: Windows no lo cuenta.
- Permitir un programa vale para esa ruta: si lo cambian por otro en el mismo sitio, sigue permitido. Como simplewall.
- Al borrar Vigía sin desactivar antes, los filtros se quedan. Lo resolverá el instalador (Fase 9).

## Hecho cuando

- Cada regla de arriba tiene su prueba automática o su línea en la lista de comprobación.
- Con filtros de prueba en este equipo: un programa no permitido no conecta y sale el aviso; al permitirlo, conecta;
  tras desactivar no queda ningún filtro de Vigía.
- Un programa que no es administrador no puede cambiar ni las decisiones ni el fichero que arranca solo.
- Se siguen cumpliendo los límites de memoria y procesador de la Fase 1.

## Fuera

Reglas por IP o puerto, permisos temporales, registro en fichero, importar las decisiones de simplewall y preguntar
por cada servicio de `svchost.exe`.
