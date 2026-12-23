# Lista de comprobación de cada versión

Lo que las pruebas automáticas no cubren. Se hace con `target\release\vigia.exe`, no con la compilación de desarrollo.

## Abrir y cerrar

- [ ] Doble clic: abre sin pedir permisos, con el aviso de modo básico, la velocidad total, y "—" en los bytes y velocidades de cada programa, nunca 0.
- [ ] "Reiniciar como administrador" y **cancelar** el aviso de Windows: la ventana sigue igual.
- [ ] Repetir y **aceptar**: queda una sola ventana, sin aviso y con velocidades.
- [ ] Con una abierta, abrir otra, con y sin administrador: la primera pasa delante y la segunda se va.
- [ ] Con una sin administrador abierta, abrir otra con él: queda solo la que mide.
- [ ] Cerrar con la flotante a la vista: siguen la flotante y el icono. Cerrar con ella quitada: termina.
- [ ] Al cerrar la elevada, `logman query -ets` (como administrador) no enseña `vigia-monitor`.
- [ ] Matarla desde el Administrador de tareas y volver a abrirla: mide otra vez.

## Ventana flotante e icono

- [ ] Se ve encima de las demás, semitransparente, y un clic sobre ella llega a la ventana de debajo.
- [ ] No sale en la barra de tareas ni en Alt+Tab.
- [ ] Durante una descarga, la segunda línea dice el programa que descarga. Con VPN también, y no la VPN.
- [ ] Clic en el icono: abre Vigía delante. Menú: esquinas, mostrar u ocultar, salir.
- [ ] Con dos pantallas de distinta escala, y al cambiar la escala, sigue en su esquina de la principal.
- [ ] Al reiniciar el Explorador de Windows, el icono vuelve.

## Cortafuegos

Activarlo corta la red de lo que no tenga permiso: con el trabajo guardado, y la VPN permitida lo primero.

- [ ] Sin administrador, la pestaña lo explica y no deja activarlo.
- [ ] Activarlo: `curl.exe` saca el aviso y no conecta. Permitir: conecta. Los nombres se resuelven.
- [ ] El aviso no quita el foco a lo que se está escribiendo, no tapa la flotante y no sale con un juego a pantalla completa.
- [ ] Bloquear, permitir y olvidar varias filas a la vez desde la pestaña.
- [ ] Reiniciar Windows: Vigía se abre sola, solo el icono y la flotante, sin pedir permisos. Lo bloqueado lo está también antes de iniciar sesión.
- [ ] Cerrar Vigía del todo: lo bloqueado sigue bloqueado.
- [ ] Actualizar un programa que cambia de carpeta, como Discord: conserva el permiso, y la versión vieja desaparece de la lista.
- [ ] Desconectar un USB con un programa permitido: sigue en la lista.
- [ ] Con simplewall a la vez: la pestaña lo dice, y un programa necesita permiso en los dos.
- [ ] Abrir una versión más nueva como administrador: la copia de `Archivos de programa\Vigía` se actualiza.
- [ ] `vigia.exe --desactivar-cortafuegos`: vuelve toda la red, y no queda la tarea "Vigía" en el Programador de tareas.
- [ ] Desactivar desde la pestaña: lo mismo.

## Datos

- [ ] Descargar un fichero de tamaño conocido con `curl.exe`: los bytes recibidos cuadran, con un 1 % de margen.
- [ ] Las conexiones de un navegador coinciden con las de `netstat -ano`.
- [ ] Conectar la VPN: sale "VPN activa" y el total no se duplica. Desconectarla: desaparece.
- [ ] Suspender el equipo unos minutos y reanudar: la gráfica enseña un hueco, no un pico.
- [ ] Una conexión IPv6 enseña su RTT.

## Uso

- [ ] Solo con teclado: cambiar de vista, ordenar, buscar (Ctrl+F), moverse por las filas, abrir el detalle con Entrar y cerrarlo con Escape.
- [ ] Las cuatro vistas, el detalle y el aviso en claro y en oscuro, en español y en inglés.
- [ ] Al 150 % de escala y con la ventana al mínimo (1020 × 600), nada se corta sin barra de desplazamiento.
- [ ] Exportar con una búsqueda puesta y abrir el CSV en Excel con doble clic: tildes y columnas bien.

## Rendimiento

Con la versión de distribución, como administrador y con Procesos abierta: `.\tools\medir.ps1`.

- [ ] En reposo: menos del 2 % del procesador y de 250 MB de memoria privada.
- [ ] Cerrada, solo con la flotante: menos del 0,5 % y de 100 MB.
- [ ] Descarga de 60 s: la barra de estado no enseña eventos perdidos.
- [ ] Entre los minutos 5 y 30 crece menos de 10 MB.
