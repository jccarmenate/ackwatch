# Lista de comprobación de cada versión

Lo que las pruebas automáticas no cubren. Se hace con el programa instalado, no con la compilación de desarrollo.

## Abrir y cerrar

- [ ] Doble clic: abre sin pedir permisos, con el aviso de modo básico y "—" en bytes y velocidades, nunca 0.
- [ ] "Reiniciar como administrador" y **cancelar** el aviso de Windows: la ventana sigue igual.
- [ ] Repetir y **aceptar**: queda una sola ventana, sin aviso y con velocidades.
- [ ] Con la elevada abierta, abrir otra sin elevar: modo básico; la primera sigue midiendo.
- [ ] Con la elevada abierta, abrir otra también elevada: avisa de que ya hay otra midiendo.
- [ ] Al cerrar la elevada, `logman query -ets` (como administrador) no enseña `vigia-monitor`.
- [ ] Matarla desde el Administrador de tareas y volver a abrirla: mide otra vez.

## Datos

- [ ] Descargar un fichero de tamaño conocido con `curl.exe`: los bytes recibidos cuadran, con un 1 % de margen.
- [ ] Las conexiones de un navegador coinciden con las de `netstat -ano`.
- [ ] Conectar la VPN: sale "VPN activa" y el total no se duplica. Desconectarla: desaparece.
- [ ] Suspender el equipo unos minutos y reanudar: la gráfica enseña un hueco, no un pico.
- [ ] Una conexión IPv6 enseña su RTT.

## Uso

- [ ] Solo con teclado: cambiar de vista, ordenar, buscar (Ctrl+F), moverse por las filas, abrir el detalle con Entrar y cerrarlo con Escape.
- [ ] Las tres vistas y el detalle en claro y en oscuro, en español y en inglés.
- [ ] Al 150 % de escala y con la ventana al mínimo (900 × 600), nada se corta sin barra de desplazamiento.
- [ ] Exportar con una búsqueda puesta y abrir el CSV en Excel con doble clic: tildes y columnas bien.

## Rendimiento

Con la versión de distribución, como administrador y con Procesos abierta: `.\tools\medir.ps1`.

- [ ] En reposo: menos del 2 % del procesador y de 250 MB de memoria privada.
- [ ] Minimizada: menos del 0,5 %.
- [ ] Descarga de 60 s: la barra de estado no enseña eventos perdidos.
- [ ] Entre los minutos 5 y 30 crece menos de 10 MB.
