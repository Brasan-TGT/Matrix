# Matrix Network Connector - v21

## Estructura del proyecto
- `main.py`: Punto de entrada principal que abre la interfaz gráfica redimensionable al instante.
- `scanner/network_scanner.py`: Descubrimiento en tiempo real, estados de filtrado y análisis de seguridad por dispositivo.
- `connectors/actions.py`: Verificación de puerto/binario, lanzamiento de conexiones y diagnóstico de éxito o error.
- `ui/matrix_window.py`: Tarjetas incrementales, direcciones ocultas por defecto y acceso directo a RDP cuando se detecta el puerto 3389.
- La cabecera del inventario agrupa en vivo los equipos detectados por categoría: consolas, teléfonos, ordenadores, televisores, routers/gateways, impresoras, cámaras y otros.
- `scanner/smb_enumerator.py`: módulo propio de inventario SMB/RPC de Matrix, con llamadas limitadas y resultados JSON; no lanza enum4linux-ng.

## Privacidad y detección de filtrado

- Al abrir o reescanear, Matrix muestra el alcance antes de empezar. Lee las rutas IPv4 privadas conocidas por Kali: la LAN de la interfaz de la ruta predeterminada y las redes privadas enrutadas explícitamente por esa misma puerta de enlace. Las redes con más de 4.096 direcciones aparecen desmarcadas para evitar iniciar por accidente un barrido enorme. La ruta `default` nunca se escanea como rango.
- El descubrimiento solo incluye redes visibles en la tabla de rutas; no puede deducir otras VLAN/subredes del router si este no las anuncia ni están configuradas en Kali. Para incorporarlas hace falta una ruta autorizada explícita y volver a abrir el selector. Matrix valida que los objetivos sean IPv4 privados.
- El proceso separa descubrimiento de hosts y evaluación de exposición por dispositivo. Sigue ideas generales del flujo de Nessus (descubrir activos y luego evaluar los seleccionados), pero Matrix usa su propio código y Nmap; no instala Nessus, no copia plugins/código de Tenable y no ofrece cobertura equivalente a Nessus. Tenable documenta que sus plantillas separan Host Discovery de la evaluación, y que los análisis autenticados pueden realizar más comprobaciones que los no autenticados ([plantillas de escaneo](https://docs.tenable.com/nessus/Content/ScanAndPolicyTemplates.htm), [evaluaciones autenticadas](https://docs.tenable.com/cyber-exposure-studies/vulnerability-management/Content/vuln-assessment-scanning.htm)).
- El informe distingue los indicadores positivos de los errores de comprobación, incluye salida de evidencia NSE y, si aparece, referencia CVE. Añade acciones iniciales de mitigación. Un positivo es un indicio a validar; Matrix no confirma explotación. “No detectada” tampoco significa “no vulnerable”. No ejecuta exploits ni prueba contraseñas.
- En el análisis TCP, los puertos sin respuesta ahora muestran el error observado por puerto y separan timeout, ruta inalcanzable y denegación local. El timeout es compatible con filtrado silencioso, pérdida, límite del host u otras causas; no es un diagnóstico concluyente de firewall o vulnerabilidad. El informe sugiere validar desde otro punto autorizado y contrastar con registros/reglas del host y router. Los puertos que no respondieron no reciben pruebas NSE de servicio porque Matrix no confirmó que haya un servicio accesible.

- Las direcciones IP y MAC no se muestran inicialmente. Cada tarjeta permite mostrarlas u ocultarlas.
- La etiqueta `Posible filtrado/firewall` indica que Nmap observó puertos filtrados o sin respuesta. Es una señal, no una confirmación de que exista un firewall: también pueden influir el host, la red y las reglas intermedias.
- Antes de iniciar `ANALIZAR SEGURIDAD`, aparece una configuración para escoger 1.000 puertos o todos (1–65535), concurrencia de 8–64 sondas, espera por respuesta y una tasa de 5/10/25/50 sondas por segundo aplicada al sondeo TCP y a Nmap. Se muestra una confirmación antes de empezar. El informe registra la configuración. La tasa controla el inicio de sondas; el tráfico real puede variar con respuestas y reintentos. El análisis identifica servicios/versiones y ejecuta únicamente scripts NSE etiquetados a la vez `safe` y `vuln`. El informe agrupa puertos por rangos y entrega un veredicto por cada puerto abierto.
- El análisis es no autenticado; no prueba contraseñas ni explota vulnerabilidades. `filtered` es una observación desde el punto donde se ejecuta el escaneo y no permite identificar por sí sola qué firewall o regla produjo el estado. Para revisar el firewall como dispositivo, selecciónalo explícitamente por su IP de administración dentro del alcance autorizado.
- El escaneo de todos los puertos puede tardar varios minutos. Menos concurrencia y un ritmo Nmap menor generan menos solicitudes en paralelo y pueden alargar el análisis. Los scripts NSE no garantizan impacto cero; usa la opción únicamente en equipos de laboratorio o con autorización.
- Si se detecta `3389/tcp` abierto, la tarjeta ofrece `ABRIR ESCRITORIO RDP`. Tras introducir el usuario, FreeRDP lo reutiliza, abre el escritorio a pantalla completa y Matrix se minimiza para dejarlo visible. La autenticación y la contraseña siguen bajo control del cliente RDP.
- Los escaneos y las conexiones remotas son visibles para sistemas que los registren. Ejecuta la herramienta solo en redes propias o con autorización.
- La barra superior abre un panel independiente de errores y diagnósticos, con exportación a `.txt` y borrado manual. No registra contraseñas.
- El botón global `CONECTAR SMB` abre un selector con los equipos detectados, su nombre/IP y si TCP/445 apareció abierto; al abrir el panel desde una tarjeta, ese equipo queda seleccionado. También se puede introducir manualmente un dominio/IP. Matrix implementa las comprobaciones seleccionables mediante Impacket: metadatos SMB, recursos compartidos, nombres de dominio SAMR, grupos, usuarios y política de contraseñas. Las listas se limitan a los primeros 100 elementos y a una sola página de respuesta. La sesión intenta acceso anónimo una sola vez; no solicita ni prueba credenciales. El panel permite limitar comprobaciones y llamadas DCE/RPC, añadir pausas y definir timeout. No realiza ciclos RID, fuerza bruta ni consultas LDAP amplias.
- El panel SMB conserva visible el botón de inicio y el área de salida; si el equipo elegido no mostró TCP/445, avisa antes de iniciar para evitar confundir una conexión no disponible con una enumeración sin resultados.
- Mientras se ejecuta SMB, el panel cambia a una vista de progreso con la comprobación actual, avance por fases y llamadas DCE/RPC usadas; al finalizar muestra el informe y completa el indicador.
- `ERRORES (n)` queda en la barra superior en todo momento; abre una ventana independiente de registro, incluso mientras se muestra el progreso del escaneo.
- El diseño de este inventario toma como referencia ideas generales de enum4linux-ng, como separar comprobaciones y presentar resultados estructurados. Matrix implementa sus propias funciones y no copia ni ejecuta ese proyecto. Impacket es la biblioteca de protocolo usada para SMB/RPC; consulta su licencia y documentación antes de redistribuir Matrix.

## Ejecución

Instala Nmap, Tkinter y Avahi. Para RDP, instala el paquete FreeRDP que ofrezca tu distribución (`xfreerdp3` o `xfreerdp`):

```bash
sudo apt update
sudo apt install -y nmap python3-tk avahi-utils python3-impacket
```

Descomprime el ZIP y ejecuta la aplicación:

```bash
mkdir -p ~/matrix_connector
unzip -o matrix_connector-v21.zip -d ~/matrix_connector
cd ~/matrix_connector
chmod +x main.py
sudo python3 main.py
```
