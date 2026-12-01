import re
import subprocess
import ipaddress
import concurrent.futures
import errno
import os
import socket
import threading
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Callable

PUERTOS_AMPLIADOS = (
    "21,22,23,53,80,111,135,139,443,445,515,548,554,631,987,1883,1900,3074,3389,"
    "5000,5353,5555,5900,62078,7000,7001,8000,8008,8009,8080,8443,9000,9100,9295,9296,9302"
)


def obtener_subred_local() -> str:
    salida = subprocess.getoutput("ip -4 route show default")
    m = re.search(r"dev\s+(\S+)", salida)
    if m:
        interfaz = m.group(1)
        ip_info = subprocess.getoutput(f"ip -4 addr show {interfaz}")
        m_cidr = re.search(r"inet\s+(\d+\.\d+\.\d+\.)\d+/(\d+)", ip_info)
        if m_cidr:
            return f"{m_cidr.group(1)}0/{m_cidr.group(2)}"
    return "192.168.1.0/24"


def obtener_redes_enrutadas() -> list[str]:
    """Devuelve redes privadas locales/enrutadas por la puerta de enlace predeterminada.

    Solo se consideran rutas explícitas de la tabla IPv4; nunca se interpreta la
    ruta default como un rango escaneable. Esto no revela subredes que el router
    no haya anunciado/configurado en el equipo.
    """
    salida = subprocess.getoutput("ip -o -4 route show")
    puerta = None
    interfaz_default = None
    for linea in salida.splitlines():
        campos = linea.split()
        if campos and campos[0] == "default":
            if "via" in campos:
                puerta = campos[campos.index("via") + 1]
            if "dev" in campos:
                interfaz_default = campos[campos.index("dev") + 1]
            break

    redes: list[str] = []
    for linea in salida.splitlines():
        campos = linea.split()
        if not campos or campos[0] == "default" or "/" not in campos[0]:
            continue
        try:
            red = ipaddress.ip_network(campos[0], strict=False)
        except ValueError:
            continue
        if red.version != 4 or not red.is_private or red.is_loopback or red.is_link_local:
            continue
        via = campos[ campos.index("via") + 1 ] if "via" in campos else None
        dev = campos[ campos.index("dev") + 1 ] if "dev" in campos else None
        scope_link = "scope" in campos and campos[campos.index("scope") + 1] == "link"
        pertenece_a_router = puerta is not None and via == puerta
        pertenece_a_lan = interfaz_default is not None and dev == interfaz_default and scope_link
        if pertenece_a_router or pertenece_a_lan:
            cidr = str(red)
            if cidr not in redes:
                redes.append(cidr)

    if not redes:
        try:
            candidata = ipaddress.ip_network(obtener_subred_local(), strict=False)
            if candidata.is_private and candidata.version == 4:
                redes.append(str(candidata))
        except ValueError:
            pass
    return redes


def obtener_nombres_mdns() -> dict[str, str]:
    mdns_raw = subprocess.getoutput("timeout 1.5 avahi-browse -art 2>/dev/null")
    nombres_mdns: dict[str, str] = {}
    serv_actual = ""
    for linea in mdns_raw.splitlines():
        if linea.startswith("="):
            serv_actual = linea.strip()
        elif "address = [" in linea:
            m_ip = re.search(r"\[(\d+\.\d+\.\d+\.\d+)\]", linea)
            if m_ip:
                ip_m = m_ip.group(1)
                nombres_mdns[ip_m] = (nombres_mdns.get(ip_m, "") + " " + serv_actual).strip()
    return nombres_mdns


def es_mac_aleatoria_movil(mac_line: str) -> bool:
    m = re.search(r"MAC Address:\s*[0-9A-Fa-f]([26AEae]):", mac_line)
    return bool(m)


def detectar_modelo_consola(p_str: str, info: str) -> str | None:
    if any(p in p_str for p in ["9295/tcp", "9296/tcp", "987/tcp", "9302/tcp"]) or any(
        m in info for m in ["SONY INTERACTIVE", "PLAYSTATION", "PS4", "PS5", "28:40:DD"]
    ):
        if "PS5" in info or "9302/tcp" in p_str or "28:40:DD" in info:
            return "CONSOLA SONY PLAYSTATION 5"
        if "PS4" in info or "987/tcp" in p_str:
            return "CONSOLA SONY PLAYSTATION 4"
        return "CONSOLA SONY PLAYSTATION (PS4 / PS5)"

    if "3074/tcp" in p_str or any(m in info for m in ["XBOX", "MICROSOFT CORP"]):
        if any(x in info for x in ["SERIES", "XBOX-SYSTEMOS"]):
            return "CONSOLA MICROSOFT XBOX SERIES X|S"
        if "XBOXONE" in info or "XBOX ONE" in info:
            return "CONSOLA MICROSOFT XBOX ONE"
        return "CONSOLA MICROSOFT XBOX (ONE / SERIES)"

    if "NINTENDO" in info or "SWITCH" in info:
        return "CONSOLA NINTENDO SWITCH"
    if "VALVE" in info or "STEAMDECK" in info:
        return "CONSOLA VALVE STEAM DECK"
    return None


def clasificar_dispositivo(ip: str, datos: dict) -> str:
    p_str = " ".join(datos["puertos"])
    info = (datos["mac"] + " " + datos["host"]).upper()

    modelo_consola = detectar_modelo_consola(p_str, info)
    if modelo_consola:
        return modelo_consola
    if "62078/tcp" in p_str or "548/tcp" in p_str or any(
        m in info for m in ["APPLE", "IPHONE", "IPAD", "MACBOOK", "APPLE-MOBDEV", "COMPANION-LINK"]
    ):
        if "MACBOOK" in info or "MAC" in info:
            return "ORDENADOR APPLE (MAC)"
        return "MOVIL APPLE (IPHONE / IPAD)"
    if any(m in info for m in ["SAMSUNG", "GALAXY"]):
        return "MOVIL SAMSUNG GALAXY"
    if any(m in info for m in ["XIAOMI", "REDMI", "POCO"]):
        return "MOVIL XIAOMI / REDMI / POCO"
    if any(m in info for m in ["HUAWEI", "HONOR"]):
        return "MOVIL HUAWEI / HONOR"
    if any(m in info for m in ["OPPO", "REALME", "ONEPLUS"]):
        return "MOVIL OPPO / REALME / ONEPLUS"
    if "MOTOROLA" in info:
        return "MOVIL MOTOROLA"
    if "GOOGLE" in info and "8008/tcp" not in p_str:
        return "MOVIL GOOGLE PIXEL"
    if "5555/tcp" in p_str or "ANDROID" in info:
        return "MOVIL ANDROID"
    if any(p in p_str for p in ["9100/tcp", "631/tcp", "515/tcp"]) or any(
        m in info for m in ["CANON", "EPSON", "BROTHER", "HP LASERJET", "PRINTER"]
    ):
        return "IMPRESORA DE RED"
    if "554/tcp" in p_str or any(
        m in info for m in ["HIKVISION", "DAHUA", "AXIS", "AMCREST", "REOLINK", "IPCAM", "CAMARA"]
    ):
        return "CAMARA IP / CCTV"
    if any(p in p_str for p in ["8008/tcp", "8009/tcp", "8443/tcp"]) or any(
        m in info for m in ["GAOSHENGDA", "BRAVIA", "TIZEN", "LG ELECTRONICS", "CHROMECAST", "ROKU"]
    ):
        return "TELE / SMART TV"
    if ip.endswith(".1") or any(
        m in info for m in ["SAGEMCOM", "TP-LINK", "ARCADYAN", "MITRASTAR", "ZTE", "CISCO"]
    ):
        return "ROUTER / GATEWAY"
    if any(p in p_str for p in ["135/tcp", "139/tcp", "445/tcp", "3389/tcp", "5900/tcp", "22/tcp"]) or any(
        m in info for m in ["ASUSTEK", "INTEL", "DELL", "HP", "LENOVO", "MSI", "GIGABYTE", "KALI"]
    ):
        return "ORDENADOR / PC"
    if es_mac_aleatoria_movil(datos["mac"]):
        return "MOVIL (PRIVACIDAD WI-FI ACTIVA)"
    return "ORDENADOR / EQUIPO RED"


def escanear_red_tiempo_real(
    subred: str | list[str],
    on_update: Callable[[dict[str, dict], str], None] | None = None,
) -> dict[str, dict]:
    equipos: dict[str, dict] = {}
    subredes = [subred] if isinstance(subred, str) else list(subred)
    redes_validas: list[str] = []
    for candidata in subredes:
        try:
            red = ipaddress.ip_network(candidata, strict=False)
        except ValueError:
            continue
        if red.version == 4 and red.is_private and not red.is_loopback and not red.is_link_local:
            if str(red) not in redes_validas:
                redes_validas.append(str(red))
    if not redes_validas:
        if on_update:
            on_update({}, "No hay redes IPv4 privadas válidas seleccionadas.")
        return equipos

    bloques_salida: list[str] = []
    for indice, red in enumerate(redes_validas, start=1):
        if on_update:
            on_update({}, f"Descubriendo equipos: red {indice}/{len(redes_validas)} · {red}…")
        try:
            proceso = subprocess.run(
                ["nmap", "-sn", "-PR", "-PU5353", "-PS62078,80,443,3389,8008,554,9100", "-T4", red],
                capture_output=True, text=True, timeout=1800, check=False,
            )
            bloques_salida.append(proceso.stdout)
            if proceso.stderr and proceso.returncode not in (0, 1) and on_update:
                on_update({}, f"Nmap devolvió estado {proceso.returncode} en {red}: {proceso.stderr.strip()[:240]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            if on_update:
                on_update({}, f"No se pudo descubrir {red}: {exc}")
    ping_raw = "\n".join(bloques_salida)
    nombres_mdns = obtener_nombres_mdns()

    ip_temp = None
    for linea in ping_raw.splitlines():
        m_ip = re.search(r"Nmap scan report for (?:([^\s(]+) \()?(\d+\.\d+\.\d+\.\d+)\)?", linea)
        if m_ip:
            host = m_ip.group(1) or ""
            ip_temp = m_ip.group(2)
            extra_mdns = nombres_mdns.get(ip_temp, "")
            nombre_combinado = (host + " " + extra_mdns).strip() or "Sin nombre resuelto"
            equipos[ip_temp] = {
                "host": nombre_combinado,
                "mac": "",
                "macaddr": "",
                "puertos": [],
                "filtrados": 0,
                "escaneo_ok": False,
                "tipo": "ORDENADOR / EQUIPO RED",
                "escaneado": False,
            }
            equipos[ip_temp]["tipo"] = clasificar_dispositivo(ip_temp, equipos[ip_temp])
        elif ip_temp and "MAC Address:" in linea:
            equipos[ip_temp]["mac"] = linea.strip()
            mac = re.search(r"MAC Address:\s*([0-9A-Fa-f:]{17})", linea)
            if mac:
                equipos[ip_temp]["macaddr"] = mac.group(1).upper()
            equipos[ip_temp]["tipo"] = clasificar_dispositivo(ip_temp, equipos[ip_temp])

    if on_update:
        on_update(
            dict(equipos),
            f"{len(equipos)} equipos encontrados. Analizando puertos en tiempo real...",
        )

    for idx, ip in enumerate(list(equipos.keys()), start=1):
        if on_update:
            on_update(
                dict(equipos),
                f"Analizando puertos ({idx}/{len(equipos)}) en {equipos[ip]['host']}...",
            )
        ports_raw = subprocess.getoutput(
            f"nmap -sS -Pn -n -T4 --reason -p {PUERTOS_AMPLIADOS} {ip}"
        )
        equipos[ip]["escaneo_ok"] = "Nmap done:" in ports_raw
        for linea in ports_raw.splitlines():
            resumenes_filtrados = re.findall(
                r"(\d+)\s+filtered tcp ports?", linea, re.IGNORECASE
            )
            equipos[ip]["filtrados"] += sum(map(int, resumenes_filtrados))
            if "/tcp" in linea:
                partes = linea.split()
                if len(partes) >= 3 and partes[1] == "open":
                    puerto_fmt = f"{partes[0]} ({partes[2]})"
                    if puerto_fmt not in equipos[ip]["puertos"]:
                        equipos[ip]["puertos"].append(puerto_fmt)
                        equipos[ip]["tipo"] = clasificar_dispositivo(ip, equipos[ip])
                        if on_update:
                            on_update(
                                dict(equipos),
                                f"Puerto {puerto_fmt} abierto en el dispositivo -> [{equipos[ip]['tipo']}]",
                            )
                elif len(partes) >= 2 and "filtered" in partes[1]:
                    equipos[ip]["filtrados"] += 1

        equipos[ip]["escaneado"] = True
        equipos[ip]["tipo"] = clasificar_dispositivo(ip, equipos[ip])

        if on_update:
            estado_filtro = (
                f" Posible filtrado en {equipos[ip]['filtrados']} puerto(s)."
                if equipos[ip]["filtrados"]
                else " Sin señales de filtrado en los puertos revisados."
            )
            on_update(
                dict(equipos),
                f"[{equipos[ip]['tipo']}] análisis completado: "
                f"{len(equipos[ip]['puertos'])} puerto(s) abierto(s).{estado_filtro}",
            )

    return equipos


def escanear_red(subred: str) -> dict[str, dict]:
    return escanear_red_tiempo_real(subred, on_update=None)


def escanear_puertos_objetivo(ip: str) -> dict[str, bool]:
    res = subprocess.getoutput(
        "nmap -sS -Pn -n -T4 -p "
        "21,22,23,80,443,445,554,3389,5555,5900,8008,8080,8443,9100 "
        f"--open {ip}"
    )
    return {
        "ftp": "21/tcp open" in res,
        "ssh": "22/tcp open" in res,
        "telnet": "23/tcp open" in res,
        "rdp": "3389/tcp open" in res,
        "cast": "8008/tcp open" in res,
        "smb": "445/tcp open" in res,
        "adb": "5555/tcp open" in res,
        "vnc": "5900/tcp open" in res,
        "rtsp": "554/tcp open" in res,
        "printer": "9100/tcp open" in res,
        "web": any(p in res for p in ["80/tcp open", "443/tcp open", "8080/tcp open", "8443/tcp open"]),
    }


def analizar_seguridad_objetivo(
    ip: str,
    on_progress: Callable[[int | None, str], None] | None = None,
    limite_puertos: int = 65535,
    concurrencia: int = 64,
    timeout_conexion: float = 0.5,
    max_rate_tcp: int = 25,
    max_rate_nmap: int = 25,
    timing_nmap: int = 3,
) -> str:
    """Clasifica cada puerto TCP y busca indicios NSE safe+vuln en puertos abiertos."""
    try:
        direccion = ipaddress.ip_address(ip)
        if direccion.version != 4:
            return "ANÁLISIS NO INICIADO\nEste análisis por puertos está preparado para direcciones IPv4."
        objetivo = str(direccion)
    except ValueError:
        return f"ANÁLISIS NO INICIADO\nLa dirección IP no es válida: {ip}"

    limite_puertos = max(1, min(int(limite_puertos), 65535))
    concurrencia = max(1, min(int(concurrencia), 64))
    timeout_conexion = max(0.2, min(float(timeout_conexion), 1.5))
    max_rate_tcp = max(1, min(int(max_rate_tcp), 50))
    max_rate_nmap = max(1, min(int(max_rate_nmap), 50))
    timing_nmap = max(2, min(int(timing_nmap), 4))
    inicio = time.monotonic()
    estados_por_puerto: dict[int, str] = {}
    causas_por_puerto: dict[int, str] = {}
    rate_lock = threading.Lock()
    next_probe_time = [time.monotonic()]

    def _probar_puerto(puerto: int) -> tuple[int, str, str]:
        with rate_lock:
            ahora = time.monotonic()
            espera = max(0.0, next_probe_time[0] - ahora)
            next_probe_time[0] = max(ahora, next_probe_time[0]) + 1.0 / max_rate_tcp
        if espera:
            time.sleep(espera)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_conexion)
        try:
            resultado = sock.connect_ex((objetivo, puerto))
        except OSError as exc:
            resultado = exc.errno or errno.EIO
        finally:
            sock.close()
        if resultado == 0:
            estado, causa = "open", "Conexión TCP establecida."
        elif resultado == errno.ECONNREFUSED:
            estado, causa = "closed", "El destino rechazó la conexión TCP (connection refused)."
        elif resultado == errno.ETIMEDOUT:
            estado, causa = "filtered", f"Sin respuesta TCP antes del timeout configurado ({timeout_conexion:g} s)."
        elif resultado in {errno.EHOSTUNREACH, errno.ENETUNREACH, getattr(errno, "EHOSTDOWN", -1)}:
            estado, causa = "unreachable", f"El sistema informó destino/red inalcanzable ({os.strerror(resultado)})."
        elif resultado in {errno.EACCES, getattr(errno, "EPERM", -1)}:
            estado, causa = "local_policy", f"El sistema local denegó la conexión ({os.strerror(resultado)}); no identifica una regla remota."
        else:
            estado, causa = "filtered", f"No se completó la conexión; error de socket {resultado}: {os.strerror(resultado)}."
        return puerto, estado, causa

    completados = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrencia) as executor:
        for primer_puerto in range(1, limite_puertos + 1, concurrencia):
            bloque = range(primer_puerto, min(primer_puerto + concurrencia, limite_puertos + 1))
            for puerto, estado, causa in executor.map(_probar_puerto, bloque):
                estados_por_puerto[puerto] = estado
                causas_por_puerto[puerto] = causa
            completados += len(bloque)
            if on_progress:
                transcurrido = int(time.monotonic() - inicio)
                on_progress(
                    int(completados * 75 / limite_puertos),
                    f"Comprobando puertos TCP: {completados}/{limite_puertos} · "
                    f"{transcurrido // 60:02d}:{transcurrido % 60:02d} transcurridos",
                )

    abiertos_num = [p for p, estado in estados_por_puerto.items() if estado == "open"]
    servicios_abiertos: dict[int, str] = {}
    scripts_por_puerto: dict[int, dict[str, list[str]]] = {
        p: {"hallazgos": [], "errores": [], "informacion": []} for p in abiertos_num
    }
    detalles_scripts: list[str] = []
    aviso_nmap = ""
    codigo = 0

    if abiertos_num:
        if on_progress:
            on_progress(75, "Puertos comprobados; Nmap está identificando servicios y revisando vulnerabilidades…")
        comando = [
            "nmap", "-Pn", "-n", "-sT", "-sV", "-T" + str(timing_nmap),
            "--max-rate", str(max_rate_nmap), "--reason", "--stats-every", "1s",
            "--script", "safe and vuln", "-p", ",".join(map(str, abiertos_num)),
            "-oX", "-", objetivo,
        ]
        try:
            with tempfile.NamedTemporaryFile(prefix="matrix_nmap_", suffix=".xml", delete=False) as tmp:
                xml_path = tmp.name
            try:
                errores = []
                with open(xml_path, "w", encoding="utf-8") as xml_file:
                    proceso = subprocess.Popen(
                        comando,
                        stdout=xml_file,
                        stderr=subprocess.PIPE,
                        text=True,
                        bufsize=1,
                    )
                    if proceso.stderr is not None:
                        for linea in proceso.stderr:
                            transcurrido = int(time.monotonic() - inicio)
                            tiempo = f"{transcurrido // 60:02d}:{transcurrido % 60:02d} transcurridos"
                            pct_match = re.search(r"About\s+([\d.]+)%\s+done", linea, re.IGNORECASE)
                            fase_match = re.search(r"undergoing\s+(.+?)(?:;|$)", linea, re.IGNORECASE)
                            fase = fase_match.group(1).strip() if fase_match else "Identificando servicios y comprobando vulnerabilidades"
                            if pct_match and on_progress:
                                pct_nmap = min(99, max(0, int(float(pct_match.group(1)))))
                                on_progress(75 + int(pct_nmap * 0.24), f"{fase} · {tiempo}")
                            elif on_progress and linea.strip():
                                on_progress(None, f"{fase} · {tiempo}")
                            if len(errores) < 80:
                                errores.append(linea.rstrip())
                    codigo = proceso.wait(timeout=1800)
                aviso_nmap = "\n".join(errores).strip()
                with open(xml_path, "r", encoding="utf-8", errors="replace") as xml_file:
                    xml_text = xml_file.read()
            except subprocess.TimeoutExpired:
                proceso.kill()
                proceso.wait()
                aviso_nmap = "Nmap agotó el límite de 30 minutos durante la identificación de servicios."
                xml_text = ""
            finally:
                try:
                    os.remove(xml_path)
                except OSError:
                    pass
            if xml_text:
                raiz = ET.fromstring(xml_text)
                for puerto in raiz.findall(".//host/ports/port"):
                    if puerto.get("protocol") != "tcp":
                        continue
                    numero = int(puerto.get("portid", "0"))
                    servicio_el = puerto.find("service")
                    if servicio_el is not None:
                        partes = [servicio_el.get(k, "") for k in ("name", "product", "version", "extrainfo")]
                        servicios_abiertos[numero] = " ".join(p for p in partes if p) or "servicio sin identificar"
                    for script in puerto.findall("script"):
                        salida = script.get("output", "").strip()
                        if not salida:
                            continue
                        script_id = script.get("id", "NSE")
                        detalles_scripts.append(f"{numero}/TCP · {script_id}\n{salida}")
                        evaluacion = scripts_por_puerto.setdefault(
                            numero, {"hallazgos": [], "errores": [], "informacion": []}
                        )
                        if re.search(r"ERROR:\s*Script execution failed", salida, re.IGNORECASE):
                            evaluacion["errores"].append(script_id)
                        elif re.search(r"\bVULNERABLE\b", salida, re.IGNORECASE) and not re.search(
                            r"\bNOT\s+VULNERABLE\b", salida, re.IGNORECASE
                        ):
                            evaluacion["hallazgos"].append(script_id)
                        else:
                            evaluacion["informacion"].append(script_id)
        except FileNotFoundError:
            aviso_nmap = "No se encontró Nmap para identificar versiones y comprobar vulnerabilidades."
        except (OSError, ET.ParseError, ValueError) as exc:
            aviso_nmap = f"No se pudo completar el análisis de servicios/vulnerabilidades con Nmap: {exc}"
    else:
        aviso_nmap = "No se detectaron puertos TCP abiertos; Nmap no ejecutó comprobaciones de servicios."

    if on_progress:
        on_progress(90, "Análisis terminado; interpretando los resultados y preparando el texto del informe .txt…")

    estados = {estado: sum(1 for valor in estados_por_puerto.values() if valor == estado)
               for estado in ("open", "closed", "filtered", "unreachable", "local_policy")}

    def _rangos_puertos(numeros: list[int]) -> str:
        if not numeros:
            return "ninguno"
        rangos = []
        inicio_rango = anterior = numeros[0]
        for numero in numeros[1:]:
            if numero == anterior + 1:
                anterior = numero
                continue
            rangos.append(str(inicio_rango) if inicio_rango == anterior else f"{inicio_rango}-{anterior}")
            inicio_rango = anterior = numero
        rangos.append(str(inicio_rango) if inicio_rango == anterior else f"{inicio_rango}-{anterior}")
        return ", ".join(rangos)

    lineas = [
        f"INFORME DE EXPOSICIÓN Y VULNERABILIDADES — {objetivo}",
        f"Fecha: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M %Z')}",
        f"Alcance: TCP/1-{limite_puertos}; tasa máxima de sondeo TCP {max_rate_tcp}/s, concurrencia {concurrencia}, timeout {timeout_conexion:g} s. Nmap usa -T{timing_nmap} y --max-rate {max_rate_nmap} para identificar servicios y ejecutar scripts NSE safe y vuln solo en puertos abiertos.",
        "Comprobaciones no autenticadas. No se intentan contraseñas ni explotación.",
        "",
        "RESUMEN TCP",
        f"Abiertos: {estados['open']} | Cerrados: {estados['closed']} | Sin respuesta/posible filtrado: {estados['filtered']} | Ruta inalcanzable: {estados['unreachable']} | Bloqueo local de la sonda: {estados['local_policy']} | Total: {limite_puertos}",
        "",
        "ESTADO DE CADA PUERTO (rangos inclusivos; cada puerto del rango comparte ese estado)",
    ]
    for estado, etiqueta in (
        ("open", "ABIERTO"),
        ("closed", "CERRADO / conexión rechazada"),
        ("filtered", "SIN RESPUESTA TCP; causa no confirmada"),
        ("unreachable", "ERROR DE RUTA / DESTINO INALCANZABLE"),
        ("local_policy", "SONDA DENEGADA LOCALMENTE"),
    ):
        numeros = sorted(p for p, valor in estados_por_puerto.items() if valor == estado)
        if numeros:
            lineas.append(f"• {etiqueta}: {_rangos_puertos(numeros)}")

    lineas.extend(["", "DIAGNÓSTICO DE PUERTOS SIN RESPUESTA / ERRORES"])
    sin_respuesta = sorted(p for p, estado in estados_por_puerto.items() if estado == "filtered")
    inalcanzables = sorted(p for p, estado in estados_por_puerto.items() if estado in {"unreachable", "local_policy"})
    if not sin_respuesta and not inalcanzables:
        lineas.append("No hay puertos en estas categorías.")
    for numero in sin_respuesta:
        lineas.append(f"• {numero}/TCP — {causas_por_puerto[numero]}")
        lineas.append("  Interpretación: compatible con descarte silencioso por firewall/filtro, limitación del host, pérdida de paquetes o timeout insuficiente. No prueba que exista una vulnerabilidad ni identifica qué equipo filtró.")
    for numero in inalcanzables:
        lineas.append(f"• {numero}/TCP — {causas_por_puerto[numero]}")
        lineas.append("  Siguiente comprobación: valida la ruta y las reglas locales de Kali; luego confirma conectividad y política del host/router desde un punto autorizado.")
    if sin_respuesta:
        lineas.append("  Para acotar la causa: repite con timeout mayor y ritmo menor; compara desde la misma subred y revisa los registros/reglas del host y del router en esa hora. La captura desde otro segmento ayuda a localizar dónde cambia la respuesta.")
        lineas.append("  No se ejecutan comprobaciones de vulnerabilidad sobre estos puertos porque no se detectó un servicio TCP abierto. Primero hay que confirmar si el servicio existe y si debe ser accesible.")

    if on_progress:
        on_progress(94, f"Estados de los {limite_puertos:,} puertos organizados; generando el informe .txt para mostrar y guardar…")

    lineas.extend(["", "DETALLE DE CADA PUERTO ABIERTO"])
    if abiertos_num:
        for numero in sorted(abiertos_num):
            servicio = servicios_abiertos.get(numero, "servicio/version no identificados")
            lineas.append(f"• {numero}/TCP — ABIERTO — {servicio}")
    else:
        lineas.append("Ninguno.")

    lineas.extend(["", "VEREDICTO DE VULNERABILIDAD POR PUERTO ABIERTO"])
    if abiertos_num:
        for numero in sorted(abiertos_num):
            evaluacion = scripts_por_puerto.get(numero, {})
            if evaluacion.get("hallazgos"):
                veredicto = "POSIBLE VULNERABILIDAD: " + ", ".join(evaluacion["hallazgos"]) + " (validar)"
            elif evaluacion.get("errores"):
                veredicto = "INCONCLUSO: falló " + ", ".join(evaluacion["errores"])
            elif numero not in servicios_abiertos:
                veredicto = "INCONCLUSO: Nmap no pudo identificar el servicio ni evaluar sus scripts."
            else:
                veredicto = "No detectada por las comprobaciones ejecutadas; no demuestra que sea invulnerable."
            lineas.append(f"• {numero}/TCP: {veredicto}")
    else:
        lineas.append("No hay puertos abiertos para evaluar.")

    lineas.extend(["", "DEBILIDADES Y ACCIONES DE CORRECCIÓN"])
    debilidades = [
        (numero, script_id)
        for numero, evaluacion in scripts_por_puerto.items()
        for script_id in evaluacion.get("hallazgos", [])
    ]
    if debilidades:
        for numero, script_id in debilidades:
            salida_hallazgo = next(
                (detalle.split("\n", 1)[1] for detalle in detalles_scripts
                 if detalle.startswith(f"{numero}/TCP · {script_id}\n")),
                "El script NSE informó un indicador positivo.",
            )
            cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", salida_hallazgo, re.IGNORECASE)))
            lineas.append(f"• {numero}/TCP · {script_id} — INDICIO POSITIVO; validar manualmente")
            if cves:
                lineas.append(f"  Referencias identificadas: {', '.join(cves)}")
            evidencia = " ".join(salida_hallazgo.split())
            lineas.append(f"  Evidencia NSE: {evidencia[:700]}")
            lineas.append("  Corrección inicial: actualizar el servicio/producto a una versión mantenida; si no es necesario, deshabilitarlo; limitar el acceso al puerto a equipos autorizados y repetir el análisis.")
    else:
        lineas.append("No se detectaron indicadores positivos con las comprobaciones NSE ejecutadas.")
        lineas.append("Esto no demuestra ausencia de debilidades. Revisa servicios/versiones detectados, aplica actualizaciones y limita los puertos que no necesiten estar accesibles.")
    if any(e.get("errores") for e in scripts_por_puerto.values()):
        fallidos = sorted({s for e in scripts_por_puerto.values() for s in e.get("errores", [])})
        lineas.append(f"  Comprobaciones con error ({', '.join(fallidos)}): resultado inconcluso; revisa compatibilidad, conectividad y salida de Nmap antes de considerar ese servicio evaluado.")
    lineas.append("La etiqueta ‘indicio positivo’ no significa explotación confirmada ni aporta una prueba de ejecución. Matrix no explota vulnerabilidades ni prueba credenciales.")

    if on_progress:
        on_progress(97, "Veredictos por puerto añadidos; finalizando el texto del informe .txt…")

    lineas.extend(["", "SALIDA DE SCRIPTS NSE (incluye información y posibles errores)"])
    lineas.extend(detalles_scripts if detalles_scripts else ["Sin salida de scripts."])
    lineas.extend([
        "",
        "LIMITACIONES",
        "‘Sin respuesta’ describe el resultado de una conexión TCP desde este equipo y con el timeout configurado. No confirma firewall, regla, estado real del servicio ni vulnerabilidad.",
        "‘No detectada’ se limita a las comprobaciones disponibles para el servicio identificado; no equivale a ‘no vulnerable’. Una evaluación completa puede requerir credenciales autorizadas y herramientas con una base de comprobaciones más amplia.",
    ])
    if aviso_nmap:
        lineas.extend(["", f"ESTADO DE NMAP: {aviso_nmap}"])
    if codigo not in (0, 1):
        lineas.extend(["", f"Código de salida de Nmap: {codigo}"])
    if on_progress:
        on_progress(99, "Informe .txt listo para guardar; mostrando resultados…")
        on_progress(100, "Análisis completado")
    return "\n".join(lineas)
