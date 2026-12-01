import os
import pwd
import shutil
import socket
import subprocess
import urllib.request
from tkinter import simpledialog


def _env_usuario_grafico() -> tuple[dict[str, str], str | None]:
    env = os.environ.copy()
    sudo_user = env.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            env["HOME"] = pw.pw_dir
            env["USER"] = sudo_user
            env["LOGNAME"] = sudo_user
            env.setdefault("XAUTHORITY", os.path.join(pw.pw_dir, ".Xauthority"))
        except KeyError:
            pass
    return env, sudo_user


def _comprobar_puerto_tcp(ip: str, puerto: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((ip, puerto), timeout=timeout):
            return True
    except OSError:
        return False


def lanzar_cmd(cmd: list[str], como_usuario_normal: bool = True) -> tuple[bool, str]:
    binario = cmd[0]
    if shutil.which(binario) is None:
        return False, f"No se encontró el programa '{binario}' en el sistema."

    env, sudo_user = _env_usuario_grafico()
    if como_usuario_normal and os.geteuid() == 0 and sudo_user and sudo_user != "root":
        cmd = ["sudo", "-u", sudo_user, "-E"] + cmd

    try:
        proc = subprocess.Popen(
            cmd,
            env=env,
            start_new_session=True,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _, err = proc.communicate(timeout=0.6)
            if proc.returncode not in (None, 0):
                detalle = (err or "").strip() or f"Código de salida {proc.returncode}"
                return False, f"Fallo al iniciar '{binario}': {detalle}"
        except subprocess.TimeoutExpired:
            pass
        return True, f"Proceso '{binario}' iniciado correctamente."
    except Exception as exc:
        return False, f"Error al ejecutar '{binario}': {exc}"


def _conectar_ssh(root, ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 22):
        msg = f"ERROR: El puerto SSH (22) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "SSH", ip, msg)
        return

    usuario = simpledialog.askstring("SSH", "Usuario:", parent=root)
    if not usuario or not usuario.strip():
        msg = f"ERROR: Conexión SSH cancelada (no se indicó usuario para {ip})."
        if on_resultado:
            on_resultado(False, "SSH", ip, msg)
        return

    usuario_limpio = usuario.strip()
    ok, detalle = lanzar_cmd(["x-terminal-emulator", "-e", f"ssh {usuario_limpio}@{ip}"])
    msg = f"ÉXITO: Sesión SSH lanzada hacia {usuario_limpio}@{ip}:22." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "SSH", ip, msg)


def _conectar_ftp(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 21):
        msg = f"ERROR: El puerto FTP (21) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "FTP", ip, msg)
        return

    ok, detalle = lanzar_cmd(["x-terminal-emulator", "-e", f"bash -c 'ftp {ip}; read'"])
    msg = f"ÉXITO: Cliente FTP abierto hacia {ip}:21." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "FTP", ip, msg)


def _conectar_telnet(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 23):
        msg = f"ERROR: El puerto Telnet (23) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "TELNET", ip, msg)
        return

    ok, detalle = lanzar_cmd(["x-terminal-emulator", "-e", f"bash -c 'telnet {ip}; read'"])
    msg = f"ÉXITO: Sesión Telnet abierta hacia {ip}:23." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "TELNET", ip, msg)


def _conectar_rdp(root, ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 3389):
        msg = f"ERROR: El puerto RDP (3389) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "RDP", ip, msg)
        return

    usuario = simpledialog.askstring("RDP", "Usuario:", parent=root)
    if not usuario or not usuario.strip():
        msg = f"ERROR: Conexión RDP cancelada (no se indicó usuario para {ip})."
        if on_resultado:
            on_resultado(False, "RDP", ip, msg)
        return

    usuario_limpio = usuario.strip()
    cliente = shutil.which("xfreerdp3") or shutil.which("xfreerdp")
    if not cliente:
        msg = "ERROR: No se encontró FreeRDP. Instala freerdp3-x11 o freerdp2-x11."
        if on_resultado:
            on_resultado(False, "RDP", ip, msg)
        return

    # /f abre el escritorio remoto a pantalla completa; el usuario se pasa
    # al cliente para que no tenga que volver a escribirlo en el diálogo RDP.
    ok, detalle = lanzar_cmd([cliente, "/f", f"/u:{usuario_limpio}", f"/v:{ip}"])
    msg = f"ÉXITO: Cliente RDP iniciado hacia {usuario_limpio}@{ip}:3389." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "RDP", ip, msg)


def conectar_rdp_directo(root, ip: str, on_resultado=None) -> None:
    """Abre el cliente de escritorio remoto tras volver a comprobar el puerto RDP."""
    _conectar_rdp(root, ip, on_resultado)


def _conectar_vnc(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 5900):
        msg = f"ERROR: El puerto VNC (5900) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "VNC", ip, msg)
        return

    ok, detalle = lanzar_cmd(["vncviewer", f"{ip}:5900"])
    msg = f"ÉXITO: Visor VNC lanzado hacia {ip}:5900." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "VNC", ip, msg)


def _conectar_smb(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 445):
        msg = f"ERROR: El puerto SMB (445) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "SMB", ip, msg)
        return

    ok, detalle = lanzar_cmd(
        ["x-terminal-emulator", "-e", f"bash -c 'smbclient -L //{ip} -N; read'"]
    )
    msg = f"ÉXITO: Terminal SMB abierta consultando //{ip}:445." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "SMB", ip, msg)


def _conectar_adb(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 5555):
        msg = f"ERROR: El puerto ADB (5555) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "ADB", ip, msg)
        return

    ok, detalle = lanzar_cmd(
        ["x-terminal-emulator", "-e", f"bash -c 'adb connect {ip}:5555 && adb shell; read'"]
    )
    msg = f"ÉXITO: Consola ADB lanzada hacia {ip}:5555." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "ADB", ip, msg)


def _conectar_web(ip: str, on_resultado=None) -> None:
    candidatos = [
        (80, "http", f"http://{ip}"),
        (443, "https", f"https://{ip}"),
        (8080, "http", f"http://{ip}:8080"),
        (8443, "https", f"https://{ip}:8443"),
    ]
    seleccionado = next(
        ((p, esq, url) for p, esq, url in candidatos if _comprobar_puerto_tcp(ip, p)), None
    )
    if seleccionado is None:
        msg = f"ERROR: Ningún puerto web (80, 443, 8080, 8443) responde en {ip}."
        if on_resultado:
            on_resultado(False, "WEB", ip, msg)
        return

    puerto, _, url = seleccionado
    ok, detalle = lanzar_cmd(["xdg-open", url])
    msg = f"ÉXITO: Navegador abierto en {url} (puerto {puerto} activo)." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "WEB", ip, msg)


def _conectar_cast(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 8008):
        msg = f"ERROR: El puerto Cast (8008) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "CAST", ip, msg)
        return

    url = f"http://{ip}:8008/setup/eureka_info"
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            cuerpo = resp.read().decode("utf-8", errors="replace").strip()
            resumen = cuerpo[:180] + ("..." if len(cuerpo) > 180 else "")
            msg = f"ÉXITO: Respuesta Cast (HTTP {resp.status}) desde {ip}:8008 -> {resumen}"
            if on_resultado:
                on_resultado(True, "CAST", ip, msg)
    except Exception as exc:
        msg = f"ERROR: Fallo al consultar Cast en {url}: {exc}"
        if on_resultado:
            on_resultado(False, "CAST", ip, msg)


def _conectar_rtsp(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 554):
        msg = f"ERROR: El puerto RTSP (554) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "RTSP", ip, msg)
        return

    url = f"rtsp://{ip}:554/"
    ok, detalle = lanzar_cmd(["xdg-open", url])
    msg = f"ÉXITO: Solicitud RTSP lanzada hacia {url}." if ok else f"ERROR: {detalle}"
    if on_resultado:
        on_resultado(ok, "RTSP", ip, msg)


def _conectar_printer(ip: str, on_resultado=None) -> None:
    if not _comprobar_puerto_tcp(ip, 9100):
        msg = f"ERROR: El puerto JetDirect/Impresora (9100) en {ip} no responde o está cerrado."
        if on_resultado:
            on_resultado(False, "PRINTER", ip, msg)
        return

    msg = f"ÉXITO: Puerto de impresión directa 9100 verificado y activo en {ip}."
    if on_resultado:
        on_resultado(True, "PRINTER", ip, msg)


def obtener_opciones_conexion(
    root, ip: str, det: dict[str, bool], on_resultado=None
) -> list[dict]:
    opciones = []

    if det.get("ssh"):
        opciones.append({
            "label": "Terminal SSH (Puerto 22)",
            "guia": f"Conexión segura por terminal: ssh <usuario>@{ip}",
            "action": lambda target=ip: _conectar_ssh(root, target, on_resultado),
        })
    if det.get("rdp"):
        opciones.append({
            "label": "Escritorio Remoto RDP (Puerto 3389)",
            "guia": f"Sesión gráfica remota con FreeRDP hacia {ip}:3389.",
            "action": lambda target=ip: _conectar_rdp(root, target, on_resultado),
        })
    if det.get("vnc"):
        opciones.append({
            "label": "Visor Remoto VNC (Puerto 5900)",
            "guia": f"Conecta visor VNC hacia {ip}:5900.",
            "action": lambda target=ip: _conectar_vnc(target, on_resultado),
        })
    if det.get("smb"):
        opciones.append({
            "label": "Carpetas Compartidas SMB (Puerto 445)",
            "guia": f"Lista recursos compartidos con: smbclient -L //{ip} -N",
            "action": lambda target=ip: _conectar_smb(target, on_resultado),
        })
    if det.get("adb"):
        opciones.append({
            "label": "Consola Android ADB (Puerto 5555)",
            "guia": f"Requiere depuración ADB por red activa: adb connect {ip}:5555",
            "action": lambda target=ip: _conectar_adb(target, on_resultado),
        })
    if det.get("web"):
        opciones.append({
            "label": "Panel Web (Puertos 80 / 443 / 8080 / 8443)",
            "guia": f"Abre la interfaz web del dispositivo en el navegador: http://{ip}",
            "action": lambda target=ip: _conectar_web(target, on_resultado),
        })
    if det.get("cast"):
        opciones.append({
            "label": "Info Cast / Smart TV (Puerto 8008)",
            "guia": f"Consulta información del dispositivo Cast en http://{ip}:8008/setup/eureka_info",
            "action": lambda target=ip: _conectar_cast(target, on_resultado),
        })
    if det.get("rtsp"):
        opciones.append({
            "label": "Stream Cámara RTSP (Puerto 554)",
            "guia": f"Abre flujo RTSP en reproductor compatible: rtsp://{ip}:554/",
            "action": lambda target=ip: _conectar_rtsp(target, on_resultado),
        })
    if det.get("printer"):
        opciones.append({
            "label": "Verificar Impresora Raw (Puerto 9100)",
            "guia": f"Comprueba estado del puerto JetDirect en {ip}:9100.",
            "action": lambda target=ip: _conectar_printer(target, on_resultado),
        })
    if det.get("ftp"):
        opciones.append({
            "label": "Cliente FTP (Puerto 21)",
            "guia": f"Inicia sesión FTP por terminal hacia {ip}:21.",
            "action": lambda target=ip: _conectar_ftp(target, on_resultado),
        })
    if det.get("telnet"):
        opciones.append({
            "label": "Terminal Telnet (Puerto 23)",
            "guia": f"Abre conexión Telnet hacia {ip}:23.",
            "action": lambda target=ip: _conectar_telnet(target, on_resultado),
        })

    return opciones
