import random
import ipaddress
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from connectors.actions import conectar_rdp_directo, obtener_opciones_conexion
from scanner.network_scanner import (
    analizar_seguridad_objetivo,
    escanear_puertos_objetivo,
    escanear_red_tiempo_real,
)
from scanner.smb_enumerator import CHECKS as SMB_CHECKS, enumerar_smb

CHARS = "0101010123456789ABCDEF"


class MatrixApp:
    def __init__(self, root: tk.Tk, subred: str | list[str]):
        self.root = root
        self.redes_disponibles = [subred] if isinstance(subred, str) else list(subred)
        self.redes_seleccionadas = list(self.redes_disponibles)
        self.equipos_detectados: dict[str, dict] = {}
        self.escaneando = True
        self.estado_en_vivo = "Preparando escaneo en tiempo real..."
        self.conexiones_activas: list[str] = []
        self.ultimo_estado: tuple[bool, str, str, str] | None = None
        self.errores: list[dict[str, str]] = []
        self._ventana_errores: tk.Toplevel | None = None

        self._tarjetas_ip: dict[str, dict] = {}
        self._direcciones_visibles: set[str] = set()
        self._lista_frame: tk.Frame | None = None
        self._lbl_placeholder_lista: tk.Label | None = None
        self._lbl_consolas: tk.Label | None = None
        self._lbl_moviles: tk.Label | None = None
        self._lbl_categorias: dict[str, tk.Label] = {}
        self._lbl_instruccion: tk.Label | None = None

        self.root.title("Matrix Network Connector")
        self.root.geometry("1220x780")
        self.root.minsize(820, 520)
        self.root.resizable(True, True)
        self.root.configure(bg="#000000")
        self.root.bind("<Escape>", lambda _e: self._salir_fullscreen_o_cerrar())
        self.root.bind("<F11>", lambda _e: self._alternar_fullscreen())
        self.root.bind("<Configure>", self._al_redimensionar)

        self.fullscreen = False
        self.ancho_p = max(self.root.winfo_screenwidth(), 1280)
        self.alto_p = max(self.root.winfo_screenheight(), 800)
        self.tamano_f = 16
        self.gotas = [random.randint(-40, 0) for _ in range(self.ancho_p // self.tamano_f)]

        self.bg_canvas = tk.Canvas(
            self.root,
            width=self.ancho_p,
            height=self.alto_p,
            bg="#000000",
            highlightthickness=0,
        )
        self.bg_canvas.place(x=0, y=0, relwidth=1.0, relheight=1.0)

        self._construir_estructura()
        self.animar_matrix()
        self.mostrar_menu_equipos()
        self.iniciar_escaneo_segundo_plano()

    def _alternar_fullscreen(self) -> None:
        self.fullscreen = not self.fullscreen
        self.root.attributes("-fullscreen", self.fullscreen)

    def _salir_fullscreen_o_cerrar(self) -> None:
        if self.fullscreen:
            self.fullscreen = False
            self.root.attributes("-fullscreen", False)
        else:
            self.root.destroy()

    def _al_redimensionar(self, event) -> None:
        if event.widget is not self.root:
            return
        nuevo_ancho = max(event.width, 1)
        nuevo_alto = max(event.height, 1)
        cols_necesarias = (nuevo_ancho // self.tamano_f) + 1
        if cols_necesarias > len(self.gotas):
            self.gotas.extend(
                random.randint(-40, 0) for _ in range(cols_necesarias - len(self.gotas))
            )
        self.ancho_p = nuevo_ancho
        self.alto_p = nuevo_alto

    def _construir_estructura(self) -> None:
        top_bar = tk.Frame(
            self.root,
            bg="#050a05",
            highlightbackground="#00ff41",
            highlightthickness=1,
        )
        top_bar.pack(fill="x", padx=18, pady=12)

        tk.Label(
            top_bar,
            text=" [ SYSTEM ONLINE ] ESCANER MATRIX",
            font=("Consolas", 13, "bold"),
            fg="#00ff41",
            bg="#050a05",
        ).pack(side="left", padx=10, pady=6)

        self.lbl_estado_top = tk.Label(
            top_bar,
            text="",
            font=("Consolas", 11, "bold"),
            fg="#00ffff",
            bg="#050a05",
        )
        self.lbl_estado_top.pack(side="left", padx=10, pady=6)

        tk.Button(
            top_bar,
            text="ERRORES (0)",
            font=("Consolas", 10, "bold"),
            fg="#000000",
            bg="#ffcc66",
            bd=0,
            padx=10,
            pady=5,
            cursor="hand2",
            command=self.abrir_panel_errores,
        ).pack(side="right", padx=(0, 8), pady=5)

        tk.Button(
            top_bar,
            text="CONECTAR SMB",
            font=("Consolas", 10, "bold"),
            fg="#000000",
            bg="#cc99ff",
            bd=0,
            padx=10,
            pady=5,
            cursor="hand2",
            command=lambda: self.abrir_panel_smb(""),
        ).pack(side="right", padx=(0, 8), pady=5)

        tk.Button(
            top_bar,
            text="PANTALLA COMPLETA [F11]",
            font=("Consolas", 10, "bold"),
            fg="#000000",
            bg="#00ff41",
            bd=0,
            padx=10,
            pady=5,
            cursor="hand2",
            command=self._alternar_fullscreen,
        ).pack(side="right", padx=(0, 8), pady=5)

        tk.Button(
            top_bar,
            text="REESCANEAR",
            font=("Consolas", 10, "bold"),
            fg="#000000",
            bg="#00ffff",
            bd=0,
            padx=10,
            pady=5,
            cursor="hand2",
            command=self.iniciar_escaneo_segundo_plano,
        ).pack(side="right", padx=(0, 8), pady=5)

        tk.Button(
            top_bar,
            text="SALIR",
            font=("Consolas", 10, "bold"),
            fg="#000000",
            bg="#ff3333",
            bd=0,
            padx=12,
            pady=5,
            cursor="hand2",
            command=self.root.destroy,
        ).pack(side="right", padx=8, pady=5)

        self.main_frame = tk.Frame(
            self.root,
            bg="#040804",
            highlightbackground="#00ff41",
            highlightthickness=2,
            padx=24,
            pady=18,
        )
        self.main_frame.pack(fill="both", expand=True, padx=18, pady=(0, 16))

    def animar_matrix(self) -> None:
        self.bg_canvas.delete("all")
        cols = min(len(self.gotas), (self.ancho_p // self.tamano_f) + 1)
        for i in range(cols):
            x = i * self.tamano_f
            y = self.gotas[i] * self.tamano_f
            for cola in range(14):
                pos_y = y - (cola * self.tamano_f)
                if 0 <= pos_y <= self.alto_p:
                    color = (
                        "#ccffcc"
                        if cola == 0
                        else ("#00ff41" if cola < 4 else ("#008f11" if cola < 9 else "#003b00"))
                    )
                    self.bg_canvas.create_text(
                        x,
                        pos_y,
                        text=random.choice(CHARS),
                        fill=color,
                        font=("Consolas", self.tamano_f, "bold"),
                        anchor="nw",
                    )
            self.gotas[i] += 1
            if self.gotas[i] * self.tamano_f > self.alto_p + 220 and random.random() > 0.92:
                self.gotas[i] = random.randint(-15, 0)
        self.root.after(55, self.animar_matrix)

    def limpiar_pantalla(self) -> None:
        self._tarjetas_ip.clear()
        self._lista_frame = None
        self._lbl_placeholder_lista = None
        self._lbl_consolas = None
        self._lbl_moviles = None
        self._lbl_categorias = {}
        self._lbl_instruccion = None
        for widget in self.main_frame.winfo_children():
            widget.destroy()

    def iniciar_escaneo_segundo_plano(self) -> None:
        ventana = tk.Toplevel(self.root)
        ventana.title("Alcance del análisis · Matrix")
        ventana.configure(bg="#071007")
        ventana.resizable(False, False)
        ventana.transient(self.root)
        ventana.grab_set()
        tk.Label(
            ventana, text="REDES VISIBLES EN LA TABLA DE RUTAS",
            font=("Consolas", 13, "bold"), fg="#00ff41", bg="#071007",
        ).pack(anchor="w", padx=18, pady=(16, 4))
        tk.Label(
            ventana,
            text="Matrix solo puede incluir redes privadas que Kali conoce. Las redes grandes requieren selección explícita.",
            font=("Consolas", 9), fg="#b7d6b7", bg="#071007", wraplength=620, justify="left",
        ).pack(anchor="w", padx=18, pady=(0, 12))
        variables: dict[str, tk.BooleanVar] = {}
        if not self.redes_disponibles:
            tk.Label(ventana, text="No se encontraron rutas privadas. Revisa la conexión y pulsa REESCANEAR.", fg="#ffcc66", bg="#071007").pack(padx=18, pady=12)
        for red in self.redes_disponibles:
            try:
                hosts = ipaddress.ip_network(red, strict=False).num_addresses
            except ValueError:
                hosts = 0
            apta = hosts <= 4096
            var = tk.BooleanVar(value=apta)
            variables[red] = var
            tk.Checkbutton(
                ventana, text=f"{red}   ·   {hosts:,} direcciones",
                variable=var, font=("Consolas", 10), fg="#d9f5d9", bg="#071007",
                selectcolor="#102010", activebackground="#071007", activeforeground="#00ff41",
            ).pack(anchor="w", padx=18, pady=2)
        tk.Label(
            ventana,
            text="Descubrimiento de equipos primero. Después puedes abrir la evaluación de exposición tipo Nessus por dispositivo; usa comprobaciones no autenticadas de Nmap, sin contraseñas ni explotación.",
            font=("Consolas", 9), fg="#91b991", bg="#071007", wraplength=620, justify="left",
        ).pack(anchor="w", padx=18, pady=12)
        botones = tk.Frame(ventana, bg="#071007")
        botones.pack(fill="x", padx=18, pady=(0, 16))

        def comenzar() -> None:
            seleccion = [red for red, var in variables.items() if var.get()]
            if not seleccion:
                messagebox.showwarning("Alcance vacío", "Selecciona al menos una red privada.", parent=ventana)
                return
            self.redes_seleccionadas = seleccion
            ventana.grab_release()
            ventana.destroy()
            self._ejecutar_escaneo_seleccionado(seleccion)

        tk.Button(botones, text="INICIAR DESCUBRIMIENTO", command=comenzar, bg="#00ff41", fg="#001000", bd=0, padx=12, pady=7).pack(side="right")
        tk.Button(botones, text="CANCELAR", command=ventana.destroy, bg="#303830", fg="white", bd=0, padx=12, pady=7).pack(side="right", padx=8)
        ventana.update_idletasks()
        ventana.geometry(f"{max(680, ventana.winfo_reqwidth())}x{ventana.winfo_reqheight()}+{self.root.winfo_rootx()+60}+{self.root.winfo_rooty()+60}")

    def _ejecutar_escaneo_seleccionado(self, redes: list[str]) -> None:
        self.escaneando = True
        self.estado_en_vivo = f"Iniciando descubrimiento autorizado en {len(redes)} red(es)..."
        if self._lista_frame is None:
            self.mostrar_menu_equipos()
        else:
            self._refrescar_cabeceras_en_vivo()

        def _on_progreso(parcial: dict[str, dict], mensaje_vivo: str) -> None:
            self.root.after(
                0,
                lambda d=parcial, m=mensaje_vivo: self._aplicar_avance_tiempo_real(d, m),
            )

        def _worker() -> None:
            resultados = escanear_red_tiempo_real(redes, on_update=_on_progreso)
            self.root.after(0, lambda: self._on_escaneo_completado(resultados))

        threading.Thread(target=_worker, daemon=True).start()

    def _color_borde_tipo(self, tipo: str) -> str:
        if "CONSOLA" in tipo:
            return "#00ffff"
        if "MOVIL" in tipo:
            return "#ffff00"
        return "#008f11"

    def _texto_puertos_equipo(self, ip: str, datos: dict) -> str:
        puertos = datos.get("puertos", [])
        if puertos:
            base = ", ".join(puertos)
            if self.escaneando and not datos.get("escaneado", False):
                return f"{base}  [buscando más puertos...]"
            return base
        if self.escaneando and not datos.get("escaneado", False):
            return "Analizando puertos..."
        return "Sin puertos abiertos"

    def _texto_direcciones(self, ip: str, datos: dict) -> str:
        if ip not in self._direcciones_visibles:
            return "IP y MAC ocultas"
        mac = datos.get("macaddr") or "No disponible en este escaneo"
        return f"IP: {ip}  |  MAC: {mac}"

    def _alternar_direcciones(self, ip: str) -> None:
        datos = self.equipos_detectados.get(ip, {})
        widgets = self._tarjetas_ip.get(ip)
        if not widgets:
            return
        if ip in self._direcciones_visibles:
            self._direcciones_visibles.remove(ip)
        else:
            self._direcciones_visibles.add(ip)
        widgets["lbl_direcciones"].config(text=self._texto_direcciones(ip, datos))
        widgets["btn_direcciones"].config(
            text="OCULTAR IP/MAC" if ip in self._direcciones_visibles else "MOSTRAR IP/MAC"
        )

    @staticmethod
    def _tiene_rdp(datos: dict) -> bool:
        return any(p.startswith("3389/tcp ") for p in datos.get("puertos", []))

    def _crear_o_actualizar_tarjeta(self, ip: str, datos: dict) -> None:
        if self._lista_frame is None:
            return

        if self._lbl_placeholder_lista is not None:
            self._lbl_placeholder_lista.destroy()
            self._lbl_placeholder_lista = None

        borde = self._color_borde_tipo(datos["tipo"])
        txt_p = self._texto_puertos_equipo(ip, datos)
        nombre_corto = datos.get("host") or "Sin nombre resuelto"
        filtro = datos.get("filtrados", 0)
        if not datos.get("escaneado", False):
            texto_filtro = "Filtrado/firewall: analizando..."
        elif not datos.get("escaneo_ok", False):
            texto_filtro = "Estado de filtrado: no disponible"
        elif filtro:
            texto_filtro = f"Posible filtrado/firewall: {filtro} puerto(s)"
        else:
            texto_filtro = "Filtrado: no observado en esta muestra"

        if ip not in self._tarjetas_ip:
            card = tk.Frame(
                self._lista_frame,
                bg="#0a140a",
                highlightbackground=borde,
                highlightthickness=1,
                padx=14,
                pady=8,
            )
            card.pack(fill="x", pady=4, padx=4)

            info = tk.Frame(card, bg="#0a140a")
            info.pack(side="left", fill="x", expand=True, padx=(0, 8))

            lbl_dispositivo = tk.Label(
                info,
                text=f"[{datos['tipo']}] Nombre: {nombre_corto}",
                font=("Consolas", 10, "bold"),
                fg="#00ffff" if "CONSOLA" in datos["tipo"] else "#ccffcc",
                bg="#0a140a",
                anchor="w",
                justify="left",
                wraplength=720,
            )
            lbl_dispositivo.pack(anchor="w")

            lbl_direcciones = tk.Label(
                info,
                text=self._texto_direcciones(ip, datos),
                font=("Consolas", 9),
                fg="#88cc88",
                bg="#0a140a",
                anchor="w",
            )
            lbl_direcciones.pack(anchor="w", pady=(2, 0))

            lbl_puertos = tk.Label(
                info,
                text=f"| Puertos: {txt_p}",
                font=("Consolas", 10, "bold"),
                fg="#00ff41" if datos.get("puertos") else "#88cc88",
                bg="#0a140a",
                anchor="w",
                justify="left",
                wraplength=540,
            )
            lbl_puertos.pack(anchor="w", fill="x", pady=(3, 0))

            lbl_filtrado = tk.Label(
                info,
                text=texto_filtro,
                font=("Consolas", 9, "bold"),
                fg="#ffcc66" if filtro else "#88aa88",
                bg="#0a140a",
                anchor="w",
            )
            lbl_filtrado.pack(anchor="w", pady=(2, 0))

            acciones = tk.Frame(card, bg="#0a140a")
            acciones.pack(side="right")

            btn_direcciones = tk.Button(
                acciones,
                text="MOSTRAR IP/MAC",
                font=("Consolas", 9, "bold"),
                fg="#ccffcc",
                bg="#17351f",
                bd=0,
                padx=8,
                pady=4,
                cursor="hand2",
                command=lambda target=ip: self._alternar_direcciones(target),
            )
            btn_direcciones.pack(fill="x", pady=(0, 4))

            btn_conectar = tk.Button(
                acciones,
                text="CONECTAR >",
                font=("Consolas", 10, "bold"),
                fg="#000000",
                bg="#00ff41",
                bd=0,
                padx=12,
                pady=4,
                cursor="hand2",
                command=lambda target=ip: self.iniciar_barra_conexion(target),
            )
            btn_conectar.pack(fill="x", pady=(0, 4))

            btn_rdp = tk.Button(
                acciones,
                text="ABRIR ESCRITORIO RDP",
                font=("Consolas", 9, "bold"),
                fg="#000000",
                bg="#00ffff",
                bd=0,
                padx=8,
                pady=4,
                cursor="hand2",
                command=lambda target=ip: conectar_rdp_directo(
                    self.root, target, self._registrar_resultado_conexion
                ),
            )
            if self._tiene_rdp(datos):
                btn_rdp.pack(fill="x")

            btn_analisis = tk.Button(
                acciones,
                text="ANALIZAR SEGURIDAD",
                font=("Consolas", 9, "bold"),
                fg="#000000",
                bg="#ffcc66",
                bd=0,
                padx=8,
                pady=4,
                cursor="hand2",
                command=lambda target=ip: self.iniciar_analisis_seguridad(target),
            )
            btn_analisis.pack(fill="x", pady=(4, 0))

            btn_smb = tk.Button(
                acciones,
                text="CONECTAR SMB / DOMINIO",
                font=("Consolas", 9, "bold"),
                fg="#000000",
                bg="#cc99ff",
                bd=0,
                padx=8,
                pady=4,
                cursor="hand2",
                command=lambda target=ip: self.abrir_panel_smb(target),
            )
            if any(p.startswith("445/tcp ") for p in datos.get("puertos", [])):
                btn_smb.pack(fill="x", pady=(4, 0))

            self._tarjetas_ip[ip] = {
                "card": card,
                "lbl_dispositivo": lbl_dispositivo,
                "lbl_direcciones": lbl_direcciones,
                "lbl_puertos": lbl_puertos,
                "lbl_filtrado": lbl_filtrado,
                "btn_direcciones": btn_direcciones,
                "btn_rdp": btn_rdp,
                "btn_analisis": btn_analisis,
                "btn_smb": btn_smb,
            }
        else:
            widgets = self._tarjetas_ip[ip]
            widgets["card"].config(highlightbackground=borde)
            widgets["lbl_dispositivo"].config(
                text=f"[{datos['tipo']}] Nombre: {nombre_corto}",
                fg="#00ffff" if "CONSOLA" in datos["tipo"] else "#ccffcc",
            )
            widgets["lbl_direcciones"].config(text=self._texto_direcciones(ip, datos))
            widgets["lbl_puertos"].config(
                text=f"| Puertos: {txt_p}",
                fg="#00ff41" if datos.get("puertos") else "#88cc88",
            )
            widgets["lbl_filtrado"].config(
                text=texto_filtro,
                fg="#ffcc66" if filtro else "#88aa88",
            )
            if self._tiene_rdp(datos) and not widgets["btn_rdp"].winfo_manager():
                widgets["btn_rdp"].pack(fill="x")
            elif not self._tiene_rdp(datos) and widgets["btn_rdp"].winfo_manager():
                widgets["btn_rdp"].pack_forget()
            tiene_smb = any(p.startswith("445/tcp ") for p in datos.get("puertos", []))
            if tiene_smb and not widgets["btn_smb"].winfo_manager():
                widgets["btn_smb"].pack(fill="x", pady=(4, 0))
            elif not tiene_smb and widgets["btn_smb"].winfo_manager():
                widgets["btn_smb"].pack_forget()

    def _registrar_error(self, componente: str, objetivo: str, detalle: str) -> None:
        entrada = {
            "hora": time.strftime("%Y-%m-%d %H:%M:%S"),
            "componente": componente,
            "objetivo": objetivo,
            "detalle": str(detalle),
        }
        self.errores.append(entrada)
        self.errores = self.errores[-500:]
        self._refrescar_panel_errores()

    def abrir_panel_errores(self) -> None:
        if self._ventana_errores is not None and self._ventana_errores.winfo_exists():
            self._ventana_errores.deiconify()
            self._ventana_errores.lift()
            self._refrescar_panel_errores()
            return
        ventana = tk.Toplevel(self.root)
        self._ventana_errores = ventana
        ventana.title("Matrix · Panel de errores")
        ventana.geometry("900x560")
        ventana.configure(bg="#040804")
        tk.Label(ventana, text="REGISTRO DE ERRORES Y DIAGNÓSTICOS", font=("Consolas", 15, "bold"), fg="#ffcc66", bg="#040804").pack(pady=10)
        area = tk.Frame(ventana, bg="#040804")
        area.pack(fill="both", expand=True, padx=12, pady=8)
        texto = tk.Text(area, wrap="word", font=("Consolas", 10), fg="#ccffcc", bg="#071007", insertbackground="#00ff41")
        scroll = tk.Scrollbar(area, command=texto.yview)
        texto.configure(yscrollcommand=scroll.set)
        texto.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self._errores_texto = texto
        pie = tk.Frame(ventana, bg="#040804")
        pie.pack(pady=8)
        tk.Button(pie, text="GUARDAR .TXT", command=self.guardar_registro_errores, bg="#00ffff", fg="#000000", bd=0, padx=12, pady=6).pack(side="left", padx=5)
        tk.Button(pie, text="BORRAR REGISTRO", command=self.borrar_registro_errores, bg="#ffcc66", fg="#000000", bd=0, padx=12, pady=6).pack(side="left", padx=5)
        self._refrescar_panel_errores()

    def _refrescar_panel_errores(self) -> None:
        texto = getattr(self, "_errores_texto", None)
        if texto is None or not texto.winfo_exists():
            return
        texto.configure(state="normal")
        texto.delete("1.0", "end")
        if not self.errores:
            texto.insert("end", "Sin errores registrados. Los diagnósticos se mostrarán aquí cuando una operación falle.\n")
        for error in self.errores:
            texto.insert("end", f"[{error['hora']}] {error['componente']} · {error['objetivo']}\n{error['detalle']}\n\n")
        texto.configure(state="disabled")
        for widget in self.root.winfo_children():
            if isinstance(widget, tk.Frame):
                for child in widget.winfo_children():
                    if isinstance(child, tk.Button) and child.cget("text").startswith("ERRORES"):
                        child.configure(text=f"ERRORES ({len(self.errores)})")

    def borrar_registro_errores(self) -> None:
        self.errores.clear()
        self._refrescar_panel_errores()

    def guardar_registro_errores(self) -> None:
        destino = filedialog.asksaveasfilename(parent=self._ventana_errores, defaultextension=".txt", initialfile="matrix_errores.txt", filetypes=[("Texto", "*.txt")])
        if destino:
            try:
                with open(destino, "w", encoding="utf-8") as archivo:
                    for error in self.errores:
                        archivo.write(f"[{error['hora']}] {error['componente']} · {error['objetivo']}\n{error['detalle']}\n\n")
            except OSError as exc:
                self._registrar_error("Exportación del registro", destino, exc)

    def abrir_panel_smb(self, ip: str) -> None:
        ventana = tk.Toplevel(self.root)
        ventana.title("Matrix · Enumeración SMB autorizada")
        ventana.geometry("820x700")
        ventana.minsize(760, 620)
        ventana.configure(bg="#040804")
        tk.Label(ventana, text="ENUMERACIÓN SMB / DOMINIO", font=("Consolas", 15, "bold"), fg="#cc99ff", bg="#040804").pack(pady=10)
        tk.Label(ventana, text="Selecciona comprobaciones. Se ejecutan en serie; Matrix no prueba credenciales ni fuerza bruta.", wraplength=740, fg="#ccffcc", bg="#040804", font=("Consolas", 10)).pack(pady=4)
        objetivo_frame = tk.Frame(ventana, bg="#040804")
        objetivo_frame.pack(fill="x", padx=20, pady=5)
        tk.Label(objetivo_frame, text="Equipo detectado:", fg="#ccffcc", bg="#040804", font=("Consolas", 10, "bold")).grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        equipos_opciones: dict[str, str] = {}
        seleccion_inicial = ""
        for direccion, datos in sorted(self.equipos_detectados.items()):
            nombre = datos.get("host") or "Sin nombre resuelto"
            puertos = datos.get("puertos", [])
            smb_estado = "445 abierto" if any(p.startswith("445/tcp ") for p in puertos) else "445 no observado"
            etiqueta = f"{nombre} · {direccion} · {smb_estado}"
            equipos_opciones[etiqueta] = direccion
            if ip and direccion == ip:
                seleccion_inicial = etiqueta
        selector_equipo = ttk.Combobox(
            objetivo_frame, values=list(equipos_opciones), state="readonly", width=64,
            font=("Consolas", 10),
        )
        selector_equipo.grid(row=0, column=1, sticky="ew", pady=4)
        if seleccion_inicial:
            selector_equipo.set(seleccion_inicial)
        elif equipos_opciones:
            selector_equipo.current(0)
        tk.Label(objetivo_frame, text="Dominio / IP manual (opcional):", fg="#ccffcc", bg="#040804", font=("Consolas", 9)).grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        objetivo_manual = tk.Entry(objetivo_frame, font=("Consolas", 10), fg="#ccffcc", bg="#071007", insertbackground="#00ff41")
        objetivo_manual.grid(row=1, column=1, sticky="ew", pady=4)
        objetivo_frame.grid_columnconfigure(1, weight=1)
        if ip and not seleccion_inicial:
            objetivo_manual.insert(0, ip)
        opciones = tk.Frame(ventana, bg="#040804")
        opciones.pack(fill="x", padx=20, pady=8)
        vars_checks = {}
        for indice, nombre in enumerate(SMB_CHECKS):
            var = tk.BooleanVar(value=nombre in ("NetBIOS", "Sistema operativo", "Recursos compartidos"))
            vars_checks[nombre] = var
            tk.Checkbutton(opciones, text=nombre, variable=var, fg="#ccffcc", bg="#040804", selectcolor="#17351f", activebackground="#040804", activeforeground="#00ff41").grid(row=indice // 2, column=indice % 2, sticky="w", padx=10, pady=3)
        controls = tk.Frame(ventana, bg="#040804")
        controls.pack(pady=4)
        tk.Label(controls, text="Máximo de comprobaciones:", fg="#ccffcc", bg="#040804").grid(row=0, column=0, padx=5)
        maximo = tk.Spinbox(controls, from_=1, to=6, width=5)
        maximo.delete(0, "end"); maximo.insert(0, "3"); maximo.grid(row=0, column=1, padx=5)
        tk.Label(controls, text="Pausa entre ellas (s):", fg="#ccffcc", bg="#040804").grid(row=0, column=2, padx=5)
        pausa = tk.Spinbox(controls, from_=0, to=10, width=5)
        pausa.delete(0, "end"); pausa.insert(0, "2"); pausa.grid(row=0, column=3, padx=5)
        tk.Label(controls, text="Timeout por acción (s):", fg="#ccffcc", bg="#040804").grid(row=1, column=0, padx=5, pady=6)
        timeout = tk.Spinbox(controls, from_=5, to=120, increment=5, width=5)
        timeout.delete(0, "end"); timeout.insert(0, "20"); timeout.grid(row=1, column=1, padx=5, pady=6)
        tk.Label(controls, text="Máx. llamadas RPC (5–100):", fg="#ccffcc", bg="#040804").grid(row=1, column=2, padx=5, pady=6)
        max_requests = tk.Spinbox(controls, from_=5, to=100, increment=5, width=5)
        max_requests.delete(0, "end"); max_requests.insert(0, "20"); max_requests.grid(row=1, column=3, padx=5, pady=6)
        estado = tk.Label(ventana, text="Listo · elige un equipo y pulsa INICIAR ENUMERACIÓN.", fg="#00ffff", bg="#040804")
        estado.pack(pady=6)
        aviso_smb = tk.Label(ventana, text="", fg="#ffcc66", bg="#040804", wraplength=760, font=("Consolas", 9))
        aviso_smb.pack(pady=(0, 4))

        def actualizar_aviso_smb(_evento=None) -> None:
            etiqueta = selector_equipo.get()
            if etiqueta and etiqueta in equipos_opciones and "445 abierto" not in etiqueta:
                aviso_smb.config(text="AVISO: el último escaneo no observó TCP/445 en este equipo. La conexión SMB puede fallar; esto no confirma por sí solo la causa.")
            else:
                aviso_smb.config(text="TCP/445 apareció abierto en el último escaneo." if etiqueta else "")

        selector_equipo.bind("<<ComboboxSelected>>", actualizar_aviso_smb)
        actualizar_aviso_smb()
        resultado = tk.Text(ventana, wrap="word", font=("Consolas", 9), fg="#ccffcc", bg="#071007")
        pantalla_carga = tk.Frame(
            ventana, bg="#071007", highlightbackground="#00ff41", highlightthickness=1, padx=24, pady=24,
        )
        tk.Label(
            pantalla_carga, text="ENUMERACIÓN SMB EN CURSO", font=("Consolas", 15, "bold"),
            fg="#00ff41", bg="#071007",
        ).pack(pady=(22, 14))
        detalle_carga = tk.Label(
            pantalla_carga, text="Preparando la conexión SMB…", font=("Consolas", 10, "bold"),
            fg="#00ffff", bg="#071007", wraplength=700, justify="center",
        )
        detalle_carga.pack(pady=8)
        avance_smb = tk.DoubleVar(value=0)
        barra_smb = ttk.Progressbar(pantalla_carga, variable=avance_smb, maximum=100, mode="determinate", length=650)
        barra_smb.pack(fill="x", padx=10, pady=8)
        porcentaje_smb = tk.Label(
            pantalla_carga, text="0%", font=("Consolas", 12, "bold"), fg="#00ff41", bg="#071007",
        )
        porcentaje_smb.pack(pady=4)
        tk.Label(
            pantalla_carga,
            text="El contador RPC refleja llamadas DCE/RPC de Matrix; la negociación SMB genera tráfico adicional.",
            font=("Consolas", 9), fg="#88aa88", bg="#071007", wraplength=700, justify="center",
        ).pack(pady=(10, 18))

        def ejecutar() -> None:
            ip = objetivo_manual.get().strip()
            if not ip:
                ip = equipos_opciones.get(selector_equipo.get(), "")
            if not ip:
                messagebox.showwarning("Selecciona un equipo", "Elige un equipo detectado o escribe un dominio/IP autorizado.", parent=ventana); return
            checks = [name for name, var in vars_checks.items() if var.get()]
            if not checks:
                messagebox.showwarning("Selecciona comprobaciones", "Elige al menos una comprobación.", parent=ventana); return
            etiqueta = selector_equipo.get()
            if not objetivo_manual.get().strip() and etiqueta and "445 abierto" not in etiqueta:
                if not messagebox.askyesno(
                    "SMB no observado",
                    f"El último escaneo no observó TCP/445 en {ip}. La comprobación puede terminar con error de conexión. ¿Quieres continuar de todas formas?",
                    parent=ventana,
                ):
                    return
            if not messagebox.askyesno("Confirma autorización", f"¿Tienes autorización para revisar SMB en {ip}? Se ejecutarán hasta {maximo.get()} comprobaciones y un máximo de {max_requests.get()} llamadas DCE/RPC, con la pausa indicada.", parent=ventana):
                return
            try:
                limite, delay, timeout_val, request_cap = int(maximo.get()), float(pausa.get()), int(timeout.get()), int(max_requests.get())
                if not 1 <= limite <= 6 or not 0 <= delay <= 10 or not 5 <= timeout_val <= 120 or not 5 <= request_cap <= 100:
                    raise ValueError("Valores fuera de los límites permitidos.")
            except ValueError as exc:
                messagebox.showerror("Parámetros inválidos", str(exc), parent=ventana); return
            boton.configure(state="disabled")
            resultado.pack_forget()
            detalle_carga.config(text=f"Conectando con {ip} por SMB…")
            avance_smb.set(3)
            porcentaje_smb.config(text="3%")
            pantalla_carga.pack(fill="both", expand=True, padx=14, pady=8)

            def actualizar_carga(mensaje: str) -> None:
                porcentaje = avance_smb.get()
                if mensaje.startswith("Abriendo una sesión SMB"):
                    porcentaje = 3
                elif mensaje.startswith("Comprobaciones terminadas"):
                    porcentaje = 96
                elif mensaje.startswith("Comprobación "):
                    try:
                        etiqueta_fase = mensaje.split(":", 1)[0].split()
                        indice, total = map(int, etiqueta_fase[1].split("/"))
                        porcentaje = min(92, 5 + int((indice - 1) * 87 / max(1, total)))
                    except (ValueError, IndexError):
                        pass
                avance_smb.set(porcentaje)
                porcentaje_smb.config(text=f"{int(porcentaje)}%")
                detalle_carga.config(text=mensaje)

            def progreso(mensaje: str) -> None:
                self.root.after(0, lambda m=mensaje: actualizar_carga(m) if ventana.winfo_exists() else None)
            def worker() -> None:
                try:
                    texto = enumerar_smb(ip, checks, limite, delay, timeout_val, max_requests=request_cap, on_progress=progreso)
                except Exception as exc:
                    self.root.after(0, lambda e=exc: self._registrar_error("Enumeración SMB", ip, e))
                    texto = f"No se pudo completar la enumeración.\nError: {exc}"
                def mostrar() -> None:
                    if ventana.winfo_exists():
                        avance_smb.set(100)
                        porcentaje_smb.config(text="100%")
                        detalle_carga.config(text="Comprobaciones finalizadas · mostrando el informe SMB")
                        pantalla_carga.pack_forget()
                        resultado.delete("1.0", "end"); resultado.insert("1.0", texto)
                        resultado.pack(fill="both", expand=True, padx=14, pady=(2, 8))
                        boton.configure(state="normal")
                self.root.after(0, mostrar)
            threading.Thread(target=worker, daemon=True).start()
        boton = tk.Button(ventana, text="INICIAR ENUMERACIÓN", command=ejecutar, bg="#cc99ff", fg="#000000", bd=0, padx=14, pady=7)
        boton.pack(pady=8)
        resultado.configure(height=8)
        resultado.pack(fill="both", expand=True, padx=14, pady=(2, 8))

    def _refrescar_cabeceras_en_vivo(self) -> None:
        if self._lbl_instruccion is not None:
            instruccion = (
                f"EN VIVO: {self.estado_en_vivo} | IP/MAC ocultas; usa MOSTRAR IP/MAC en una tarjeta"
                if self.escaneando
                else f"{self.estado_en_vivo} — IP/MAC ocultas; usa MOSTRAR IP/MAC o CONECTAR >."
            )
            self._lbl_instruccion.config(
                text=instruccion,
                fg="#00ffff" if self.escaneando else "#ccffcc",
            )

        self._refrescar_resumen_categorias()

    def _agrupar_dispositivos(self) -> dict[str, list[str]]:
        grupos = {
            "CONSOLAS": [], "TELÉFONOS": [], "ORDENADORES": [], "TELEVISORES": [],
            "ROUTERS / GATEWAYS": [], "IMPRESORAS": [], "CÁMARAS / CCTV": [], "OTROS EQUIPOS": [],
        }
        for datos in self.equipos_detectados.values():
            tipo = str(datos.get("tipo", "")).upper()
            nombre = str(datos.get("host", "")).strip()
            if not nombre or nombre.lower() == "sin nombre resuelto":
                nombre = tipo or "Equipo sin nombre"
            if "CONSOLA" in tipo:
                grupo = "CONSOLAS"
            elif "MOVIL" in tipo or "TELÉFONO" in tipo or "TELEFONO" in tipo:
                grupo = "TELÉFONOS"
            elif "ORDENADOR" in tipo or "PC" in tipo or "COMPUTER" in tipo:
                grupo = "ORDENADORES"
            elif "TELE" in tipo or "SMART TV" in tipo:
                grupo = "TELEVISORES"
            elif "ROUTER" in tipo or "GATEWAY" in tipo:
                grupo = "ROUTERS / GATEWAYS"
            elif "IMPRESORA" in tipo or "PRINTER" in tipo:
                grupo = "IMPRESORAS"
            elif "CAMARA" in tipo or "CÁMARA" in tipo or "CCTV" in tipo:
                grupo = "CÁMARAS / CCTV"
            else:
                grupo = "OTROS EQUIPOS"
            grupos[grupo].append(nombre)
        return grupos

    def _refrescar_resumen_categorias(self) -> None:
        if not self._lbl_categorias:
            return
        grupos = self._agrupar_dispositivos()
        for categoria, etiqueta in self._lbl_categorias.items():
            nombres = grupos.get(categoria, [])
            contenido = ", ".join(nombres) if nombres else (
                "Buscando…" if self.escaneando else "Ninguno detectado"
            )
            etiqueta.config(
                text=f"{categoria}: {contenido}",
                fg="#ccffcc" if nombres else "#008f11",
            )

    def _aplicar_avance_tiempo_real(self, parcial: dict[str, dict], mensaje_vivo: str) -> None:
        self.equipos_detectados = parcial
        self.estado_en_vivo = mensaje_vivo
        if self._lista_frame is None:
            return

        self._refrescar_cabeceras_en_vivo()
        for ip, datos in self.equipos_detectados.items():
            self._crear_o_actualizar_tarjeta(ip, datos)

        if not self.escaneando and not self.equipos_detectados and self._lbl_placeholder_lista is not None:
            self._lbl_placeholder_lista.config(
                text="No se detectaron dispositivos. Verifica 'nmap' o prueba con una IP manual abajo.",
                fg="#ff5555",
            )

    def _on_escaneo_completado(self, resultados: dict[str, dict]) -> None:
        self.equipos_detectados = resultados
        self.escaneando = False
        self.estado_en_vivo = f"Escaneo completado: {len(resultados)} dispositivo(s) analizado(s)."
        if self._lista_frame is None:
            self.mostrar_menu_equipos()
        else:
            self._aplicar_avance_tiempo_real(resultados, self.estado_en_vivo)

    def _registrar_resultado_conexion(
        self, exito: bool, protocolo: str, ip: str, mensaje: str
    ) -> None:
        self.ultimo_estado = (exito, protocolo, ip, mensaje)
        if not exito:
            self._registrar_error(f"Conexión {protocolo}", ip, mensaje)
        if exito:
            self.conexiones_activas.append(mensaje)
        self.lbl_estado_top.config(
            text=f"| Conexiones OK: {len(self.conexiones_activas)}",
            fg="#00ff41" if exito else "#ff5555",
        )
        if protocolo == "RDP" and exito:
            # Ceder el primer plano al cliente RDP. Matrix queda minimizado,
            # sin sustituir la sesión por su pantalla interna de resultado.
            self.root.attributes("-fullscreen", False)
            self.root.after(100, self.root.iconify)
            return
        self.mostrar_pantalla_resultado(exito, protocolo, ip, mensaje)

    def iniciar_analisis_seguridad(self, ip: str) -> None:
        ventana = tk.Toplevel(self.root)
        ventana.title(f"Configurar análisis TCP / Nmap · {ip}")
        ventana.geometry("700x530")
        ventana.resizable(False, False)
        ventana.configure(bg="#040804")
        tk.Label(ventana, text="CONFIGURA EL ANÁLISIS ANTES DE EMPEZAR", font=("Consolas", 16, "bold"), fg="#ffcc66", bg="#040804").pack(pady=(18, 8))
        tk.Label(ventana, text=f"Objetivo: {ip}\nElige cuántos puertos revisar y limita el ritmo de las sondas antes de iniciar.", font=("Consolas", 10), fg="#ccffcc", bg="#040804", justify="center").pack(pady=(0, 14))
        opciones = tk.Frame(ventana, bg="#040804")
        opciones.pack(fill="x", padx=34)

        def fila(etiqueta: str, valores: tuple[str, ...], inicial: str, fila_num: int) -> ttk.Combobox:
            tk.Label(opciones, text=etiqueta, font=("Consolas", 10, "bold"), fg="#ccffcc", bg="#040804", anchor="w").grid(row=fila_num, column=0, sticky="w", padx=5, pady=9)
            combo = ttk.Combobox(opciones, values=valores, state="readonly", width=34)
            combo.set(inicial)
            combo.grid(row=fila_num, column=1, sticky="e", padx=5, pady=9)
            return combo

        alcance = fila("Alcance de puertos TCP:", ("1.000 puertos (1–1000)", "Todos los puertos (1–65535)"), "1.000 puertos (1–1000)", 0)
        concurrencia = fila("Sondas simultáneas (sondeo TCP):", ("8", "16", "32", "64"), "16", 1)
        timeout_conn = fila("Espera por respuesta (segundos):", ("0.3", "0.5", "1.0", "1.5"), "0.5", 2)
        ritmo = fila("Límite de sondas TCP / Nmap por segundo:", ("Muy suave · T2 · 5", "Suave · T2 · 10", "Normal · T3 · 25", "Rápido · T4 · 50"), "Suave · T2 · 10", 3)
        tk.Label(ventana, text="El límite se aplica al inicio de las conexiones TCP y a las sondas de Nmap.\nEl volumen real de paquetes puede variar según respuestas y reintentos.", wraplength=640, font=("Consolas", 9), fg="#88cc88", bg="#040804", justify="center").pack(pady=15)

        def comenzar() -> None:
            try:
                perfiles = {
                    "Muy suave · T2 · 5": (5, 2),
                    "Suave · T2 · 10": (10, 2),
                    "Normal · T3 · 25": (25, 3),
                    "Rápido · T4 · 50": (50, 4),
                }
                tasa, plantilla = perfiles[ritmo.get()]
                config = {
                    "limite_puertos": 1000 if alcance.get().startswith("1.000") else 65535,
                    "concurrencia": int(concurrencia.get()),
                    "timeout_conexion": float(timeout_conn.get()),
                    "max_rate_tcp": tasa,
                    "max_rate_nmap": tasa,
                    "timing_nmap": plantilla,
                }
            except (KeyError, ValueError) as exc:
                messagebox.showerror("Configuración inválida", str(exc), parent=ventana)
                return
            ventana.destroy()
            self._iniciar_analisis_seguridad_config(ip, config)

        botones = tk.Frame(ventana, bg="#040804")
        botones.pack(pady=8)
        tk.Button(botones, text="CANCELAR", command=ventana.destroy, bg="#ff5555", fg="#000000", bd=0, padx=18, pady=8).pack(side="left", padx=6)
        tk.Button(botones, text="CONTINUAR", command=comenzar, bg="#00ff41", fg="#000000", bd=0, padx=18, pady=8).pack(side="left", padx=6)

    def _iniciar_analisis_seguridad_config(self, ip: str, config: dict[str, int | float]) -> None:
        confirmado = messagebox.askyesno(
            "Análisis de seguridad autorizado",
            f"Se analizarán los puertos TCP 1–{config['limite_puertos']} de {ip} y se ejecutarán comprobaciones NSE safe y vuln.\n"
            f"Límite: {config['max_rate_tcp']} sondas TCP/s y {config['max_rate_nmap']} sondas Nmap/s; concurrencia TCP: {config['concurrencia']}.\n\n"
            "Puede tardar varios minutos y generar actividad visible en la red. Continúa solo si tienes autorización.",
            parent=self.root,
        )
        if not confirmado:
            return

        self.limpiar_pantalla()
        tk.Label(
            self.main_frame,
            text="ANÁLISIS DE SEGURIDAD EN CURSO",
            font=("Consolas", 20, "bold"),
            fg="#ffcc66",
            bg="#040804",
        ).pack(pady=(30, 10))
        tk.Label(
            self.main_frame,
            text=f"Objetivo: {ip} — puertos TCP 1–{config['limite_puertos']}; límite {config['max_rate_tcp']} sondas/s.",
            font=("Consolas", 12, "bold"),
            fg="#ccffcc",
            bg="#040804",
            wraplength=950,
        ).pack(pady=8)
        estado = tk.Label(
            self.main_frame,
            text="Preparando el sondeo TCP con los límites elegidos…",
            font=("Consolas", 11),
            fg="#00ffff",
            bg="#040804",
        )
        estado.pack(pady=(14, 6))
        barra_progreso = ttk.Progressbar(
            self.main_frame,
            orient="horizontal",
            mode="determinate",
            maximum=100,
            length=680,
        )
        barra_progreso.pack(pady=8)
        porcentaje_lbl = tk.Label(
            self.main_frame,
            text="0%",
            font=("Consolas", 14, "bold"),
            fg="#00ff41",
            bg="#040804",
        )
        porcentaje_lbl.pack(pady=4)
        estado_avance = {"nmap_inicio": None, "temporizador": None, "valor": 0}

        def _avance_estimado_nmap() -> None:
            if not estado.winfo_exists() or estado_avance["nmap_inicio"] is None:
                return
            transcurrido = int(time.monotonic() - estado_avance["nmap_inicio"])
            estimado = min(89, 75 + transcurrido // 8)
            estado_avance["valor"] = max(estado_avance["valor"], estimado)
            barra_progreso.configure(mode="determinate")
            barra_progreso["value"] = estado_avance["valor"]
            porcentaje_lbl.config(text=f"{estado_avance['valor']}% · estimado")
            estado.config(
                text=(
                    "Nmap sigue analizando servicios y comprobaciones; "
                    f"avance estimado · {transcurrido // 60:02d}:{transcurrido % 60:02d} transcurridos"
                )
            )
            estado_avance["temporizador"] = self.root.after(1000, _avance_estimado_nmap)

        def _actualizar_progreso(porcentaje: int | None, detalle: str) -> None:
            if not estado.winfo_exists():
                return
            estado.config(text=detalle)
            if porcentaje is None:
                if estado_avance["nmap_inicio"] is None and "Nmap" in detalle:
                    estado_avance["nmap_inicio"] = time.monotonic()
                    estado_avance["temporizador"] = self.root.after(1000, _avance_estimado_nmap)
                if estado_avance["nmap_inicio"] is not None:
                    porcentaje_lbl.config(text=f"{estado_avance['valor']}% · fase Nmap")
                else:
                    barra_progreso.stop()
                    barra_progreso.configure(mode="indeterminate")
                    barra_progreso.start(12)
                    porcentaje_lbl.config(text="Trabajando…")
            else:
                barra_progreso.stop()
                barra_progreso.configure(mode="determinate")
                estado_avance["valor"] = max(estado_avance["valor"], porcentaje)
                barra_progreso["value"] = estado_avance["valor"]
                porcentaje_lbl.config(text=f"{estado_avance['valor']}%")
                if porcentaje == 75 and "Nmap" in detalle and estado_avance["nmap_inicio"] is None:
                    estado_avance["nmap_inicio"] = time.monotonic()
                    estado_avance["temporizador"] = self.root.after(1000, _avance_estimado_nmap)
                if porcentaje >= 90:
                    estado_avance["nmap_inicio"] = None
                    tarea = estado_avance.get("temporizador")
                    if tarea is not None:
                        self.root.after_cancel(tarea)
                        estado_avance["temporizador"] = None

        def _trabajo() -> None:
            def _progreso(porcentaje: int | None, detalle: str) -> None:
                self.root.after(
                    0,
                    lambda p=porcentaje, d=detalle: _actualizar_progreso(p, d),
                )

            try:
                informe = analizar_seguridad_objetivo(ip, on_progress=_progreso, **config)
            except Exception as exc:
                self.root.after(0, lambda e=exc: self._registrar_error("Análisis de seguridad", ip, e))
                _progreso(90, f"El análisis encontró un error; preparando informe de error: {exc}")
                informe = f"ANÁLISIS INTERRUMPIDO PARA {ip}\n\nError: {exc}"
                _progreso(99, "Informe de error listo; mostrando resultados…")
                _progreso(100, "Análisis finalizado con error")
            self.root.after(600, lambda: self.mostrar_informe_seguridad(ip, informe))

        threading.Thread(target=_trabajo, daemon=True).start()

    def mostrar_informe_seguridad(self, ip: str, informe: str) -> None:
        self.ultimo_informe_analisis = informe
        self.limpiar_pantalla()
        tk.Label(
            self.main_frame,
            text=f"INFORME DE SEGURIDAD — {ip}",
            font=("Consolas", 18, "bold"),
            fg="#ffcc66",
            bg="#040804",
        ).pack(pady=(0, 8))
        tk.Label(
            self.main_frame,
            text="Los estados filtrados son indicios desde este punto de red; los hallazgos deben validarse.",
            font=("Consolas", 10),
            fg="#ccffcc",
            bg="#040804",
            wraplength=1000,
        ).pack(pady=(0, 8))
        area = tk.Frame(self.main_frame, bg="#040804")
        area.pack(fill="both", expand=True, pady=4)
        texto = tk.Text(
            area,
            wrap="word",
            font=("Consolas", 10),
            fg="#ccffcc",
            bg="#071007",
            insertbackground="#00ff41",
            padx=12,
            pady=10,
        )
        barra = tk.Scrollbar(area, orient="vertical", command=texto.yview)
        texto.configure(yscrollcommand=barra.set)
        texto.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")
        texto.insert("1.0", informe)
        texto.configure(state="disabled")

        botones = tk.Frame(self.main_frame, bg="#040804")
        botones.pack(pady=8)
        tk.Button(
            botones,
            text="GUARDAR INFORME .TXT",
            font=("Consolas", 11, "bold"),
            fg="#000000",
            bg="#00ffff",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.guardar_informe_seguridad,
        ).pack(side="left", padx=6)
        tk.Button(
            botones,
            text="VOLVER A DISPOSITIVOS",
            font=("Consolas", 11, "bold"),
            fg="#000000",
            bg="#00ff41",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.mostrar_menu_equipos,
        ).pack(side="left", padx=6)

    def guardar_informe_seguridad(self) -> None:
        destino = filedialog.asksaveasfilename(
            parent=self.root,
            title="Guardar informe del análisis",
            defaultextension=".txt",
            filetypes=[("Informe de texto", "*.txt")],
            initialfile="informe_seguridad_matrix.txt",
        )
        if not destino:
            return
        try:
            with open(destino, "w", encoding="utf-8") as archivo:
                archivo.write(getattr(self, "ultimo_informe_analisis", ""))
            messagebox.showinfo("Informe guardado", f"Se guardó el informe en:\n{destino}", parent=self.root)
        except OSError as exc:
            messagebox.showerror("No se pudo guardar", str(exc), parent=self.root)

    def mostrar_pantalla_resultado(
        self, exito: bool, protocolo: str, ip: str, mensaje: str
    ) -> None:
        self.limpiar_pantalla()

        color_borde = "#00ff41" if exito else "#ff4444"
        color_titulo = "#00ff41" if exito else "#ff5555"
        titulo = (
            f"APARTADO DE ÉXITO — CONEXIÓN {protocolo} CON {ip}"
            if exito
            else f"APARTADO DE ERROR — FALLO EN CONEXIÓN {protocolo} CON {ip}"
        )

        panel = tk.Frame(
            self.main_frame,
            bg="#081408" if exito else "#180606",
            highlightbackground=color_borde,
            highlightthickness=2,
            padx=24,
            pady=20,
        )
        panel.pack(fill="both", expand=True, padx=10, pady=10)

        tk.Label(
            panel,
            text=titulo,
            font=("Consolas", 18, "bold"),
            fg=color_titulo,
            bg=panel["bg"],
        ).pack(pady=(0, 12))

        tk.Label(
            panel,
            text=mensaje,
            font=("Consolas", 12, "bold"),
            fg="#ccffcc" if exito else "#ffaaaa",
            bg=panel["bg"],
            wraplength=880,
            justify="center",
        ).pack(pady=(0, 16))

        tk.Label(
            panel,
            text=(
                "La ventana principal sigue abierta. Puedes reintentar la conexión, "
                "volver al menú de dispositivos o conectar a otro equipo."
            ),
            font=("Consolas", 11),
            fg="#cccccc",
            bg=panel["bg"],
            wraplength=880,
            justify="center",
        ).pack(pady=(0, 22))

        botones = tk.Frame(panel, bg=panel["bg"])
        botones.pack(pady=8)

        tk.Button(
            botones,
            text="REINTENTAR EN ESTE EQUIPO",
            font=("Consolas", 12, "bold"),
            fg="#000000",
            bg="#00ffff",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
            command=lambda target=ip: self.iniciar_barra_conexion(target),
        ).pack(side="left", padx=8)

        tk.Button(
            botones,
            text="< VOLVER AL MENÚ DE DISPOSITIVOS",
            font=("Consolas", 12, "bold"),
            fg="#000000",
            bg="#00ff41",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.mostrar_menu_equipos,
        ).pack(side="left", padx=8)

    def mostrar_menu_equipos(self) -> None:
        self.limpiar_pantalla()

        tk.Label(
            self.main_frame,
            text="CENTRO DE CONTROL — DISPOSITIVOS EN RED (TIEMPO REAL)",
            font=("Consolas", 18, "bold"),
            fg="#00ff41",
            bg="#040804",
        ).pack(pady=(0, 6))

        instruccion = (
            f"EN VIVO: {self.estado_en_vivo} | IP/MAC ocultas; usa MOSTRAR IP/MAC en una tarjeta"
            if self.escaneando
            else f"{self.estado_en_vivo} — IP/MAC ocultas; usa MOSTRAR IP/MAC o CONECTAR >."
        )
        self._lbl_instruccion = tk.Label(
            self.main_frame,
            text=instruccion,
            font=("Consolas", 11, "bold"),
            fg="#00ffff" if self.escaneando else "#ccffcc",
            bg="#040804",
            wraplength=980,
        )
        self._lbl_instruccion.pack(pady=(0, 8))

        if self.ultimo_estado is not None:
            exito_prev, _, _, msg_prev = self.ultimo_estado
            tk.Label(
                self.main_frame,
                text=f"ÚLTIMO DIAGNÓSTICO: {msg_prev}",
                font=("Consolas", 11, "bold"),
                fg="#00ff41" if exito_prev else "#ff5555",
                bg="#0a140a" if exito_prev else "#1a0707",
                padx=12,
                pady=5,
                wraplength=980,
            ).pack(pady=(0, 8))

        resumen_frame = tk.Frame(self.main_frame, bg="#040804")
        resumen_frame.pack(fill="x", pady=(0, 8))
        categorias = (
            "CONSOLAS", "TELÉFONOS", "ORDENADORES", "TELEVISORES",
            "ROUTERS / GATEWAYS", "IMPRESORAS", "CÁMARAS / CCTV", "OTROS EQUIPOS",
        )
        for indice, categoria in enumerate(categorias):
            etiqueta = tk.Label(
                resumen_frame, text="", font=("Consolas", 9, "bold"),
                fg="#ccffcc", bg="#040804", anchor="w", justify="left", wraplength=550,
            )
            etiqueta.grid(row=indice // 2, column=indice % 2, sticky="ew", padx=8, pady=1)
            self._lbl_categorias[categoria] = etiqueta
        resumen_frame.grid_columnconfigure(0, weight=1)
        resumen_frame.grid_columnconfigure(1, weight=1)
        self._refrescar_resumen_categorias()

        contenedor_scroll = tk.Frame(self.main_frame, bg="#040804")
        contenedor_scroll.pack(fill="both", expand=True, pady=4)

        canvas_lista = tk.Canvas(
            contenedor_scroll,
            bg="#040804",
            highlightthickness=0,
        )
        scrollbar = tk.Scrollbar(
            contenedor_scroll,
            orient="vertical",
            command=canvas_lista.yview,
        )
        self._lista_frame = tk.Frame(canvas_lista, bg="#040804")

        self._lista_frame.bind(
            "<Configure>",
            lambda _e: canvas_lista.configure(scrollregion=canvas_lista.bbox("all")),
        )
        ventana_id = canvas_lista.create_window((0, 0), window=self._lista_frame, anchor="nw")
        canvas_lista.configure(yscrollcommand=scrollbar.set)
        canvas_lista.bind(
            "<Configure>",
            lambda e: canvas_lista.itemconfig(ventana_id, width=e.width),
        )

        canvas_lista.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        if self.equipos_detectados:
            for ip, datos in self.equipos_detectados.items():
                self._crear_o_actualizar_tarjeta(ip, datos)
        else:
            texto_vacio = (
                "Buscando dispositivos activos en la red..."
                if self.escaneando
                else "No se detectaron dispositivos. Verifica 'nmap' o prueba con una IP manual abajo."
            )
            self._lbl_placeholder_lista = tk.Label(
                self._lista_frame,
                text=texto_vacio,
                font=("Consolas", 13, "bold"),
                fg="#00ff41" if self.escaneando else "#ff5555",
                bg="#040804",
            )
            self._lbl_placeholder_lista.pack(pady=20)

        manual = tk.Frame(self.main_frame, bg="#040804")
        manual.pack(pady=(12, 4))
        tk.Label(
            manual,
            text="IP Manual:",
            font=("Consolas", 12, "bold"),
            fg="#00ff41",
            bg="#040804",
        ).pack(side="left", padx=8)

        entry_ip = tk.Entry(
            manual,
            font=("Consolas", 13, "bold"),
            fg="#00ff41",
            bg="#0a140a",
            insertbackground="#00ff41",
            highlightbackground="#00ff41",
            highlightthickness=1,
            width=18,
            justify="center",
        )
        entry_ip.pack(side="left", padx=8)

        tk.Button(
            manual,
            text="LANZAR",
            font=("Consolas", 11, "bold"),
            fg="#000000",
            bg="#00ff41",
            bd=0,
            padx=15,
            pady=5,
            cursor="hand2",
            command=lambda: self.iniciar_barra_conexion(entry_ip.get().strip()),
        ).pack(side="left", padx=8)

    def iniciar_barra_conexion(self, ip: str) -> None:
        if not ip:
            return
        self.limpiar_pantalla()

        tk.Label(
            self.main_frame,
            text="PREPARANDO ACCESO...",
            font=("Consolas", 22, "bold"),
            fg="#00ffff",
            bg="#040804",
        ).pack(pady=(10, 5))

        tk.Label(
            self.main_frame,
            text=f"Objetivo: {ip} — Comprobando servicios disponibles para conectar",
            font=("Consolas", 13, "bold"),
            fg="#00ff41",
            bg="#040804",
        ).pack(pady=5)

        canvas = tk.Canvas(
            self.main_frame,
            width=640,
            height=54,
            bg="#0a140a",
            highlightthickness=3,
            highlightbackground="#00ff41",
        )
        canvas.pack(pady=18)
        relleno = canvas.create_rectangle(0, 0, 0, 54, fill="#00ff41", width=0)

        lbl_estado = tk.Label(
            self.main_frame,
            text="",
            font=("Consolas", 24, "bold"),
            fg="#00ff41",
            bg="#040804",
        )
        lbl_estado.pack(pady=14)

        frase = "INICIANDO CONEXION..."

        def _ui(progreso: int) -> None:
            canvas.coords(relleno, 0, 0, int((progreso / 100) * 640), 54)
            lbl_estado.config(text=frase[: int((progreso / 100) * len(frase))])

        def _tarea() -> None:
            det = escanear_puertos_objetivo(ip)
            for p in range(1, 101):
                self.root.after(0, _ui, p)
                time.sleep(0.01)
            time.sleep(0.2)
            self.root.after(0, lambda: self.elegir_accion(ip, det))

        threading.Thread(target=_tarea, daemon=True).start()

    def elegir_accion(self, ip: str, det: dict[str, bool]) -> None:
        self.limpiar_pantalla()

        datos = self.equipos_detectados.get(ip, {})
        nombre = datos.get("host", "Equipo objetivo")
        tipo = datos.get("tipo", "DISPOSITIVO")

        tk.Label(
            self.main_frame,
            text=f"ENLACE CON {ip}",
            font=("Consolas", 20, "bold"),
            fg="#00ff41",
            bg="#040804",
        ).pack(pady=(0, 4))

        tk.Label(
            self.main_frame,
            text=f"{tipo} — Nombre: {nombre}",
            font=("Consolas", 12, "bold"),
            fg="#00ffff",
            bg="#040804",
        ).pack(pady=(0, 12))

        opciones = obtener_opciones_conexion(
            self.root,
            ip,
            det,
            on_resultado=self._registrar_resultado_conexion,
        )

        if not opciones:
            tk.Label(
                self.main_frame,
                text="Sin puertos remotos compatibles abiertos en este equipo.",
                font=("Consolas", 13, "bold"),
                fg="#ff5555",
                bg="#040804",
            ).pack(pady=15)
        else:
            for item in opciones:
                bloque = tk.Frame(self.main_frame, bg="#0a140a", padx=14, pady=8)
                bloque.pack(fill="x", pady=6)
                tk.Button(
                    bloque,
                    text=item["label"],
                    font=("Consolas", 12, "bold"),
                    fg="#000000",
                    bg="#00ff41",
                    bd=0,
                    padx=16,
                    pady=7,
                    cursor="hand2",
                    command=item["action"],
                ).pack(side="left", padx=(0, 14))
                tk.Label(
                    bloque,
                    text=f"Cómo conectar: {item['guia']}",
                    font=("Consolas", 11),
                    fg="#ccffcc",
                    bg="#0a140a",
                    wraplength=680,
                    justify="left",
                ).pack(side="left")

        tk.Button(
            self.main_frame,
            text="< VOLVER AL MENU DE DISPOSITIVOS",
            font=("Consolas", 12, "bold"),
            fg="#00ff41",
            bg="#0a140a",
            bd=0,
            padx=18,
            pady=8,
            cursor="hand2",
            command=self.mostrar_menu_equipos,
        ).pack(pady=18)
