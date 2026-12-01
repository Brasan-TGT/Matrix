"""Native, bounded SMB/RPC inventory for Matrix (no enum4linux-ng subprocess)."""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from collections.abc import Callable, Sequence

CHECKS = {
    "NetBIOS": "server_metadata",
    "Sistema operativo": "server_metadata",
    "Grupos": "groups",
    "Usuarios": "users",
    "Recursos compartidos": "shares",
    "Política de contraseñas": "password_policy",
}


class _RequestBudget:
    """Throttle DCE/RPC calls initiated through Impacket's DCE client."""

    def __init__(self, maximum: int, delay: float, on_update: Callable[[int, int], None] | None = None):
        self.maximum = max(1, min(int(maximum), 100))
        self.delay = max(0.0, min(float(delay), 10.0))
        self.count = 0
        self._lock = threading.Lock()
        self._last = 0.0
        self.on_update = on_update

    def wait_and_count(self) -> None:
        with self._lock:
            if self.count >= self.maximum:
                raise RuntimeError(f"Límite alcanzado: {self.maximum} llamadas RPC.")
            remaining = self.delay - (time.monotonic() - self._last)
            if self.count and remaining > 0:
                time.sleep(remaining)
            self._last = time.monotonic()
            self.count += 1
            count = self.count
        if self.on_update:
            self.on_update(count, self.maximum)


def _normalizar_objetivo(target: str) -> str:
    target = target.strip().rstrip(".")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        if len(target) > 253 or not re.fullmatch(
            r"(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
            target,
        ):
            raise ValueError("Indica una IP o nombre DNS válido, sin espacios ni opciones.")
        return target


def enumerar_smb(
    target: str,
    checks: Sequence[str],
    max_checks: int,
    delay_seconds: float,
    timeout_seconds: int,
    max_requests: int = 30,
    on_progress: Callable[[str], None] | None = None,
) -> str:
    """Run selected SMB checks over one anonymous SMB session and bounded RPC calls.

    The counter measures DCE/RPC calls made by Matrix, not TCP/IP packets or the
    SMB setup and share-listing frames used by the underlying protocol library.
    """
    target = _normalizar_objetivo(target)
    selected = [name for name in CHECKS if name in checks][:max(1, min(int(max_checks), 6))]
    if not selected:
        raise ValueError("Selecciona al menos una comprobación.")
    delay_seconds = max(0.0, min(float(delay_seconds), 10.0))
    timeout_seconds = max(5, min(int(timeout_seconds), 120))
    max_items = 100
    comprobacion_actual = ["Preparando comprobaciones SMB"]

    def informar_rpc(actual: int, limite: int) -> None:
        if on_progress:
            on_progress(f"{comprobacion_actual[0]} · llamada DCE/RPC {actual}/{limite}")

    budget = _RequestBudget(max_requests, delay_seconds, on_update=informar_rpc)
    findings: dict[str, object] = {
        "objetivo": target,
        "autenticacion": "sesión anónima SMB; no se envían usuario ni contraseña",
        "comprobaciones_seleccionadas": selected,
        "limite_llamadas_rpc": budget.maximum,
        "pausa_entre_llamadas_segundos": budget.delay,
        "limite_resultados_por_lista": max_items,
        "resultados": {},
        "errores": [],
    }

    try:
        from impacket.dcerpc.v5 import samr, transport
        from impacket.smbconnection import SMBConnection
    except ImportError as exc:
        raise RuntimeError(
            "Falta Impacket. Instálalo en Kali con: sudo apt install python3-impacket"
        ) from exc

    smb = None
    dce = None
    samr_state: dict[str, object] = {}
    results = findings["resultados"]
    errors = findings["errores"]
    assert isinstance(results, dict) and isinstance(errors, list)

    def progress(index: int, label: str) -> None:
        comprobacion_actual[0] = f"Comprobación {index}/{len(selected)}: {label}"
        if on_progress:
            on_progress(f"{comprobacion_actual[0]} · llamadas RPC {budget.count}/{budget.maximum}")

    def get_samr():
        nonlocal dce
        if dce is not None:
            return dce, samr_state
        rpc = transport.DCERPCTransportFactory(r"ncacn_np:445[\pipe\samr]")
        rpc.set_smb_connection(smb)
        dce = rpc.get_dce_rpc()
        original_request = dce.request

        def limited_request(request, *args, **kwargs):
            budget.wait_and_count()
            return original_request(request, *args, **kwargs)

        dce.request = limited_request
        dce.connect()
        dce.bind(samr.MSRPC_UUID_SAMR)
        server_handle = samr.hSamrConnect(
            dce,
            desiredAccess=(samr.SAM_SERVER_CONNECT | samr.SAM_SERVER_ENUMERATE_DOMAINS | samr.SAM_SERVER_LOOKUP_DOMAIN),
        )["ServerHandle"]
        domain_response = samr.hSamrEnumerateDomainsInSamServer(dce, server_handle, preferedMaximumLength=8192)
        domain_rows = domain_response["Buffer"]["Buffer"]
        domain_names = [str(row["Name"]) for row in domain_rows]
        findings["dominios_samr"] = domain_names[:max_items]
        domain_name = next((name for name in domain_names if name.upper() != "BUILTIN"), None)
        if not domain_name:
            raise RuntimeError("SAMR no devolvió un dominio legible en la primera respuesta.")
        domain_id = samr.hSamrLookupDomainInSamServer(dce, server_handle, domain_name)["DomainId"]
        domain_handle = samr.hSamrOpenDomain(
            dce,
            server_handle,
            desiredAccess=(samr.DOMAIN_LIST_ACCOUNTS | samr.DOMAIN_READ_PASSWORD_PARAMETERS | samr.DOMAIN_LOOKUP),
            domainId=domain_id,
        )["DomainHandle"]
        samr_state.update({"server_handle": server_handle, "domain_handle": domain_handle, "domain_name": domain_name})
        return dce, samr_state

    try:
        if on_progress:
            on_progress("Abriendo una sesión SMB anónima en TCP/445…")
        smb = SMBConnection(target, target, sess_port=445, timeout=timeout_seconds)
        smb.login("", "")

        for index, name in enumerate(selected, 1):
            progress(index, name)
            try:
                if name in ("NetBIOS", "Sistema operativo"):
                    metadata = {
                        "nombre_servidor": str(smb.getServerName() or "No anunciado"),
                        "dominio_o_grupo": str(smb.getServerDomain() or "No anunciado"),
                        "sistema_operativo": str(smb.getServerOS() or "No anunciado"),
                    }
                    existing = results.setdefault("identificacion", {})
                    existing.update(metadata)
                elif name == "Recursos compartidos":
                    rows = smb.listShares()
                    results["recursos_compartidos"] = [
                        {
                            "nombre": str(row.get("shi1_netname", "")).rstrip("\x00"),
                            "tipo": int(row.get("shi1_type", 0)),
                            "comentario": str(row.get("shi1_remark", "")).rstrip("\x00"),
                        }
                        for row in rows[:max_items]
                    ]
                    if len(rows) > max_items:
                        results["recursos_compartidos_mas_resultados"] = True
                elif name == "Grupos":
                    rpc_dce, state = get_samr()
                    response = samr.hSamrEnumerateGroupsInDomain(
                        rpc_dce, state["domain_handle"], preferedMaximumLength=max_items * 256
                    )
                    rows = response["Buffer"]["Buffer"]
                    results["grupos"] = [str(row["Name"]) for row in rows[:max_items]]
                    results["dominio"] = state["domain_name"]
                    results["grupos_puede_haber_mas"] = len(rows) >= max_items or int(response["ErrorCode"]) != 0
                elif name == "Usuarios":
                    rpc_dce, state = get_samr()
                    response = samr.hSamrEnumerateUsersInDomain(
                        rpc_dce,
                        state["domain_handle"],
                        samr.USER_NORMAL_ACCOUNT,
                        preferedMaximumLength=max_items * 256,
                    )
                    rows = response["Buffer"]["Buffer"]
                    results["usuarios"] = [str(row["Name"]) for row in rows[:max_items]]
                    results["dominio"] = state["domain_name"]
                    results["usuarios_puede_haber_mas"] = len(rows) >= max_items or int(response["ErrorCode"]) != 0
                elif name == "Política de contraseñas":
                    rpc_dce, state = get_samr()
                    response = samr.hSamrQueryInformationDomain2(
                        rpc_dce,
                        state["domain_handle"],
                        samr.DOMAIN_INFORMATION_CLASS.DomainPasswordInformation,
                    )
                    policy = response["Buffer"]["Password"]
                    results["politica_contrasenas"] = {
                        "dominio": state["domain_name"],
                        "longitud_minima": int(policy["MinPasswordLength"]),
                        "historial": int(policy["PasswordHistoryLength"]),
                        "propiedades_flags": int(policy["PasswordProperties"]),
                    }
            except Exception as exc:
                errors.append({"comprobacion": name, "detalle": str(exc)[:1000]})
            if index < len(selected) and delay_seconds:
                time.sleep(delay_seconds)
    except Exception as exc:
        errors.append({"conexion": str(exc)[:1000]})
    finally:
        if dce is not None:
            try:
                dce.disconnect()
            except Exception:
                pass
        if smb is not None:
            try:
                smb.logoff()
            except Exception:
                pass
            try:
                smb.close()
            except Exception:
                pass

    findings["llamadas_rpc_realizadas"] = budget.count
    findings["nota_limite"] = (
        "El contador limita llamadas DCE/RPC. Negociación SMB, inicio de sesión anónimo y listado de recursos usan operaciones SMB aparte; "
        "no se cuentan como paquetes individuales. No se recorren páginas posteriores ni rangos RID."
    )
    if on_progress:
        on_progress(f"Comprobaciones terminadas · {budget.count}/{budget.maximum} llamadas RPC")
    return "INVENTARIO SMB / DOMINIO DE MATRIX\n\n" + json.dumps(findings, ensure_ascii=False, indent=2, default=str)
