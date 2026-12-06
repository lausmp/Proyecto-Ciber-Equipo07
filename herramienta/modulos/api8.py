"""
Módulo API8:2023 - Security Misconfiguration 
"""

import http.client
import json
import logging
import re
from urllib.parse import urlparse

from base_module import VulnerabilityModule

logger = logging.getLogger("api8")


def _split_target(target: str):
    """
    Convierte el target en (host, puerto).

    Acepta el formato acordado por el equipo: URL completa con esquema,
    p. ej. "http://127.0.0.1:5000" (el mismo que valida el núcleo ético
    de Patricia). Si llega sin esquema, se le antepone "http://" para
    interpretarlo de la misma forma.
    """
    if "://" not in target:
        target = f"http://{target}"
    analizado = urlparse(target)
    return analizado.hostname, (analizado.port or 80)


class SecurityMisconfigurationModule(VulnerabilityModule):
    owasp_id = "API8:2023"
    owasp_name = "Security Misconfiguration"

    # ------------------------------------------------------------------
    # Helpers HTTP (reutilizados en las tres fases)
    # ------------------------------------------------------------------
    def _get(self, path: str):
        host, port = _split_target(self.target)
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read().decode(errors="replace")
            return resp.status, dict(resp.getheaders()), body
        finally:
            conn.close()

    def _options(self, path: str):
        host, port = _split_target(self.target)
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request("OPTIONS", path)
            resp = conn.getresponse()
            resp.read()
            return dict(resp.getheaders())
        finally:
            conn.close()

    def _hallazgo(self, fase, cwe, tactica, tecnica, descripcion, evidencia):
        """Arma un hallazgo con el esquema acordado por el equipo."""
        return {
            "vuln": self.owasp_id,
            "fase": fase,
            "owasp_id": self.owasp_id,
            "cwe": cwe,  # lista, aunque tenga un solo elemento
            "tactica_mitre": tactica,
            "tecnica_mitre": tecnica,
            "descripcion": descripcion,
            "evidencia": evidencia,
        }

    # ------------------------------------------------------------------
    # Fase 1: Reconocimiento - solo observar, sin confirmar a fondo
    # ------------------------------------------------------------------
    def recon(self) -> list:
        logger.info("[API8][recon] %s", self.target)
        hallazgos = []

        status, _, _ = self._get("/api/debug")
        if status == 200:
            hallazgos.append(self._hallazgo(
                "reconocimiento", ["CWE-16", "CWE-2"],
                "TA0043 Reconnaissance",
                "T1592.002 Gather Victim Host Information: Software",
                "El endpoint /api/debug responde sin exigir autenticación.",
                {"endpoint": "/api/debug", "status_code": status},
            ))

        _, headers_users, _ = self._get("/api/users")
        cors_header = headers_users.get("Access-Control-Allow-Origin")
        if cors_header:
            hallazgos.append(self._hallazgo(
                "reconocimiento", ["CWE-942", "CWE-319"],
                "TA0043 Reconnaissance",
                "T1595.002 Active Scanning: Vulnerability Scanning",
                "Se detecta cabecera CORS en /api/users.",
                {"endpoint": "/api/users", "access_control_allow_origin": cors_header},
            ))

        print(f"[API8][recon] Hallazgos preliminares: {len(hallazgos)}")
        return hallazgos

    # ------------------------------------------------------------------
    # Fase 2: Escaneo - recibe y EXTIENDE los hallazgos de recon()
    # ------------------------------------------------------------------
    def scan(self, recon_result: list) -> list:
        logger.info("[API8][scan] %s", self.target)
        hallazgos = list(recon_result)

        allow_header = self._options("/api/users").get("Allow", "")
        if allow_header:
            hallazgos.append(self._hallazgo(
                "escaneo", ["CWE-16"],
                "TA0043 Reconnaissance",
                "T1595.002 Active Scanning: Vulnerability Scanning",
                "Métodos HTTP permitidos detectados vía OPTIONS.",
                {"endpoint": "/api/users", "allow": allow_header},
            ))

        status, _, body = self._get("/api/orders/no-existe")
        traceback_detectado = "Traceback" in body or "Werkzeug Debugger" in body
        if traceback_detectado:
            hallazgos.append(self._hallazgo(
                "escaneo", ["CWE-209", "CWE-388"],
                "TA0043 Reconnaissance",
                "T1595.002 Active Scanning: Vulnerability Scanning",
                "Un id no numérico en /api/orders/<id> dispara un error con traza interna.",
                {"endpoint": "/api/orders/<id>", "status_code": status},
            ))

        print(f"[API8][scan] Hallazgos acumulados: {len(hallazgos)}")
        return hallazgos

    # ------------------------------------------------------------------
    # Fase 3: Explotación controlada - recibe y EXTIENDE los de scan()
    # ------------------------------------------------------------------
    def exploit(self, scan_result: list) -> list:
        logger.info("[API8][exploit] %s", self.target)
        hallazgos = list(scan_result)

        status, _, body = self._get("/api/debug")
        if status == 200:
            try:
                data = json.loads(body)
                hallazgos.append(self._hallazgo(
                    "explotacion", ["CWE-16", "CWE-2"],
                    "TA0001 Initial Access",
                    "T1190 Exploit Public-Facing Application",
                    "Se extraen rutas internas y variables de entorno desde /api/debug.",
                    {
                        "rutas_internas_expuestas": data.get("routes", []),
                        "variables_entorno_expuestas": list(data.get("env", {}).keys()),
                    },
                ))
            except json.JSONDecodeError:
                pass

        _, headers_users, _ = self._get("/api/users")
        cors_header = headers_users.get("Access-Control-Allow-Origin")
        if cors_header == "*":
            hallazgos.append(self._hallazgo(
                "explotacion", ["CWE-942", "CWE-319"],
                "TA0043 Reconnaissance",
                "T1595.002 Active Scanning: Vulnerability Scanning",
                "Se confirma CORS totalmente abierto en /api/users.",
                {"access_control_allow_origin": cors_header},
            ))

        status, _, body = self._get("/api/orders/abc")
        match = re.search(r"KeyError: '.*?'", body)
        if match:
            hallazgos.append(self._hallazgo(
                "explotacion", ["CWE-209", "CWE-388"],
                "TA0001 Initial Access",
                "T1190 Exploit Public-Facing Application",
                "Se fuerza y captura el traceback completo de Werkzeug mediante un id inválido.",
                {
                    "status_code": status,
                    "error_capturado": match.group(0),
                    "fragmento_traceback": body[:500],
                },
            ))

        print(f"[API8][exploit] Hallazgos finales: {len(hallazgos)}")
        return hallazgos


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    modulo = SecurityMisconfigurationModule(target=target, verbose=True)
    resultado = modulo.run("all")
    print("\n=== HALLAZGOS (JSON) ===")
    print(json.dumps(resultado, indent=2, ensure_ascii=False))
