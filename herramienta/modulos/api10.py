"""
Modulo API10:2023 - Unsafe Consumption of APIs.
"""

import json
import logging
import urllib.request
import urllib.error

from base_module import VulnerabilityModule

logger = logging.getLogger("api10")

ENDPOINT = "/api/enrich"


def _base_url(target: str) -> str:
    """Normaliza el target a una URL base. Acepta 'host:puerto' o URL completa."""
    if "://" not in target:
        target = f"http://{target}"
    return target.rstrip("/")


class UnsafeConsumptionModule(VulnerabilityModule):
    owasp_id = "API10:2023"
    owasp_name = "Unsafe Consumption of APIs"

    # ------------------------------------------------------------------
    # Helper HTTP (reutilizado en las tres fases)
    # ------------------------------------------------------------------
    def _get(self, inyectar: bool = False):
        url = _base_url(self.target) + ENDPOINT + ("?inject=1" if inyectar else "")
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return resp.read().decode(errors="replace")
        except urllib.error.URLError:
            return None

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
    # Fase 1: Reconocimiento
    # ------------------------------------------------------------------
    def recon(self) -> list:
        logger.info("[API10][recon] %s", self.target)
        hallazgos = []

        cuerpo = self._get(inyectar=False)
        if cuerpo is not None:
            try:
                campos = list(json.loads(cuerpo).keys())
            except json.JSONDecodeError:
                campos = []
            hallazgos.append(self._hallazgo(
                "reconocimiento", ["CWE-20"],
                "TA0043 Reconnaissance",
                "T1595.003 Active Scanning: Wordlist Scanning",
                "El endpoint /api/enrich consume datos de un servicio externo y refleja su contrato JSON.",
                {"endpoint": ENDPOINT, "campos_detectados": campos},
            ))

        print(f"[API10][recon] Hallazgos preliminares: {len(hallazgos)}")
        return hallazgos

    # ------------------------------------------------------------------
    # Fase 2: Escaneo - recibe y EXTIENDE los hallazgos de recon()
    # ------------------------------------------------------------------
    def scan(self, recon_result: list) -> list:
        logger.info("[API10][scan] %s", self.target)
        hallazgos = list(recon_result)

        cuerpo = self._get(inyectar=True)
        if cuerpo is not None:
            try:
                datos = json.loads(cuerpo)
            except json.JSONDecodeError:
                datos = {}

            if "<script" in cuerpo.lower():
                hallazgos.append(self._hallazgo(
                    "escaneo", ["CWE-20"],
                    "TA0043 Reconnaissance",
                    "T1595.002 Active Scanning: Vulnerability Scanning",
                    "La API refleja contenido del tercero sin sanitizar (<script> presente).",
                    {"campo": "name", "valor": datos.get("name")},
                ))

            if not isinstance(datos.get("price"), (int, float)):
                hallazgos.append(self._hallazgo(
                    "escaneo", ["CWE-20"],
                    "TA0043 Reconnaissance",
                    "T1595.002 Active Scanning: Vulnerability Scanning",
                    "La API no valida tipos: 'price' llega como valor no numerico.",
                    {"campo": "price", "valor": datos.get("price")},
                ))

            if "nested" in datos:
                hallazgos.append(self._hallazgo(
                    "escaneo", ["CWE-20"],
                    "TA0043 Reconnaissance",
                    "T1595.002 Active Scanning: Vulnerability Scanning",
                    "La API acepta estructuras anidadas sin limite de profundidad o tamano.",
                    {"campo": "nested", "valor": datos.get("nested")},
                ))

            redirect = datos.get("redirect")
            if redirect:
                hallazgos.append(self._hallazgo(
                    "escaneo", ["CWE-200"],
                    "TA0043 Reconnaissance",
                    "T1595.002 Active Scanning: Vulnerability Scanning",
                    "La API propaga un campo de redireccion hacia un destino externo no controlado.",
                    {"campo": "redirect", "valor": redirect},
                ))
                if str(redirect).lower().startswith("http://"):
                    hallazgos.append(self._hallazgo(
                        "escaneo", ["CWE-319"],
                        "TA0043 Reconnaissance",
                        "T1595.002 Active Scanning: Vulnerability Scanning",
                        "La redireccion propagada usa un canal sin cifrar (http://).",
                        {"campo": "redirect", "valor": redirect},
                    ))

        print(f"[API10][scan] Hallazgos acumulados: {len(hallazgos)}")
        return hallazgos

    # ------------------------------------------------------------------
    # Fase 3: Explotacion controlada - recibe y EXTIENDE los de scan()
    # ------------------------------------------------------------------
    def exploit(self, scan_result: list) -> list:
        logger.info("[API10][exploit] %s", self.target)
        hallazgos = list(scan_result)

        limpio = self._get(inyectar=False)
        inyectado = self._get(inyectar=True)
        if inyectado is not None:
            try:
                datos = json.loads(inyectado)
            except json.JSONDecodeError:
                datos = {}
            hallazgos.append(self._hallazgo(
                "explotacion", ["CWE-20"],
                "TA0040 Impact",
                "T1565.002 Data Manipulation: Transmitted Data Manipulation",
                "La carga manipulada del tercero es propagada por la API objetivo sin validar; integridad comprometida.",
                {
                    "respuesta_limpia": limpio,
                    "respuesta_inyectada": inyectado,
                    "payload_propagado": {
                        "script": datos.get("name"),
                        "redirect": datos.get("redirect"),
                    },
                },
            ))

        print(f"[API10][exploit] Hallazgos finales: {len(hallazgos)}")
        return hallazgos


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    modulo = UnsafeConsumptionModule(target=target, verbose=True)
    resultado = modulo.run("all")
    print("\n=== HALLAZGOS (JSON) ===")
    print(json.dumps(resultado, indent=2, ensure_ascii=False))