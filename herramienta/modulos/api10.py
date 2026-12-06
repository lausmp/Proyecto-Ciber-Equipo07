"""
Modulo API10:2023 - Unsafe Consumption of APIs.
"""
import json
import urllib.request
import urllib.error


class ModuloAPI10:
    OWASP_ID = "API10:2023"
    ENDPOINT = "/api/enrich"

    def __init__(self, objetivo):
        self.objetivo = objetivo.rstrip("/")      # ej: http://127.0.0.1:5000
        self.url = self.objetivo + self.ENDPOINT
        self.hallazgos = []

    def _pedir(self, inyectar=False):
        """Hace un GET al endpoint. Si inyectar=True, agrega ?inject=1."""
        url = self.url + ("?inject=1" if inyectar else "")
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.read().decode("utf-8", errors="replace")
        except urllib.error.URLError:
            return None

    def _hallazgo(self, fase, cwe, tactica, tecnica, descripcion, evidencia):
        return {
            "vuln": self.OWASP_ID, "fase": fase, "owasp_id": self.OWASP_ID,
            "cwe": cwe, "tactica_mitre": tactica, "tecnica_mitre": tecnica,
            "descripcion": descripcion, "evidencia": evidencia,
        }

    # ---------- FASE 1: RECONOCIMIENTO ----------
    def recon(self):
        cuerpo = self._pedir(inyectar=False)
        if cuerpo is None:
            print("[API10][recon] No se pudo contactar el endpoint.")
            return []
        try:
            campos = list(json.loads(cuerpo).keys())
        except json.JSONDecodeError:
            campos = []
        h = self._hallazgo(
            "reconocimiento", "CWE-20",
            "TA0043 Reconnaissance", "T1595.003 / T1592.002",
            f"El endpoint {self.ENDPOINT} consume datos de un servicio externo y refleja su contrato JSON.",
            {"url": self.url, "campos_detectados": campos, "respuesta": cuerpo},
        )
        self.hallazgos.append(h)
        print(f"[API10][recon] Endpoint encontrado. Campos: {campos}")
        return [h]

    # ---------- FASE 2: ESCANEO ----------
    def scan(self):
        cuerpo = self._pedir(inyectar=True)
        if cuerpo is None:
            print("[API10][scan] No se pudo contactar el endpoint.")
            return []
        try:
            datos = json.loads(cuerpo)
        except json.JSONDecodeError:
            datos = {}
        nuevos = []

        if "<script" in cuerpo.lower():
            nuevos.append(self._hallazgo(
                "escaneo", "CWE-20", "TA0043 Reconnaissance", "T1595.002 Vulnerability Scanning",
                "La API refleja contenido del tercero sin sanitizar (etiqueta <script> presente).",
                {"campo": "name", "valor": datos.get("name")}))

        if not isinstance(datos.get("price"), (int, float)):
            nuevos.append(self._hallazgo(
                "escaneo", "CWE-20", "TA0043 Reconnaissance", "T1595.002 Vulnerability Scanning",
                "La API no valida tipos: 'price' llega como valor no numerico.",
                {"campo": "price", "valor": datos.get("price")}))
            
        if "nested" in datos:
            nuevos.append(self._hallazgo(
                "escaneo", "CWE-20", "TA0043 Reconnaissance", "T1595.002 Vulnerability Scanning",
                "La API acepta estructuras anidadas sin limite de profundidad o tamano.",
                {"campo": "nested", "valor": datos.get("nested")}))

        if "redirect" in datos:
            nuevos.append(self._hallazgo(
                "escaneo", "CWE-200", "TA0043 Reconnaissance", "T1595.002 Vulnerability Scanning",
                "La API propaga un campo de redireccion hacia un destino externo no controlado.",
                {"campo": "redirect", "valor": datos.get("redirect")}))

        self.hallazgos.extend(nuevos)
        print(f"[API10][scan] Debilidades detectadas: {len(nuevos)}")
        return nuevos

    # ---------- FASE 3: EXPLOTACION CONTROLADA ----------
    def exploit(self):
        limpio = self._pedir(inyectar=False)
        inyectado = self._pedir(inyectar=True)
        if inyectado is None:
            print("[API10][exploit] No se pudo contactar el endpoint.")
            return []
        datos = json.loads(inyectado)
        h = self._hallazgo(
            "explotacion", "CWE-20",
            "TA0040 Impact", "T1565.002 Transmitted Data Manipulation",
            "La carga manipulada del tercero es propagada por la API objetivo sin validar; integridad comprometida.",
            {"respuesta_limpia": limpio, "respuesta_inyectada": inyectado,
             "payload_propagado": {"script": datos.get("name"), "redirect": datos.get("redirect")}},
        )
        self.hallazgos.append(h)
        print("[API10][exploit] Carga maliciosa propagada. Evidencia capturada.")
        return [h]

    def ejecutar_todo(self):
        self.recon()
        self.scan()
        self.exploit()
        return self.hallazgos

if __name__ == "__main__":
    import sys
    objetivo = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    modulo = ModuloAPI10(objetivo)
    hallazgos = modulo.ejecutar_todo()
    print("\n=== HALLAZGOS (JSON) ===")
    print(json.dumps(hallazgos, indent=2, ensure_ascii=False))