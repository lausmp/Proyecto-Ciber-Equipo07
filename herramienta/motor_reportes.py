"""
Motor de Reportes Centralizado - Equipo 7
Consolida los hallazgos de los modulos OWASP bajo la jerarquia
vulnerabilidad -> fase -> hallazgos y gestiona el log temporal.
"""

from datetime import datetime
import json
import logging
from pathlib import Path


class MotorReportes:
    def __init__(self, output_dir: str = "reportes", verbose: bool = False):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.verbose = verbose
        self.timestamp_inicio = datetime.now()
        self.marca_tiempo = self.timestamp_inicio.strftime("%Y%m%d_%H%M%S")

        self.ruta_log = self.output_dir / f"auditoria_{self.marca_tiempo}.log"
        self.ruta_json = self.output_dir / f"reporte_auditoria_{self.marca_tiempo}.json"

    def configurar_logging(self) -> logging.Logger:
        """
        Configura el logger raiz para capturar automaticamente las trazas
        de 'orquestador', 'api8', 'api2' y 'api10' en el archivo .log temporal.
        """
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.DEBUG if self.verbose else logging.INFO)

        # Limpiar handlers previos para evitar duplicados
        for handler in list(root_logger.handlers):
            root_logger.removeHandler(handler)

        formato = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = logging.FileHandler(self.ruta_log, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG if self.verbose else logging.INFO)
        file_handler.setFormatter(formato)
        root_logger.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO if self.verbose else logging.WARNING)
        console_handler.setFormatter(formato)
        root_logger.addHandler(console_handler)

        return logging.getLogger("orquestador")

    def generar_reporte_json(
        self,
        target: str,
        fase_solicitada: str,
        resultados_por_modulo: dict[str, dict],
    ) -> Path:
        """
        Organiza los hallazgos bajo la jerarquia:
        resultados -> <OWASP_ID> -> fases -> <fase> -> [hallazgos]
        y guarda el archivo JSON estructurado.
        """
        estructura_vulnerabilidades = {}
        total_hallazgos = 0

        for owasp_id, info in resultados_por_modulo.items():
            hallazgos_lista = info.get("hallazgos", [])
            fases_agrupadas = {
                "reconocimiento": [],
                "escaneo": [],
                "explotacion": [],
            }

            for item in hallazgos_lista:
                fase = item.get("fase", "sin_fase")
                fases_agrupadas.setdefault(fase, []).append({
                    "owasp_id": item.get("owasp_id", owasp_id),
                    "cwe": item.get("cwe", []),
                    "tactica_mitre": item.get("tactica_mitre", ""),
                    "tecnica_mitre": item.get("tecnica_mitre", ""),
                    "descripcion": item.get("descripcion", ""),
                    "evidencia": item.get("evidencia", {}),
                })
                total_hallazgos += 1

            estructura_vulnerabilidades[owasp_id] = {
                "nombre": info.get("nombre", ""),
                "total_modulo": len(hallazgos_lista),
                "fases": fases_agrupadas,
            }

        reporte = {
            "metadata": {
                "herramienta": "CLI Auditoria Ofensiva OWASP API Top 10 - Equipo 7",
                "uso_autorizado": "Laboratorio local White Hat (127.0.0.1 / localhost)",
                "fecha_ejecucion": self.timestamp_inicio.isoformat(timespec="seconds"),
                "objetivo": target,
                "fase_ejecutada": fase_solicitada,
                "modulos_ejecutados": list(resultados_por_modulo.keys()),
                "total_hallazgos": total_hallazgos,
            },
            "resultados": estructura_vulnerabilidades,
        }

        with open(self.ruta_json, "w", encoding="utf-8") as f:
            json.dump(reporte, f, indent=2, ensure_ascii=False)

        return self.ruta_json