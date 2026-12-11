"""
Orquestador CLI - Herramienta de Auditoria Ofensiva (OWASP API Top 10)
Punto de entrada principal. Aplica el nucleo etico obligatorio antes
de invocar los modulos de vulnerabilidad y consolida evidencias.
"""

import argparse
from pathlib import Path
import sys

# Garantiza resolucion de imports ya sea ejecutado desde raiz o desde herramienta/
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import nucleo_etico
from motor_reportes import MotorReportes
from modulos.api8 import SecurityMisconfigurationModule
from modulos.api2 import BrokenAuthenticationModule
from modulos.api10 import UnsafeConsumptionModule


REGISTRO_MODULOS = {
    "api8": SecurityMisconfigurationModule,
    "api2": BrokenAuthenticationModule,
    "api10": UnsafeConsumptionModule,
}


def parsear_argumentos(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description=(
            "Herramienta CLI de Auditoria Ofensiva basada en OWASP API Security Top 10 "
            "(API8:2023, API2:2023, API10:2023) - Uso exclusivo White Hat."
        ),
    )
    parser.add_argument(
        "--target",
        required=True,
        help="URL o host:puerto del laboratorio autorizado (ej. http://127.0.0.1:5000).",
    )
    parser.add_argument(
        "--vuln",
        choices=["api8", "api2", "api10", "all"],
        default="all",
        help="Vulnerabilidad OWASP a auditar (por defecto: all).",
    )
    parser.add_argument(
        "--phase",
        choices=["recon", "scan", "exploit", "all"],
        default="all",
        help="Fase de auditoria a ejecutar en orden secuencial (por defecto: all).",
    )
    parser.add_argument(
        "--output",
        default="reportes",
        help="Directorio de salida para el reporte JSON y el log temporal (por defecto: reportes).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Muestra trazas detalladas de ejecucion en consola y en el archivo log.",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parsear_argumentos(argv)

    # 1. Puerta de entrada obligatoria: validacion whitelist + aceptacion de banner etico
    if not nucleo_etico.autorizar(args.target):
        return 1

    # 2. Inicializar motor de reportes y sistema de logging temporal
    motor = MotorReportes(output_dir=args.output, verbose=args.verbose)
    logger = motor.configurar_logging()

    seleccion = ["api8", "api2", "api10"] if args.vuln == "all" else [args.vuln]
    logger.info(
        "Iniciando auditoria | target=%s | vulns=%s | phase=%s",
        args.target,
        ",".join(seleccion),
        args.phase,
    )

    # 3. Ejecutar modulos solicitados respetando el contrato comun
    resultados_consolidados = {}
    for clave in seleccion:
        clase_modulo = REGISTRO_MODULOS[clave]
        modulo = clase_modulo(target=args.target, verbose=args.verbose)
        print(f"--- Ejecutando {modulo.owasp_id} ({modulo.owasp_name}) | Fase: {args.phase} ---")
        logger.info("Ejecutando modulo %s en fase %s", modulo.owasp_id, args.phase)

        hallazgos = modulo.run(args.phase)
        resultados_consolidados[modulo.owasp_id] = {
            "nombre": modulo.owasp_name,
            "hallazgos": hallazgos,
        }
        print()

    # 4. Generar reporte JSON estructurado y cerrar trazas
    ruta_json = motor.generar_reporte_json(
        target=args.target,
        fase_solicitada=args.phase,
        resultados_por_modulo=resultados_consolidados,
    )
    logger.info("Auditoria finalizada. Reporte JSON: %s | Log: %s", ruta_json, motor.ruta_log)

    print("============================================================")
    print(" AUDITORIA COMPLETADA - EVIDENCIAS GENERADAS")
    print("============================================================")
    print(f" Reporte JSON : {ruta_json}")
    print(f" Log temporal : {motor.ruta_log}")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())