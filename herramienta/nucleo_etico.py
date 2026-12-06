"""
Núcleo ético: puerta de entrada de la herramienta.
"""
from urllib.parse import urlparse

# Lista blanca FIJA en el código. No se puede cambiar desde la CLI.
OBJETIVOS_PERMITIDOS = ["127.0.0.1", "localhost"]

BANNER = """
============================================================
  HERRAMIENTA DE AUDITORIA OFENSIVA - USO ETICO Y AUTORIZADO
============================================================

"""

def mostrar_banner():
    print(BANNER)
    respuesta = input('Escribe "ACEPTO" para continuar: ').strip()
    return respuesta == "ACEPTO"

def _obtener_host(objetivo):
    analizado = urlparse(objetivo)
    return analizado.hostname if analizado.hostname else objetivo

def validar_objetivo(objetivo):
    return _obtener_host(objetivo) in OBJETIVOS_PERMITIDOS

def autorizar(objetivo):
    if not validar_objetivo(objetivo):
        print(f"[ABORTADO] El objetivo '{objetivo}' no esta autorizado.")
        print(f"Solo se permiten: {', '.join(OBJETIVOS_PERMITIDOS)}")
        return False
    if not mostrar_banner():
        print("[ABORTADO] No se aceptaron los terminos de uso etico.")
        return False
    print("[OK] Objetivo autorizado y terminos aceptados.\n")
    return True

if __name__ == "__main__":
    import sys
    objetivo = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    autorizar(objetivo)