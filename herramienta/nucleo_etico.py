"""
Nucleo etico: unica puerta de entrada de la herramienta.
Banner de aceptacion + validacion del objetivo contra la lista blanca.
Acepta el objetivo en cualquier formato: host, host:puerto o URL completa.
"""
from urllib.parse import urlparse


OBJETIVOS_PERMITIDOS = [
    "127.0.0.1",
    "localhost",
]

BANNER = """
============================================================
  HERRAMIENTA DE AUDITORIA OFENSIVA - USO ETICO Y AUTORIZADO
============================================================
 Uso exclusivo contra el laboratorio local del equipo, con
 fines academicos.
============================================================
"""

def _obtener_host(objetivo):
    """De 'http://127.0.0.1:5000/...', '127.0.0.1:5000' o '127.0.0.1' -> '127.0.0.1'."""
    texto = objetivo.strip()
    if "://" not in texto:
        texto = "http://" + texto   # para que urlparse reconozca el host
    host = urlparse(texto).hostname
    return host if host else objetivo

def validar_objetivo(objetivo):
    """True solo si el host del objetivo esta en la lista blanca."""
    return _obtener_host(objetivo) in OBJETIVOS_PERMITIDOS

def mostrar_banner():
    print(BANNER)
    return input('Escribe "ACEPTO" para continuar: ').strip() == "ACEPTO"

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
    objetivo = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:5000"
    autorizar(objetivo)