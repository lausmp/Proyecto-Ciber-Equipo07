"""
Contrato común que deben implementar todos los módulos de vulnerabilidad
de la herramienta (API8, API2, API10).

Cada módulo recibe un host:puerto YA VALIDADO por el núcleo ético
(whitelist aceptada + banner confirmado) y debe implementar tres fases,
siempre en el mismo orden: recon() -> scan() -> exploit().

Cada fase recibe el resultado de la fase anterior (o None si es la
primera) y devuelve un diccionario serializable a JSON. Esto garantiza
que el motor de reportes pueda consolidar los resultados de los tres
módulos con una misma forma, sin importar quién lo escribió.
"""

from abc import ABC, abstractmethod


class VulnerabilityModule(ABC):
    #: Identificador OWASP oficial, p. ej. "API8:2023"
    owasp_id: str = ""
    #: Nombre corto, p. ej. "Security Misconfiguration"
    owasp_name: str = ""

    def __init__(self, target: str, verbose: bool = False):
        # "target" llega como "host:puerto" (p. ej. "127.0.0.1:5000"),
        # ya validado contra la whitelist por el núcleo ético. Este
        # módulo NO vuelve a validar el target: confía en que quien lo
        # instancia (el orquestador) ya pasó esa puerta.
        self.target = target
        self.verbose = verbose

    @abstractmethod
    def recon(self) -> dict:
        """Fase de reconocimiento: enumerar la superficie, sin explotar nada."""
        raise NotImplementedError

    @abstractmethod
    def scan(self, recon_result: dict) -> dict:
        """Fase de escaneo: confirmar con más profundidad lo que recon() sospechó."""
        raise NotImplementedError

    @abstractmethod
    def exploit(self, scan_result: dict) -> dict:
        """Fase de explotación controlada: producir evidencia concreta del impacto."""
        raise NotImplementedError

    def run(self, phase: str) -> dict:
        """
        Punto de entrada que usará el orquestador de la CLI.
        phase: "recon" | "scan" | "exploit" | "all"
        """
        recon_result = self.recon()
        if phase == "recon":
            return recon_result

        scan_result = self.scan(recon_result)
        if phase == "scan":
            return scan_result

        exploit_result = self.exploit(scan_result)
        return exploit_result
