# Proyecto-Ciber-Equipo07

Herramienta CLI de Auditoría Ofensiva para una superficie de ataque basada en **OWASP API Security Top 10** (`API8:2023`, `API2:2023`, `API10:2023`), desarrollada exclusivamente con la biblioteca estándar de Python 3.11+ para fines académicos bajo compromiso ético White Hat.

## Estructura del Repositorio

- `herramienta/`: Código fuente de la herramienta CLI (`cli.py`, `nucleo_etico.py`, `motor_reportes.py`, `base_module.py` y `modulos/`).
- `laboratorio/`: API REST vulnerable en Flask y servicio de terceros simulado desplegados mediante Docker Compose únicamente en `127.0.0.1`.
- `docs/`: Anteproyecto técnico del Equipo 7.

## Despliegue del Laboratorio

```bash
cd laboratorio
docker compose up -d --build
```
