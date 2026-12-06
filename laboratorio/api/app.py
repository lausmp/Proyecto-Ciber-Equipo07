"""
API REST vulnerable (laboratorio) - Equipo 7 - Ciberseguridad Ofensiva

Expone intencionalmente las vulnerabilidades seleccionadas:
- API8:2023 Security Misconfiguration
- API2:2023 Broken Authentication
- API10:2023 Unsafe Consumption of APIs

ADVERTENCIA: Este servicio es deliberadamente inseguro.
SOLO para el laboratorio local. No desplegar en producción
ni exponerlo fuera de 127.0.0.1.
"""

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request
import urllib.error

from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Datos "semilla" en memoria (suficiente para el laboratorio)
# ---------------------------------------------------------------------------
USERS = {
    "admin": {"password": "admin123", "role": "admin"},
    "usuario": {"password": "usuario123", "role": "user"},
}

LOGIN_ATTEMPTS = {}  # se registra pero NUNCA se usa para bloquear -> sin rate limit

ORDERS = {
    "1001": {"product": "Laptop", "total": 1200},
    "1002": {"product": "Mouse", "total": 25},
}

THIRDPARTY_URL = os.environ.get("THIRDPARTY_URL", "http://thirdparty:5001/pricing")

SECRET = "clave-super-secreta-del-laboratorio"  # firma de los JWT "normales"


# ---------------------------------------------------------------------------
# JWT mínimo implementado a mano con la librería estándar, para poder
# reproducir a propósito la vulnerabilidad "alg: none" (API2:2023)
# ---------------------------------------------------------------------------
def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def issue_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header).encode())
    payload_b64 = _b64url_encode(json.dumps(payload).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    signature = hmac.new(SECRET.encode(), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_jwt_vulnerable(token: str):
    """
    VULNERABLE A PROPÓSITO (API2:2023): si el header declara alg "none",
    se acepta el payload sin verificar ninguna firma.
    """
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None

    if header.get("alg", "").lower() == "none":
        return payload  # <-- sin verificar firma

    signing_input = f"{header_b64}.{payload_b64}".encode()
    expected_sig = hmac.new(SECRET.encode(), signing_input, hashlib.sha256).digest()
    if hmac.compare_digest(_b64url_encode(expected_sig), sig_b64):
        return payload
    return None


# ---------------------------------------------------------------------------
# API8:2023 - Security Misconfiguration
# ---------------------------------------------------------------------------
@app.route("/api/debug")
def debug_endpoint():
    # Vulnerabilidad: endpoint de depuración accesible sin ningún control.
    return jsonify({
        "env": dict(os.environ),
        "routes": [str(r) for r in app.url_map.iter_rules()],
        "flask_debug": app.debug,
    })


@app.route("/api/users")
def list_users():
    # Vulnerabilidad: CORS permisivo (Access-Control-Allow-Origin: *)
    resp = jsonify(list(USERS.keys()))
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.route("/api/orders/<order_id>")
def get_order(order_id):
    # Vulnerabilidad: mensaje de error verboso con traza interna.
    # Si order_id no existe o no es numérico, la excepción se deja "escapar"
    # (Flask en modo debug devuelve el traceback completo).
    order = ORDERS[order_id]
    return jsonify(order)


# ---------------------------------------------------------------------------
# API2:2023 - Broken Authentication
# ---------------------------------------------------------------------------
@app.route("/api/login", methods=["POST"])
def login():
    # Vulnerabilidad: no hay límite real de intentos fallidos.
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    LOGIN_ATTEMPTS[username] = LOGIN_ATTEMPTS.get(username, 0) + 1  # se cuenta, nunca bloquea

    user = USERS.get(username)
    if user and user["password"] == password:
        token = issue_jwt({"sub": username, "role": user["role"], "iat": int(time.time())})
        return jsonify({"token": token})

    return jsonify({"error": "credenciales invalidas"}), 401


@app.route("/api/admin")
def admin_resource():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "token requerido"}), 401

    token = auth_header.split(" ", 1)[1]
    payload = decode_jwt_vulnerable(token)

    if payload is None:
        return jsonify({"error": "token invalido"}), 401

    # Vulnerabilidad: se confía en el payload del token (incluso si vino
    # de un token con alg:none) sin re-validar el rol contra una fuente real.
    return jsonify({
        "message": f"bienvenido admin {payload.get('sub')}",
        "role": payload.get("role"),
    })


# ---------------------------------------------------------------------------
# API10:2023 - Unsafe Consumption of APIs
# ---------------------------------------------------------------------------
@app.route("/api/enrich")
def enrich():
    product_id = request.args.get("product_id", "1001")
    inject = request.args.get("inject", "")
    url = f"{THIRDPARTY_URL}?product_id={product_id}&inject={inject}"

    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            raw = resp.read()
    except urllib.error.URLError as exc:
        return jsonify({"error": str(exc)}), 502

    # Vulnerabilidad: se confía ciegamente en la respuesta del tercero,
    # sin validar esquema, sin sanitizar, sin límite de tamaño,
    # y se refleja tal cual al cliente que llamó a /api/enrich.
    return Response(raw, mimetype="application/json")


if __name__ == "__main__":
    # debug=True a propósito: forma parte de la mala configuración (API8)
    app.run(host="0.0.0.0", port=5000, debug=True)
