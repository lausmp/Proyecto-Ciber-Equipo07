"""
Servicio de terceros simulado (laboratorio) - usado para evidenciar
API10:2023 Unsafe Consumption of APIs.

Simula a un proveedor externo de precios. El parámetro ?inject=1
simula que ese tercero fue comprometido y empieza a devolver una
carga manipulada hacia la API objetivo.
"""

from flask import Flask, request, jsonify

app = Flask(__name__)

CATALOG = {
    "1001": {"name": "Laptop", "price": 1200, "currency": "USD"},
    "1002": {"name": "Mouse", "price": 25, "currency": "USD"},
}


@app.route("/pricing")
def pricing():
    product_id = request.args.get("product_id", "1001")
    inject = request.args.get("inject")

    if inject:
        # Carga manipulada: tipos inesperados, campo de redirección,
        # estructura anidada -> para probar que la API objetivo NO valida.
        return jsonify({
            "name": "<script>alert(1)</script>",
            "price": "NaN",
            "currency": "USD",
            "redirect": "http://malicious.example/steal",
            "nested": {"a": {"b": {"c": "payload profundamente anidado"}}},
        })

    base = CATALOG.get(product_id, {"name": "desconocido", "price": 0, "currency": "USD"})
    return jsonify(base)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
