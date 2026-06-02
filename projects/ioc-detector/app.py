from flask import Flask, render_template, jsonify
from detector import alerts, analizar_entrada
import os
import threading


app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "logs.txt")


def leer_logs_desde_cmd():
    print("\n[CMD ACTIVO] Escribe un IOC o log y presiona ENTER para analizarlo en el dashboard.")
    print("[EJEMPLOS] 8.8.8.8 | malicious.com | https://malicious.com/login")
    print("[INFO] Escribe exit o salir para detener solo la lectura desde CMD.\n")

    while True:
        try:
            valor = input("IOC / LOG > ").strip()

            if valor.lower() in ["exit", "salir"]:
                print("[CMD] Lectura desde terminal detenida.")
                break

            if valor:
                print(f"[CMD ANALIZADO] {valor}")
                analizar_entrada(valor, fuente="CMD")

        except (EOFError, KeyboardInterrupt):
            print("\n[CMD] Lectura desde terminal finalizada.")
            break


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/alerts")
def get_alerts():
    return jsonify(alerts)


@app.route("/analyze-logs", methods=["POST"])
def analyze_logs():
    total_detectado = 0

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                valor = line.strip()

                if valor:
                    print(f"[LOG ANALIZADO] {valor}")
                    total_detectado += analizar_entrada(valor, fuente="logs.txt")

        return jsonify({
            "status": "ok",
            "nuevos_detectados": total_detectado,
            "total_dashboard": len(alerts)
        })

    except FileNotFoundError:
        return jsonify({
            "status": "error",
            "message": "No se encontró logs.txt"
        }), 404


@app.route("/clear", methods=["POST"])
def clear_alerts():
    alerts.clear()
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    hilo_cmd = threading.Thread(target=leer_logs_desde_cmd, daemon=True)
    hilo_cmd.start()

    app.run(debug=False, use_reloader=False, port=5000)