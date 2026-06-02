from flask import Flask, render_template, jsonify, request, send_file
import json
import os
import subprocess
import sys
from werkzeug.utils import secure_filename

app = Flask(__name__)

RUTA_REPORTE_JSON = "output/report.json"
RUTA_REPORTE_TXT = "output/report.txt"
UPLOAD_FOLDER = "data/uploads"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs("output", exist_ok=True)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/report")
def api_report():
    if not os.path.exists(RUTA_REPORTE_JSON):
        return jsonify({
            "error": "No existe output/report.json. Ejecuta primero el análisis."
        })

    with open(RUTA_REPORTE_JSON, "r", encoding="utf-8") as archivo:
        data = json.load(archivo)

    return jsonify(data)


@app.route("/api/run")
def api_run():
    try:
        limpiar_reportes()
        subprocess.run([sys.executable, "main.py"], check=True)

        return jsonify({
            "estado": "OK",
            "mensaje": "Análisis ejecutado correctamente usando data/logs.txt."
        })

    except subprocess.CalledProcessError as e:
        return jsonify({
            "estado": "ERROR",
            "mensaje": str(e)
        })


@app.route("/api/clear")
def api_clear():
    limpiar_reportes()

    return jsonify({
        "estado": "OK",
        "mensaje": "Dashboard y reportes limpiados correctamente."
    })


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if "file" not in request.files:
        return jsonify({
            "estado": "ERROR",
            "mensaje": "No se recibió ningún archivo."
        })

    archivo = request.files["file"]

    if archivo.filename == "":
        return jsonify({
            "estado": "ERROR",
            "mensaje": "No seleccionaste ningún archivo."
        })

    nombre_seguro = secure_filename(archivo.filename)
    ruta_subida = os.path.join(UPLOAD_FOLDER, nombre_seguro)

    archivo.save(ruta_subida)

    try:
        limpiar_reportes()

        subprocess.run(
            [sys.executable, "main.py", ruta_subida],
            check=True
        )

        return jsonify({
            "estado": "OK",
            "mensaje": f"Archivo '{nombre_seguro}' analizado correctamente. Solo se analizaron los datos de ese archivo."
        })

    except Exception as e:
        return jsonify({
            "estado": "ERROR",
            "mensaje": str(e)
        })


@app.route("/download/json")
def download_json():
    if not os.path.exists(RUTA_REPORTE_JSON):
        return jsonify({
            "error": "No existe report.json para descargar."
        })

    return send_file(
        RUTA_REPORTE_JSON,
        as_attachment=True,
        download_name="report.json"
    )


@app.route("/download/txt")
def download_txt():
    if not os.path.exists(RUTA_REPORTE_TXT):
        return jsonify({
            "error": "No existe report.txt para descargar."
        })

    return send_file(
        RUTA_REPORTE_TXT,
        as_attachment=True,
        download_name="report.txt"
    )


def limpiar_reportes():
    if os.path.exists(RUTA_REPORTE_JSON):
        os.remove(RUTA_REPORTE_JSON)

    if os.path.exists(RUTA_REPORTE_TXT):
        os.remove(RUTA_REPORTE_TXT)


if __name__ == "__main__":
    app.run(debug=True)