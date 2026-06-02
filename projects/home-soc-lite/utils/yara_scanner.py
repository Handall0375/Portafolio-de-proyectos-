import os
import json


def cargar_reglas(ruta_reglas):
    with open(ruta_reglas, "r", encoding="utf-8") as archivo:
        return json.load(archivo)


def leer_archivo_seguro(ruta_archivo):
    try:
        with open(ruta_archivo, "r", encoding="utf-8", errors="ignore") as archivo:
            return archivo.read()
    except Exception:
        return ""


def escanear_archivos_yara(ruta_samples, ruta_reglas):
    resultados = []

    try:
        reglas = cargar_reglas(ruta_reglas)
    except Exception as e:
        return [{
            "archivo": "N/A",
            "coincidencias": [],
            "estado": f"ERROR AL CARGAR REGLAS: {str(e)}"
        }]

    for nombre_archivo in os.listdir(ruta_samples):
        ruta_archivo = os.path.join(ruta_samples, nombre_archivo)

        if os.path.isfile(ruta_archivo):
            contenido = leer_archivo_seguro(ruta_archivo).lower()
            coincidencias = []

            for nombre_regla, datos_regla in reglas.items():
                keywords_detectadas = []

                for keyword in datos_regla["keywords"]:
                    if keyword.lower() in contenido:
                        keywords_detectadas.append(keyword)

                if keywords_detectadas:
                    coincidencias.append({
                        "regla": nombre_regla,
                        "severity": datos_regla["severity"],
                        "description": datos_regla["description"],
                        "keywords_detectadas": keywords_detectadas
                    })

            resultados.append({
                "archivo": nombre_archivo,
                "coincidencias": coincidencias,
                "estado": "MATCH" if coincidencias else "SIN COINCIDENCIAS"
            })

    return resultados