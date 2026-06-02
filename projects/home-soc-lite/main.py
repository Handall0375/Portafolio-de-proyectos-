import json
import sys

from utils.parser import extraer_iocs
from utils.detector import cargar_iocs, detectar_iocs
from utils.threat_intel import consultar_virustotal
from utils.yara_scanner import escanear_archivos_yara


RUTA_LOGS_DEFAULT = "data/logs.txt"
RUTA_IOCS = "data/iocs.txt"
RUTA_SAMPLES = "data/samples"
RUTA_REGLAS_YARA = "rules/basic_rules.json"

RUTA_OUTPUT_JSON = "output/report.json"
RUTA_OUTPUT_TXT = "output/report.txt"


def leer_archivo(ruta):
    with open(ruta, "r", encoding="utf-8", errors="ignore") as archivo:
        return archivo.read()


def guardar_json(datos, ruta):
    with open(ruta, "w", encoding="utf-8") as archivo:
        json.dump(datos, archivo, indent=4, ensure_ascii=False)


def guardar_txt(reporte, ruta):
    with open(ruta, "w", encoding="utf-8") as archivo:
        archivo.write("REPORTE FINAL - HOME SOC LITE\n")
        archivo.write("=" * 50 + "\n\n")

        archivo.write("ARCHIVO ANALIZADO\n")
        archivo.write("-" * 50 + "\n")
        archivo.write(f"{reporte['archivo_analizado']}\n\n")

        archivo.write("1. HALLAZGOS IOC\n")
        archivo.write("-" * 50 + "\n")
        for h in reporte["hallazgos_ioc"]:
            archivo.write(
                f"Tipo: {h['tipo']} | Valor: {h['valor']} | Clasificación: {h['clasificacion']}\n"
            )

        archivo.write("\n2. THREAT INTELLIGENCE\n")
        archivo.write("-" * 50 + "\n")
        for item in reporte["threat_intelligence"]:
            archivo.write(
                f"IP: {item.get('ip', 'N/A')} | "
                f"Malicious: {item.get('malicious', 'N/A')} | "
                f"Suspicious: {item.get('suspicious', 'N/A')} | "
                f"Riesgo: {item.get('riesgo', 'N/A')} | "
                f"Estado: {item.get('estado', 'N/A')}\n"
            )

        archivo.write("\n3. ESCANEO TIPO YARA\n")
        archivo.write("-" * 50 + "\n")
        for resultado in reporte["escaneo_yara"]:
            archivo.write(f"Archivo: {resultado['archivo']}\n")
            archivo.write(f"Estado: {resultado['estado']}\n")

            if resultado["coincidencias"]:
                for c in resultado["coincidencias"]:
                    archivo.write(f"  - Regla: {c['regla']}\n")
                    archivo.write(f"    Severidad: {c['severity']}\n")
                    archivo.write(f"    Descripción: {c['description']}\n")
                    archivo.write(f"    Keywords detectadas: {', '.join(c['keywords_detectadas'])}\n")
            else:
                archivo.write("  - No se detectaron coincidencias.\n")

            archivo.write("\n")


def main():
    if len(sys.argv) > 1:
        ruta_logs = sys.argv[1]
    else:
        ruta_logs = RUTA_LOGS_DEFAULT

    print(f"[+] Archivo analizado: {ruta_logs}")

    print("[+] Leyendo logs...")
    logs = leer_archivo(ruta_logs)

    print("[+] Extrayendo IOCs...")
    iocs_extraidos = extraer_iocs(logs)

    print("[+] Cargando lista IOC...")
    lista_iocs = cargar_iocs(RUTA_IOCS)

    print("[+] Detectando coincidencias IOC...")
    hallazgos = detectar_iocs(iocs_extraidos, lista_iocs)

    print("[+] Consultando VirusTotal...")
    enriquecidos = []

    for ip in iocs_extraidos["ips"]:
        resultado_vt = consultar_virustotal(ip)
        enriquecidos.append(resultado_vt)
        print(resultado_vt)

    print("[+] Ejecutando escaneo tipo YARA sobre data/samples...")
    resultados_yara = escanear_archivos_yara(RUTA_SAMPLES, RUTA_REGLAS_YARA)

    reporte_final = {
        "archivo_analizado": ruta_logs,
        "hallazgos_ioc": hallazgos,
        "threat_intelligence": enriquecidos,
        "escaneo_yara": resultados_yara
    }

    guardar_json(reporte_final, RUTA_OUTPUT_JSON)
    guardar_txt(reporte_final, RUTA_OUTPUT_TXT)

    print("\n[+] Reporte final generado correctamente.")
    print(f"[+] JSON generado en: {RUTA_OUTPUT_JSON}")
    print(f"[+] TXT generado en: {RUTA_OUTPUT_TXT}")


if __name__ == "__main__":
    main()