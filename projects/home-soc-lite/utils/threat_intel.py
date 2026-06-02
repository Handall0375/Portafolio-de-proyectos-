import requests
from config import VT_API_KEY


BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses/"


def consultar_virustotal(ip):

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(BASE_URL + ip, headers=headers)

        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"]["last_analysis_stats"]

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            score_total = malicious + suspicious

            if score_total == 0:
                riesgo = "LOW"

            elif score_total <= 5:
                riesgo = "MEDIUM"

            else:
                riesgo = "HIGH"

            return {
                "ip": ip,
                "malicious": malicious,
                "suspicious": suspicious,
                "riesgo": riesgo,
                "estado": "OK"
            }

        elif response.status_code == 401:
            return {
                "ip": ip,
                "estado": "ERROR 401 - API KEY INVÁLIDA"
            }

        elif response.status_code == 403:
            return {
                "ip": ip,
                "estado": "ERROR 403 - ACCESO DENEGADO"
            }

        elif response.status_code == 429:
            return {
                "ip": ip,
                "estado": "ERROR 429 - RATE LIMIT EXCEDIDO"
            }

        else:
            return {
                "ip": ip,
                "estado": f"ERROR HTTP {response.status_code}"
            }

    except Exception as e:
        return {
            "ip": ip,
            "estado": f"ERROR GENERAL: {str(e)}"
        }