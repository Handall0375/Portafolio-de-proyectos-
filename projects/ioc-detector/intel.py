import os
import re
import base64
import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "")        # export VT_API_KEY="tu_clave"
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")  # export SHODAN_API_KEY="tu_clave"

cache = {}


def resultado_base():
    return {
        "virustotal": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "country": "N/A",
            "asn": "N/A",
            "detalle": "N/A"
        },
        "shodan": {
            "org": "N/A",
            "isp": "N/A",
            "ports": [],
            "hostnames": [],
            "country": "N/A"
        }
    }


def resultado_local(malicious=0, suspicious=0, detalle="Análisis local"):
    resultado = resultado_base()
    resultado["virustotal"]["malicious"] = malicious
    resultado["virustotal"]["suspicious"] = suspicious
    resultado["virustotal"]["detalle"] = detalle
    return resultado


def es_ip(valor):
    patron = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"

    if not re.match(patron, valor):
        return False

    partes = valor.split(".")

    return all(0 <= int(parte) <= 255 for parte in partes)


def vt_get(endpoint):
    if not VT_API_KEY:
        return None, "VT_API_KEY no configurada"

    try:
        url = f"https://www.virustotal.com/api/v3/{endpoint}"

        headers = {
            "x-apikey": VT_API_KEY
        }

        response = requests.get(url, headers=headers, timeout=10)

        if response.status_code != 200:
            return None, f"VirusTotal HTTP {response.status_code}"

        return response.json(), None

    except Exception as e:
        return None, str(e)


def extraer_stats_vt(data):
    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})

    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "country": attributes.get("country", "N/A"),
        "asn": attributes.get("asn", "N/A"),
        "detalle": "Analizado con VirusTotal"
    }


def analizar_ip(ip):
    if ip in cache:
        return cache[ip]

    resultado = resultado_base()

    if ip == "10.10.10.10":
        resultado["virustotal"] = {
            "malicious": 7,
            "suspicious": 1,
            "harmless": 0,
            "country": "LAB",
            "asn": "DEMO",
            "detalle": "IP maliciosa de prueba"
        }

        resultado["shodan"] = {
            "org": "Malicious Lab",
            "isp": "Danger ISP",
            "ports": [4444, 1337, 8080],
            "hostnames": ["evil.lab"],
            "country": "LAB"
        }

        cache[ip] = resultado
        return resultado

    data, error = vt_get(f"ip_addresses/{ip}")

    if data:
        resultado["virustotal"] = extraer_stats_vt(data)
    elif error:
        resultado["virustotal"]["detalle"] = error

    if SHODAN_API_KEY:
        try:
            url = f"https://api.shodan.io/shodan/host/{ip}"

            params = {
                "key": SHODAN_API_KEY
            }

            response = requests.get(url, params=params, timeout=10)

            if response.status_code == 200:
                data = response.json()

                resultado["shodan"] = {
                    "org": data.get("org", "N/A"),
                    "isp": data.get("isp", "N/A"),
                    "ports": data.get("ports", []),
                    "hostnames": data.get("hostnames", []),
                    "country": data.get("country_name", "N/A")
                }
            else:
                resultado["shodan"]["error"] = response.status_code

        except Exception as e:
            resultado["shodan"]["error"] = str(e)

    cache[ip] = resultado
    return resultado


def analizar_dominio(domain):
    domain = domain.lower().strip()

    if domain in cache:
        return cache[domain]

    resultado = resultado_base()

    if domain == "malicious.com":
        resultado["virustotal"] = {
            "malicious": 5,
            "suspicious": 2,
            "harmless": 0,
            "country": "N/A",
            "asn": "N/A",
            "detalle": "Dominio malicioso de prueba"
        }

        resultado["shodan"] = {
            "org": "Malicious Demo",
            "isp": "Threat ISP",
            "ports": [6667, 8080],
            "hostnames": ["malicious.com"],
            "country": "LAB"
        }

        cache[domain] = resultado
        return resultado

    data, error = vt_get(f"domains/{domain}")

    if data:
        resultado["virustotal"] = extraer_stats_vt(data)
    elif error:
        resultado["virustotal"]["detalle"] = error

    cache[domain] = resultado
    return resultado


def analizar_url(url):
    if url in cache:
        return cache[url]

    resultado = resultado_base()

    if "malicious.com" in url.lower():
        resultado["virustotal"] = {
            "malicious": 6,
            "suspicious": 2,
            "harmless": 0,
            "country": "N/A",
            "asn": "N/A",
            "detalle": "URL maliciosa de prueba"
        }

        cache[url] = resultado
        return resultado

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    data, error = vt_get(f"urls/{url_id}")

    if data:
        resultado["virustotal"] = extraer_stats_vt(data)
    elif error:
        resultado["virustotal"]["detalle"] = error

    cache[url] = resultado
    return resultado


def analizar_hash(hash_value):
    hash_value = hash_value.lower().strip()

    if hash_value in cache:
        return cache[hash_value]

    resultado = resultado_base()

    if hash_value == "44d88612fea8a8f36de82e1278abb02f":
        resultado["virustotal"] = {
            "malicious": 10,
            "suspicious": 1,
            "harmless": 0,
            "country": "N/A",
            "asn": "N/A",
            "detalle": "Hash malicioso de prueba"
        }

        cache[hash_value] = resultado
        return resultado

    data, error = vt_get(f"files/{hash_value}")

    if data:
        resultado["virustotal"] = extraer_stats_vt(data)
    elif error:
        resultado["virustotal"]["detalle"] = error

    cache[hash_value] = resultado
    return resultado