import re
from datetime import datetime
from urllib.parse import urlparse
from intel import (
    analizar_ip,
    analizar_dominio,
    analizar_url,
    analizar_hash,
    resultado_local,
    es_ip
)

alerts = []


def detectar_tipo_ioc(valor):
    valor = valor.strip()

    if re.fullmatch(r"[a-fA-F0-9]{32}", valor):
        return "HASH_MD5"

    if re.fullmatch(r"[a-fA-F0-9]{40}", valor):
        return "HASH_SHA1"

    if re.fullmatch(r"[a-fA-F0-9]{64}", valor):
        return "HASH_SHA256"

    if re.fullmatch(r"https?://[^\s]+", valor):
        return "URL"

    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", valor):
        return "EMAIL"

    if "appdata" in valor.lower():
        sospechosos = [
            "temp",
            "roaming",
            ".exe",
            ".bat",
            ".ps1",
            ".vbs",
            ".scr",
            "startup"
        ]

        if any(palabra in valor.lower() for palabra in sospechosos):
            return "APPDATA_RARO"

        return "APPDATA"

    if es_ip(valor):
        return "IP"

    if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", valor):
        return "DOMAIN"

    return "DESCONOCIDO"


def extraer_iocs_desde_texto(texto):
    """
    Permite analizar tanto IOCs directos como líneas completas de logs.
    Ejemplos válidos:
    - 8.8.8.8
    - ping 8.8.8.8
    - Respuesta desde 8.8.8.8: bytes=32 tiempo=20ms TTL=117
    - malicious.com
    - https://malicious.com/login
    - C:\\Users\\User\\AppData\\Roaming\\evil.exe
    """
    texto = texto.strip()

    if not texto:
        return []

    iocs = []

    patrones = [
        r"https?://[^\s]+",
        r"\b[a-fA-F0-9]{64}\b",
        r"\b[a-fA-F0-9]{40}\b",
        r"\b[a-fA-F0-9]{32}\b",
        r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b",
        r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
    ]

    for patron in patrones:
        for match in re.findall(patron, texto):
            valor = match.strip().strip(".,;:()[]{}<>\"'")

            if es_ip(valor):
                iocs.append(valor)
            elif detectar_tipo_ioc(valor) != "DESCONOCIDO":
                iocs.append(valor)

    if "appdata" in texto.lower():
        iocs.append(texto)

    if not iocs:
        iocs.append(texto)

    resultado = []
    vistos = set()

    for ioc in iocs:
        clave = ioc.lower()
        if clave not in vistos:
            resultado.append(ioc)
            vistos.add(clave)

    return resultado


def agregar_alerta(tipo, valor, intel, fuente="MANUAL"):
    alert = {
        "type": tipo,
        "value": valor,
        "time": datetime.now().strftime("%H:%M:%S"),
        "source": fuente,
        "intel": intel
    }

    alerts.append(alert)
    print(f"[ANALIZADO] {fuente} | {tipo}: {valor}")


def analizar_ioc(valor, fuente="MANUAL"):
    valor = valor.strip()

    if not valor:
        return

    tipo = detectar_tipo_ioc(valor)

    if tipo == "IP":
        intel = analizar_ip(valor)

    elif tipo == "DOMAIN":
        intel = analizar_dominio(valor)

    elif tipo == "URL":
        intel = analizar_url(valor)

    elif tipo.startswith("HASH"):
        intel = analizar_hash(valor)

    elif tipo == "EMAIL":
        intel = resultado_local(
            malicious=0,
            suspicious=1,
            detalle="Correo detectado. Revisar si está asociado a phishing, spam o campañas sospechosas."
        )

    elif tipo == "APPDATA_RARO":
        intel = resultado_local(
            malicious=1,
            suspicious=1,
            detalle="Ruta AppData sospechosa. Malware suele ocultarse en AppData, Roaming, Temp o Startup."
        )

    elif tipo == "APPDATA":
        intel = resultado_local(
            malicious=0,
            suspicious=1,
            detalle="Ruta AppData detectada. Requiere revisión manual."
        )

    else:
        intel = resultado_local(
            malicious=0,
            suspicious=0,
            detalle="Formato no reconocido. Requiere análisis manual."
        )

    agregar_alerta(tipo, valor, intel, fuente)


def analizar_entrada(texto, fuente="CMD"):
    iocs = extraer_iocs_desde_texto(texto)

    for ioc in iocs:
        analizar_ioc(ioc, fuente=fuente)

    return len(iocs)


def detect_ip(valor):
    analizar_ioc(valor)
