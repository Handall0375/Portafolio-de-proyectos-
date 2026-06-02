import re

def extraer_iocs(texto):
    patron_ip = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    patron_url = r"https?://[^\s\"']+"
    patron_url = r"https?://[^\s\"']+"
    patron_hash_sha256 = r"\b[a-fA-F0-9]{64}\b"
    patron_dominio = r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"

    ips = re.findall(patron_ip, texto)
    urls = re.findall(patron_url, texto)
    hashes = re.findall(patron_hash_sha256, texto)
    dominios = re.findall(patron_dominio, texto)

    return {
        "ips": sorted(set(ips)),
        "urls": sorted(set(urls)),
        "hashes": sorted(set(hashes)),
        "dominios": sorted(set(dominios))
    }
