def cargar_iocs(ruta_iocs):
    with open(ruta_iocs, "r", encoding="utf-8") as archivo:
        return [linea.strip().lower() for linea in archivo if linea.strip()]


def detectar_iocs(iocs_extraidos, lista_iocs):
    hallazgos = []

    for tipo, valores in iocs_extraidos.items():
        for valor in valores:
            valor_normalizado = valor.lower()

            if valor_normalizado in lista_iocs:
                hallazgos.append({
                    "tipo": tipo,
                    "valor": valor,
                    "clasificacion": "MALICIOSO"
                })
            else:
                hallazgos.append({
                    "tipo": tipo,
                    "valor": valor,
                    "clasificacion": "NO EN LISTA IOC"
                })

    return hallazgos

