import os

# La clave de API se lee desde una variable de entorno (nunca se escribe en el código).
# Antes de ejecutar:  export VT_API_KEY="tu_clave_de_virustotal"
# O crea un archivo .env basado en .env.example.
VT_API_KEY = os.environ.get("VT_API_KEY", "")
