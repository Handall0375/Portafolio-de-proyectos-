# Portafolio — Handall Gutiérrez Murillo

Sitio web de portafolio (una sola página) enfocado en **ciberseguridad y redes**.
Está listo para publicarse **gratis** en GitHub Pages.

## Archivos
- `index.html` — el sitio completo (HTML + CSS + JS en un solo archivo).
- `CV_Handall_Gutierrez_Murillo.pdf` — tu CV (lo abre el botón **résumé** / **Download CV**).
- `.gitignore` — para mantener fuera secretos y basura si luego subes el código de tus proyectos.

---

## 🚀 Cómo publicarlo en GitHub Pages (sin instalar nada)

1. Entra a **github.com** e inicia sesión (o crea una cuenta gratis).
2. Arriba a la derecha pulsa **+ → New repository**.
3. Ponle un nombre, por ejemplo **`portfolio`**. Márcalo como **Public** y crea el repositorio.
4. En la página del repo vacío pulsa **“uploading an existing file”** (o **Add file → Upload files**).
5. Arrastra **`index.html`**, **`CV_Handall_Gutierrez_Murillo.pdf`** y **`.gitignore`**. Pulsa **Commit changes**.
6. Ve a **Settings → Pages** (menú lateral).
7. En **Build and deployment → Source** elige **Deploy from a branch**.
8. En **Branch** selecciona **`main`** y carpeta **`/ (root)`**. Pulsa **Save**.
9. Espera 1–2 minutos y recarga: arriba aparecerá tu URL:
   **`https://Handall0375.github.io/Portafolio-de-proyectos-/`**

> 💡 **URL más limpia (opcional):** si en lugar de `Portafolio-de-proyectos-` nombras un repositorio
> exactamente **`Handall0375.github.io`**, tu sitio quedará en
> **`https://Handall0375.github.io`** (sin la parte final del nombre del repo).

---

## ✏️ Personalizar

✅ **Ya dejé tu usuario de GitHub (`Handall0375`) puesto en todos los enlaces**, así que
no tienes que reemplazar nada para que el sitio funcione.

- **Enlaces de proyectos:** los botones *“View code / View report”* y la tarjeta de **GitHub** apuntan a
  tu perfil. Si subes cada proyecto a su propio repositorio, cambia el `href` de cada botón por la URL de ese repo.
- **CV:** ya viene incluido. Si lo actualizas, reemplaza el archivo con el **mismo nombre**.
- **Textos / colores:** todo el contenido y los colores están en `index.html`. El color de acento
  se controla con la variable `--accent` (arriba del archivo).

---

## ⚠️ IMPORTANTE — antes de subir el CÓDIGO de tus proyectos

**Este sitio de portafolio NO contiene ninguna clave**, así que es seguro publicarlo.

Pero el **código de tus proyectos** sí tiene claves de API reales escritas directamente:
- `config.py` (Home SOC Lite) → clave de **VirusTotal**
- `intel.py` (IOC Detector 2.0) → claves de **VirusTotal** y **Shodan**

Si en algún momento subes ese código a un repositorio público, **primero**:

1. **Revoca / regenera** esas claves en virustotal.com y shodan.io. Ya estuvieron dentro del ZIP,
   así que conviene rotarlas por seguridad.
2. **Sácalas del código:** muévelas a variables de entorno o a un archivo `.env`
   (que ya está en el `.gitignore`). Ejemplo:

   ```python
   import os
   VT_API_KEY = os.environ.get("VT_API_KEY")
   SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY")
   ```

3. Nunca subas el `.env` al repositorio.

Manejar bien los secretos demuestra justo el tipo de buenas prácticas que un reclutador de
seguridad valora. 👌

---

## 🔗 En tu CV

✅ **Ya agregué la URL de tu portafolio en la sección _Skills_ de tu CV:**
`https://Handall0375.github.io/Portafolio-de-proyectos-/`

El enlace empezará a funcionar en cuanto GitHub Pages termine de publicar el sitio (1–2 minutos
después de subir los archivos y activar Pages).

---

_Hecho con tema oscuro tipo “consola de seguridad”. Tipografías: Familjen Grotesk, Hanken Grotesk y
JetBrains Mono (se cargan automáticamente desde Google Fonts)._
