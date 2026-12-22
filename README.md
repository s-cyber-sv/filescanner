# File Scanner

## Qué es

Aplicación web local para cargar archivos y analizarlos con los motores de VirusTotal.
Los escanea de a uno, en orden de llegada, y muestra el resultado de cada uno.

## Requisitos

- Python 3.11 o superior, con el módulo `venv` (en Ubuntu o Debian: `sudo apt install python3-venv`)
- Node.js 22.12 o superior
- Git
- Una clave de API de VirusTotal, que se obtiene en https://www.virustotal.com/gui/my-apikey

## Instalación

Se hace una sola vez por PC. Los comandos son para WSL/Linux. En WSL, instalá Python y Node.js dentro de WSL: no mezcles con los de Windows.

Clonar el repo (reemplazá `URL_DEL_REPO` por la dirección real):

```bash
git clone URL_DEL_REPO filescanner
cd filescanner
```

Backend:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
nano .env
```

En `.env`, pegá tu clave después de `VT_API_KEY=`, sin espacios, y guardá. No compartas ese archivo ni lo subas al repo.

Frontend:

```bash
cd ../frontend
npm install
```

## Ejecución

Usá dos terminales, las dos paradas en la raíz del proyecto.

Terminal 1, backend:

```bash
cd backend
source .venv/bin/activate
python -m uvicorn app.main:app
```

Terminal 2, frontend:

```bash
cd frontend
npm run dev
```

| Servicio | Dirección |
| --- | --- |
| Aplicación (frontend) | http://localhost:5173 |
| Documentación de la API (backend) | http://localhost:8000/docs |

Cada uno se apaga con Ctrl+C. Si cambiás `.env`, reiniciá el backend: la clave se lee solo al arrancar. La fila vive en memoria, así que al reiniciar se pierde.

## Qué muestra cada archivo

En la lista:

| Dato | Significado | Ejemplo |
| --- | --- | --- |
| Nombre | Nombre original del archivo | `file.pdf` |
| Tamaño | Peso del archivo | 102 KB |
| Estado | Situación actual o resultado del escaneo | Malicioso |
| Posición en la fila | Lugar entre los que esperan; el 1 es el próximo | Posición 2 en la fila |
| Detecciones | Motores que lo marcaron como malicioso o sospechoso, sobre el total que dio un resultado | 3/70 |

En el detalle, que se abre con un clic en un archivo limpio, sospechoso o malicioso:

| Dato | Significado | Ejemplo |
| --- | --- | --- |
| Tipo de amenaza | Etiqueta que VirusTotal sugiere para la amenaza | trojan.generic/abc |
| Tipo real de archivo | Tipo que detectó VirusTotal, más allá de la extensión | Win32 EXE |
| Último análisis | Fecha del último análisis en VirusTotal, en hora local | 14 nov 2023, 7:13 p. m. |
| SHA-256 | Huella única del contenido, con botón para copiarla | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Detecciones | Motores que lo marcaron y nombre que le dio cada uno | Motor A · Trojan.Generic |
| Ver informe completo | Enlace al informe en VirusTotal | `https://www.virustotal.com/gui/file/{sha256}` |

Datos que pueden no aparecer:

- **Posición en la fila:** solo está mientras el archivo espera en el backend.
- **Detecciones de la lista:** solo están cuando el escaneo termina sin error.
- **Tipo de amenaza, tipo real y último análisis:** se ocultan si VirusTotal no los informa. Es normal que un archivo sin detecciones no tenga tipo de amenaza.
- **Tipo de amenaza y tipo real en archivos nuevos:** también faltan si falla la última petición a VirusTotal. El estado y las detecciones se conservan.
- **Lista de motores:** se oculta si VirusTotal no la informa. Si la informa y no hay detecciones, dice "Ningún motor lo detectó". Si un motor no le puso nombre a la detección, aparece solo el motor.

El SHA-256 y el enlace al informe están siempre en el detalle.

## Estados posibles

| Estado | Cuándo aparece | Regla exacta |
| --- | --- | --- |
| En espera | Todavía no empezó el escaneo | Está cargado sin enviar, o en la fila del backend |
| Escaneando | Es el archivo en curso; hay uno solo por vez | El backend está consultando a VirusTotal |
| Limpio | Terminó sin detecciones | 0 motores `malicious` y 0 `suspicious`, con al menos 1 motor con resultado |
| Sospechoso | Terminó solo con sospechas | 0 motores `malicious` y 1 o más `suspicious` |
| Malicioso | Terminó con detecciones | 1 o más motores `malicious`, sin importar cuántos `suspicious` haya |
| Error | No se pudo enviar o escanear | Cualquier falla sin resultado; el motivo se muestra en la fila |

En las detecciones, el primer número es `malicious + suspicious`. El segundo es `malicious + suspicious + undetected + harmless`: no cuenta los motores que fallaron o no soportan ese tipo de archivo. Si ese total es 0, el estado es Error.

Causas de Error:

- El archivo supera el tamaño máximo.
- Falta la clave en `.env` o VirusTotal la rechazó.
- Se alcanzó el límite de VirusTotal, después de 5 reintentos.
- El análisis no terminó dentro de los 10 minutos.
- No hubo conexión con el backend o con VirusTotal, o VirusTotal respondió con un error.
- El backend se reinició y perdió el escaneo.

Los números son de VirusTotal, pero la regla que los convierte en un estado es propia de este proyecto. Una sola detección alcanza para marcar Malicioso y puede ser un falso positivo. Que no haya detecciones no garantiza que el archivo sea seguro.

## Versión gratuita de la API

La clave gratuita de VirusTotal tiene estos límites:

| Qué | Cuánto |
|---|---|
| Peticiones | 4 por minuto, 500 por día, 15.500 por mes |
| Archivos que VirusTotal ya conoce | Hasta 500 por día (1 petición cada uno) |
| Archivos nuevos | Hasta 125 por día (4 peticiones o más cada uno) |
| Tamaño máximo | 650 MB por archivo |

Nota: no se permite el uso en empresas ni en productos comerciales, y los archivos subidos quedan al alcance de la comunidad de VirusTotal.
