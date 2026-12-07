# flytrap — una trampa SSH que engaña, registra y suena

**flytrap** es un honeypot SSH: una trampa. Se hace pasar por un servidor de producción Ubuntu vulnerable, se expone a internet y registra **en tiempo real** a los bots y atacantes reales que intentan entrar. Un dashboard muestra los ataques en un mapa del mundo, convierte cada evento en música y explica con IA lo que hizo cada atacante.

> Proyecto **100 % defensivo y educativo**. Nada de lo que escribe el atacante se ejecuta de verdad, nada se descarga y nunca se contraataca.

---

## ¿Por qué es innovador?

| | Honeypot tradicional | **flytrap** |
|---|---|---|
| **Engaño** | Respuestas prefabricadas; los atacantes listos lo detectan. | Un LLM **inventa en tiempo real** salidas creíbles para comandos desconocidos, coherentes con lo que el atacante ya hizo en su sesión. |
| **Análisis** | Logs crudos que alguien tiene que leer. | Al cerrar cada sesión, la IA escribe un **resumen en español** y clasifica si fue **bot o humano**, su intención y un riesgo 1–5. |
| **Visualización** | Tablas. | **Mapa en vivo** con arcos animados y **sonificación**: cada país es una nota y cada tipo de evento un instrumento. |
| **Comunidad** | — | Publica una **lista negra** de IPs atacantes (`/api/blocklist.txt`) que otros servidores pueden consumir. |

### Realismo (inspirado en Cowrie, el honeypot SSH más usado)

- **SSH idéntico a OpenSSH 8.9 de Ubuntu**: mismos algoritmos y llaves (RSA/ECDSA/ed25519), anuncia `publickey,password`, tarda ~2 s en rechazar una contraseña, corta tras 6 intentos y jamás acepta contraseñas vacías ni las "de prueba" (`HoneyPot`, cadenas aleatorias) que usan los bots para detectar trampas.
- **Telnet en el puerto 23** con el login de Ubuntu: ahí llegan las botnets de IoT (Mirai y familia).
- **Terminal como bash real**: prompt y `ls` con colores y columnas, autocompletado con **Tab**, programas interactivos que piden contraseña sin mostrarla (`passwd`, `su`, `adduser`), `sudo -i`, `apt-get install` (lo que instalan queda "instalado"), `ping`/`ssh`/`nc` salientes que nunca conectan, `gcc`, `tar`, `systemctl status`, versiones (`python3 -V`, `nginx -v`…), "Command 'nmap' not found, but can be installed with…".
- **Coherencia**: `$SSH_CLIENT`, `w`, `who` y `last` muestran la IP del atacante; "Last login" muestra el login anterior; lo que un atacante deja en el disco sigue ahí si regresa desde la misma IP en 24 h; `/proc/uptime`, `/sys/class/dmi` (Azure "Virtual Machine") y el agente de Azure son consistentes con la VM real.
- **Cebos**: cartera de Bitcoin con frase semilla, llaves de Binance, `wallet.dat`, llave SSH y credenciales de AWS — todo falso y único por instalación.

Además: detecta trucos clásicos (como `/bin/busybox ECCHI` de Mirai, que delata a los honeypots mal hechos), tiene **honeytokens** (credenciales falsas únicas por instalación en `/opt/app/.env`) y controla el gasto de IA con presupuesto diario, límite por sesión y caché.

---

## Arquitectura

```mermaid
flowchart LR
    A["Atacantes / bots<br/>(internet)"] -- "SSH :22" --> S
    subgraph VM["VM Ubuntu en Azure (B1s)"]
      subgraph C["Contenedor Docker · usuario no-root · FS de solo lectura"]
        S["Servidor SSH falso<br/>asyncssh"] --> SH["Shell falsa<br/>FS simulado + comandos locales"]
        SH -- "comando desconocido" --> L["Cliente LLM<br/>caché + presupuesto"]
        S --> SE["Sesión<br/>(cola ordenada de eventos)"]
        SE --> G["Geolocalización<br/>GeoLite2 / ip-api"]
        SE --> DB[("SQLite WAL<br/>/data")]
        SE --> BUS["Bus pub/sub<br/>en memoria"]
        SE -- "al cerrar" --> AN["Analizador<br/>reglas + resumen IA"]
        AN --> L
        BUS --> W["FastAPI<br/>REST + WebSocket"]
        DB --> W
      end
    end
    L -. "HTTPS" .-> P["Anthropic / OpenAI-compatible"]
    W -- "HTTP :80" --> D["Dashboard<br/>mapa · feed · sonido · replay · QR"]
```

Un solo proceso Python (asyncio) corre el SSH falso (puerto interno 2222) y la API/dashboard (puerto interno 8000) en el **mismo event loop**.

```
app/
  main.py          arranca SSH + uvicorn en el mismo loop
  config.py        todo configurable por variables de entorno
  db.py            esquema SQLite y consultas del dashboard
  bus.py           pub/sub en memoria para los WebSockets
  session.py       estado de cada conexión; worker que ordena eventos y espera la geolocalización
  ssh_server.py    asyncssh: política de login, shell interactiva (PTY) y exec
  fake_fs.py       sistema de archivos falso + honeytokens
  fake_shell.py    shell falsa: parser tipo bash, ~60 comandos locales, fallback a LLM
  llm.py           cliente Anthropic / OpenAI-compatible con caché LRU y presupuesto
  analyzer.py      bot vs humano, intención, riesgo y resumen IA
  geo.py           geolocalización con caché y límite de tasa
  web.py           endpoints REST, WebSocket y archivos estáticos
static/            dashboard (HTML/CSS/JS puro, sin build)
static/commands.js diccionario fijo que explica qué busca el atacante con cada comando (sin IA)
scripts/simulate_attacks.py   simulador de ataques (pruebas y respaldo en la demo)
deploy/            scripts de Azure
tests/             pruebas rápidas
```

### API

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/api/config` | Coordenadas y etiqueta del servidor |
| GET | `/api/stats` | Totales, top 10 (contraseñas, usuarios, países, comandos) y últimas 20 sesiones con resumen IA |
| GET | `/api/sessions/{id}` | Sesión completa con eventos (para el replay) |
| GET | `/api/blocklist.txt` | IPs vistas en los últimos 30 días, una por línea |
| WS | `/ws` | Últimos 100 eventos (`historical: true`) y luego streaming en vivo |

---

## Correr en local

### Opción A — Docker (igual que en producción)

```bash
cp .env.example .env
# en .env: SSH_PUBLIC_PORT=2222, WEB_PUBLIC_PORT=8000, DEMO_MODE=true, DEMO_TOKEN=demo
docker compose up -d --build     # levantar
docker compose logs -f           # ver logs
docker compose down              # apagar
```

### Opción B — Python directo (más rápido para desarrollar)

```bash
pip install -r requirements.txt
DEMO_MODE=true python -m app.main          # PowerShell: $env:DEMO_MODE="true"; python -m app.main
```

Luego:

- Dashboard: <http://localhost:8000>
- Conéctate como atacante: `ssh root@localhost -p 2222` (contraseña `123456`, o cualquiera al 3.er intento)
- Simula una oleada de ataques de varios países:

```bash
python scripts/simulate_attacks.py                         # una oleada
python scripts/simulate_attacks.py --loop --interval 20    # continuo (modo presentación)
```

Pruebas:

```bash
python -m tests.test_shell   # shell falsa sin red
python -m tests.test_llm     # camino de IA con un proveedor simulado (no gasta crédito)
python -m tests.test_ssh     # integración: requiere el servidor corriendo en :2222
```

> **Windows Defender** puede marcar archivos que contienen textos típicos de malware (por ejemplo los comandos de minería que usa el simulador). Son sólo cadenas de texto; si algún archivo desaparece, revisa la cuarentena o excluye la carpeta del proyecto.

---

## Despliegue en Azure (paso a paso)

1. **Instala az CLI** e inicia sesión: `az login`.
2. **Crea la VM** (Ubuntu 22.04, B1s, IP estática, NSG con 22 / 22222 / 80):
   ```bash
   bash deploy/azure-setup.sh
   ```
   Azure for Students sólo permite algunas regiones (consúltalas con `az policy assignment list`); el script usa `northcentralus`. Si sale `SkuNotAvailable`, cambia `VM_SIZE` (por ejemplo a `Standard_B1s` o `Standard_B1ms`).
3. **Copia el proyecto** a la VM (todavía por el puerto 22 real), sin la carpeta `data/` local:
   ```bash
   tar --exclude=./data --exclude=./.env -czf /tmp/hp.tgz . && scp /tmp/hp.tgz azureuser@IP:~
   ssh azureuser@IP 'mkdir -p flytrap && tar -xzf hp.tgz -C flytrap'
   ```
   (o `git clone` de tu repo).
4. **Prepara la VM** — mueve tu SSH real a 22222, instala Docker y levanta todo:
   ```bash
   ssh azureuser@IP
   cd ~/flytrap && sudo bash deploy/vm-setup.sh
   ```
5. Desde ahora, **tu SSH real** es `ssh -p 22222 azureuser@IP` y el **dashboard** está en la ruta secreta `http://IP/<DASHBOARD_TOKEN>/` (el script te la imprime). La IP sola muestra una página genérica de nginx, para que ni los atacantes ni buscadores como Shodan descubran la trampa.

> ⚠️ **Antes de reiniciar el SSH, confirma que el NSG ya permite el puerto 22222**, o perderás acceso a la VM. `azure-setup.sh` ya crea esa regla y `vm-setup.sh` te lo pregunta antes de tocar nada. Además valida la configuración con `sshd -t`, maneja `ssh.socket` (Ubuntu 22.10+) y comprueba que el SSH real escucha en 22222 antes de seguir. Tu sesión actual no se corta al reiniciar el servicio: si algo falla, no la cierres.

Comandos útiles en la VM:

```bash
docker compose logs -f            # ver logs
docker compose restart            # reiniciar
nano .env && docker compose up -d # cambiar configuración (p. ej. poner la API key)
```

---

## Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `SSH_PUBLIC_PORT` / `WEB_PUBLIC_PORT` | `22` / `80` | Puertos publicados por docker compose (usa 2222/8000 en local) |
| `SSH_VERSION` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` | Banner (se envía como `SSH-2.0-…`) |
| `FAKE_HOSTNAME` | `srv-prod-01` | Hostname de la máquina falsa |
| `ACCEPT_AFTER` | `3` | Acepta cualquier contraseña al N-ésimo intento (las débiles entran al primero) |
| `MAX_SESSIONS` | `50` | Conexiones simultáneas máximas |
| `IDLE_TIMEOUT` | `300` | Segundos de inactividad antes de cerrar la shell |
| `LOGIN_TIMEOUT` | `60` | Segundos para autenticarse |
| `SERVER_LAT` / `SERVER_LON` | `29.42` / `-98.49` | Posición del servidor en el mapa |
| `SERVER_LABEL` | `Azure · South Central US` | Etiqueta del servidor |
| `PUBLIC_URL` | vacío | URL del QR (por defecto, la URL con la que abres el dashboard) |
| `LLM_PROVIDER` | `none` | `anthropic`, `openai` (cualquier endpoint compatible) o `none` |
| `LLM_API_KEY` | vacío | API key del proveedor |
| `LLM_MODEL` | `claude-haiku-5-5` / `gpt-4o-mini` | Modelo (el más barato por defecto) |
| `LLM_BASE_URL` | oficial | Endpoint alternativo (Groq, OpenRouter, Ollama, Azure OpenAI) |
| `LLM_MAX_CALLS_PER_SESSION` | `20` | Máximo de llamadas a la IA por sesión |
| `LLM_DAILY_BUDGET` | `500` | Máximo de llamadas por día (se reinicia a medianoche) |
| `LLM_MAX_TOKENS` | `400` | Tokens máximos por respuesta |
| `LLM_TIMEOUT` | `8` | Segundos antes de usar el fallback estático |
| `LLM_CACHE_SIZE` | `2000` | Entradas en la caché LRU (comando, cwd, usuario) |
| `DEMO_MODE` | `false` | Permite que el simulador falsee país/IP de origen |
| `DEMO_TOKEN` | `demo` | Secreto que el simulador debe enviar (`--token`) |
| `TELNET_ENABLED` / `TELNET_PUBLIC_PORT` | `true` / `23` | Honeypot Telnet (en local usa 2323) |
| `DASHBOARD_TOKEN` | vacío | Ruta secreta del dashboard (`/token/`). Vacío = en la raíz, sólo para desarrollo |
| `IGNORE_IPS` | vacío | IPs o rangos (coma) que nunca se guardan ni se muestran: tu casa, tu escuela. La shell les responde igual |
| `DATA_DIR` | `./data` (`/data` en Docker) | Base de datos, llaves de host y honeytokens |
| `LOG_LEVEL` | `INFO` | Nivel de logs |

Si colocas `GeoLite2-City.mmdb` (cuenta gratuita en MaxMind) dentro de `data/`, la geolocalización es local e ilimitada; si no, se usa `ip-api.com` (gratis para uso no comercial, 45 consultas/min, con caché).

---

## IA: API key y modo sin IA

**Anthropic (recomendado):** crea una key en <https://console.anthropic.com> y en `.env`:

```env
LLM_PROVIDER=anthropic
LLM_API_KEY=sk-ant-...
```

**Alternativa gratuita compatible con OpenAI — Groq:** crea una key en <https://console.groq.com>:

```env
LLM_PROVIDER=openai
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_API_KEY=gsk_...
LLM_MODEL=llama-3.1-8b-instant
```

También funciona con OpenRouter, con **Ollama** local (`LLM_BASE_URL=http://host.docker.internal:11434/v1`, sin key) o con **Azure OpenAI** (pon la URL completa del deployment, con `?api-version=…`, en `LLM_BASE_URL`; se envía la key como `api-key`).

**Sin IA (`LLM_PROVIDER=none`) todo sigue funcionando:** la shell resuelve localmente ~60 comandos (incluidos pipelines con `grep`, `awk`, `wc`, `head`, `cut`…), los desconocidos responden `command not found` (o vacío para utilidades conocidas como `ps`), y los resúmenes se generan con reglas.

**Control de costos de IA:** límite por sesión, presupuesto diario, `max_tokens` bajo, timeout de 8 s y caché LRU (los bots repiten los mismos scripts miles de veces; casi todo sale de la caché). El dashboard muestra cuántas llamadas van en el día.

---

## Respaldos (para no perder los datos antes de la presentación)

- La base vive en `~/flytrap/data/flytrap.db` en el disco de la VM: sobrevive a reinicios, a `docker compose up --build` y a apagar la VM con `deallocate`.
- **Automático:** cada 6 h se guarda una copia en `~/flytrap/data/backups/` (se conservan las últimas 28 = 7 días). Configurable con `BACKUP_HOURS` y `BACKUP_KEEP`.
- **A tu PC:** `.\scripts\bajar-respaldo.ps1` descarga una copia al momento a la carpeta `respaldos/`.
- Para restaurar: `docker compose down`, copia el respaldo encima de `data/flytrap.db` (borra `flytrap.db-wal` y `-shm`) y `docker compose up -d`.
- Ojo: los datos del panel de visitantes se borran solos a las 48 h (`VISITORS_TTL_HOURS`); los ataques no se borran nunca.

## Control de costos de Azure

La B1s cuesta poco, pero corre 24/7. Apágala cuando no la uses (el disco se cobra, el cómputo no):

```bash
az vm deallocate -g rg-honeypot-ia -n vm-honeypot   # apagar (deja de cobrar cómputo)
az vm start      -g rg-honeypot-ia -n vm-honeypot   # encender
az group delete  -n rg-honeypot-ia                  # borrar todo al terminar el semestre
```

Tip: déjala encendida **uno o dos días antes** de la presentación para tener datos reales acumulados; los bots llegan en minutos.

---

## Ética y seguridad

1. **Nunca se ejecuta** nada de lo que escribe el atacante: la shell es una simulación sobre un sistema de archivos en memoria.
2. **Nunca se descarga** nada: `wget`/`curl`/`tftp` sólo registran la URL y crean un archivo falso.
3. **Nunca se contraataca** ni se escanean las IPs atacantes.
4. **XSS:** todo dato del atacante se trata como hostil; el dashboard usa siempre `textContent`, nunca `innerHTML` con datos de eventos.
5. **Contenedor endurecido:** usuario no-root, filesystem de solo lectura salvo `/data`, `cap_drop: ALL`, `no-new-privileges`, límites de memoria/CPU/PIDs.
6. El honeypot vive en **su propia VM**, sin nada importante en ella.
7. Sin port-forwarding, SFTP, SCP ni agent/X11 forwarding: el honeypot no puede usarse como proxy.
8. Las credenciales del `.env` falso son **honeytokens** generados al azar por instalación: no dan acceso a nada real.
9. Las sesiones del simulador se marcan como **demo** y **no** entran a la lista negra.
10. Las IPs son datos personales en algunas legislaciones: úsalas sólo con fines defensivos/educativos y no publiques datos más allá de la lista negra.

---

## Guion de demo (5 minutos)

| Tiempo | Qué hacer | Qué decir |
|---|---|---|
| **0:00 – 0:45** | Dashboard en el proyector. Muestra el **QR** («Abrir en el celular») para que tus compañeros lo abran. | «Esto es un servidor real en Azure que finge ser vulnerable. Desde que lo encendí, X IPs de Y países han intentado entrar.» |
| **0:45 – 1:30** | Clic en **Activar sonido**. Señala el mapa y el feed. | «Cada arco es un ataque llegando. Cada país es una nota; un acceso suena como acorde y una descarga de malware como alarma.» |
| **1:30 – 2:30** | Paneles de **contraseñas** y **países**. | «Estas son las contraseñas que los bots prueban de verdad. Si usas alguna, cámbiala hoy.» |
| **2:30 – 3:45** | Abre una sesión con riesgo alto y usa el **replay** (3×). | «La IA resumió esto en una frase: era un bot de minería que descargó un binario e intentó borrar el historial. Y fíjense: la terminal le respondió con salidas inventadas por la IA, así que nunca supo que era una trampa.» |
| **3:45 – 4:30** | Un compañero (o tú) se conecta en vivo: `ssh root@IP` → `ls`, `cat notes.txt`, `cat /opt/app/.env`, algún comando raro. | «Le doy credenciales falsas pero creíbles: honeytokens. Lo vemos aparecer en el mapa al instante.» |
| **4:30 – 5:00** | Abre `/api/blocklist.txt`. | «Todo esto se convierte en una lista negra pública que cualquier servidor puede usar para protegerse.» |

**Ataque de demostración en vivo** (recomendado para la exposición): proyecta la terminal y el dashboard lado a lado y corre

```powershell
python scripts/ataque_demo.py --pais RU
```

El script narra cada fase (reconocimiento → fuerza bruta → entra con `123456` → explora → cae en el cebo de Bitcoin → intenta instalar un minero → borra huellas) mientras el dashboard lo muestra en vivo con una línea desde el país elegido (`--pais CN`, `BR`, `US`…). Usa `--rapido` para ensayar. Requiere `DEMO_MODE=true` en la VM y el token en `scripts/.demo_token`; la sesión queda marcada como **demo**, funciona aunque tu IP esté en `IGNORE_IPS` y no entra a la lista negra.

**Plan B:** si en ese momento no llegan ataques reales, ejecuta el simulador contra la VM (con `DEMO_MODE=true` y tu `DEMO_TOKEN`):

```bash
# desde la VM
docker compose exec flytrap python scripts/simulate_attacks.py --host 127.0.0.1 --port 2222 --token TU_TOKEN --loop
# o desde tu laptop
python scripts/simulate_attacks.py --host IP --port 22 --token TU_TOKEN --loop
```

Las sesiones simuladas llevan la etiqueta **demo** en el dashboard para ser honestos con la audiencia.
