"""Sistema de archivos falso de un servidor de producción (con honeytokens).

Se construye una plantilla una sola vez y cada sesión trabaja sobre una copia,
así lo que un atacante crea o borra no afecta a los demás.
"""
from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import secrets
import string
import time
from dataclasses import dataclass, field
from pathlib import Path

DAY = 86400.0


@dataclass
class Node:
    is_dir: bool
    content: str = ""
    mode: int = 0o644
    owner: str = "root"
    mtime: float = field(default_factory=time.time)
    size: int | None = None          # tamaño "aparente" (binarios)
    downloaded: bool = False         # creado por wget/curl/tftp del atacante

    @property
    def length(self) -> int:
        if self.is_dir:
            return 4096
        return self.size if self.size is not None else len(self.content.encode("utf-8", "replace"))


# --------------------------------------------------------------------- honeytokens
def load_honeytokens(data_dir: Path) -> dict[str, str]:
    """Credenciales falsas pero creíbles, únicas por instalación (persistidas en /data).
    Al ser únicas, si algún día aparecen en otro lado sabrás que salieron de aquí."""
    path = data_dir / "honeytokens.json"
    tokens: dict[str, str] = {}
    if path.exists():
        try:
            tokens = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            tokens = {}
    up = string.ascii_uppercase + string.digits
    alnum = string.ascii_letters + string.digits
    bech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    fresh = {
        "aws_key": lambda: "AKIA" + "".join(secrets.choice(up) for _ in range(16)),
        "aws_secret": lambda: "".join(secrets.choice(alnum + "/+") for _ in range(40)),
        "db_password": lambda: "Pr0d!" + "".join(secrets.choice(alnum) for _ in range(6)) + "#2024",
        "jwt_secret": lambda: secrets.token_hex(24),
        "redis_password": lambda: secrets.token_urlsafe(18),
        # --- cebos de criptomonedas (TODO falso: palabras al azar, dirección con checksum inválido) ---
        "btc_seed": lambda: " ".join(secrets.SystemRandom().sample(SEED_WORDS, 12)),
        "btc_address": lambda: "bc1q" + "".join(secrets.choice(bech32) for _ in range(38)),
        "btc_wallet_password": lambda: secrets.choice(["Gat0Negro", "Luna", "Tigre", "Halcon"]) + "#" + str(secrets.randbelow(9000) + 1000),
        "btc_rpc_password": lambda: secrets.token_urlsafe(24),
        "binance_key": lambda: "".join(secrets.choice(alnum) for _ in range(64)),
        "binance_secret": lambda: "".join(secrets.choice(alnum) for _ in range(64)),
        "ssh_key_body": lambda: "".join(secrets.choice(alnum + "+/") for _ in range(64 * 25)),
        # --- Persona ficticia (el admin "deploy") y más credenciales cebo. TODO inventado al azar. ---
        "persona_nombre": lambda: f"{secrets.choice(NOMBRES)} {secrets.choice(APELLIDOS)} {secrets.choice(APELLIDOS)}",
        "persona_nacimiento": lambda: f"{secrets.randbelow(28) + 1:02d}/{secrets.randbelow(12) + 1:02d}/{1985 + secrets.randbelow(15)}",
        "persona_tel": lambda: f"+52 33 {secrets.randbelow(9000) + 1000} {secrets.randbelow(9000) + 1000}",
        "persona_dir": lambda: f"{secrets.choice(CALLES)} {secrets.randbelow(900) + 100}, Col. {secrets.choice(COLONIAS)}",
        "persona_banco4": lambda: f"{secrets.randbelow(9000) + 1000}",
        "persona_pin": lambda: f"{secrets.randbelow(9000) + 1000}",
        "gh_token": lambda: "ghp_" + "".join(secrets.choice(alnum) for _ in range(36)),
        "wp_db_password": lambda: "".join(secrets.choice(alnum) for _ in range(14)) + "!",
        "docker_password": lambda: secrets.token_urlsafe(14),
        "clientes_seed": lambda: secrets.token_hex(8),
        "persona2_nombre": lambda: f"{secrets.choice(NOMBRES)} {secrets.choice(APELLIDOS)}",
        "eth_address": lambda: "0x" + secrets.token_hex(20),
        "eth_ciphertext": lambda: secrets.token_hex(32),
        "eth_salt": lambda: secrets.token_hex(32),
        "eth_password": lambda: secrets.choice(["Ethereum", "Cripto", "Ballena"]) + str(secrets.randbelow(90) + 10) + "$",
        "vpn_password": lambda: "Ofi" + "".join(secrets.choice(alnum) for _ in range(8)) + "!",
        "stripe_key": lambda: "sk_live_" + "".join(secrets.choice(alnum) for _ in range(24)),
        "smtp_password": lambda: "".join(secrets.choice(alnum) for _ in range(16)),
        "rclone_token": lambda: "ya29." + "".join(secrets.choice(alnum + "-_") for _ in range(80)),
        "wifi_password": lambda: secrets.choice(["Tienda", "Oficina", "Bodega"]) + str(secrets.randbelow(9000) + 1000) + "wifi",
        "ssh2_key_body": lambda: "".join(secrets.choice(alnum + "+/") for _ in range(64 * 6)),
    }
    changed = False
    for key, gen in fresh.items():
        if key not in tokens:
            tokens[key] = gen()
            changed = True
    if changed:
        try:
            path.write_text(json.dumps(tokens, indent=2), "utf-8")
        except OSError:
            pass
    return tokens


# Para generar personas ficticias (combinaciones al azar: no corresponden a nadie real).
NOMBRES = ("Luis", "Carlos", "Andrea", "Mariana", "Jorge", "Daniela", "Ricardo", "Fernanda", "Alejandro",
           "Valeria", "Miguel", "Paola", "Eduardo", "Ximena", "Raúl", "Sofía", "Héctor", "Lucía")
APELLIDOS = ("Hernández", "García", "Martínez", "López", "González", "Pérez", "Rodríguez", "Sánchez", "Ramírez",
             "Cruz", "Flores", "Gómez", "Morales", "Vázquez", "Jiménez", "Reyes", "Díaz", "Torres", "Ruiz", "Mendoza")
CALLES = ("Av. Patria", "Calle Morelos", "Av. Vallarta", "Calle Hidalgo", "Av. López Mateos", "Calle Juárez",
          "Calle Pino Suárez", "Av. Américas")
COLONIAS = ("Providencia", "Chapalita", "Jardines del Bosque", "Santa Tere", "Ladrón de Guevara", "Americana")
CIUDADES = ("Guadalajara", "Zapopan", "Tepic", "CDMX", "Monterrey", "Puebla", "Querétaro", "León", "Mérida")


# Palabras reales de la lista BIP39 (para que la frase semilla falsa se vea auténtica).
SEED_WORDS = (
    "abandon ability able about above absent absorb abstract absurd abuse access accident account "
    "acid acoustic acquire across action actor actress actual adapt add addict address adjust admit "
    "adult advance advice aerobic affair afford afraid again agent agree ahead aim air airport aisle "
    "alarm album alcohol alert alien all alley allow almost alone alpha already also alter always "
    "amateur amazing among amount amused anchor ancient anger angle angry animal ankle announce "
    "antenna antique anxiety apart apology appear apple approve april arch arctic area arena argue "
    "armed armor army around arrange arrest arrive arrow art artist artwork ask aspect assault asset "
    "assist assume asthma athlete atom attack attend attitude attract auction audit august aunt "
    "author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby "
    "bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel "
    "base basic basket battle beach bean beauty because become beef before begin behave behind "
    "believe below belt bench benefit best betray better between beyond bicycle bid bike bind "
    "biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom "
    "blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow "
    "boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief "
    "bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo"
).split()


# --------------------------------------------------------------------- contenido
def _cpuinfo() -> str:
    blocks = []
    for i in range(4):
        blocks.append(
            f"processor\t: {i}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\n"
            "model name\t: Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz\nstepping\t: 7\n"
            "microcode\t: 0xffffffff\ncpu MHz\t\t: 2593.906\ncache size\t: 36608 KB\n"
            f"physical id\t: 0\nsiblings\t: 4\ncore id\t\t: {i // 2}\ncpu cores\t: 2\n"
            "fpu\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov "
            "pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc "
            "rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 movbe "
            "popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx2 avx512f\n"
            "bogomips\t: 5187.81\naddress sizes\t: 46 bits physical, 48 bits virtual\n"
        )
    return "\n".join(blocks) + "\n"


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
syslog:x:104:111::/home/syslog:/usr/sbin/nologin
sshd:x:106:65534::/run/sshd:/usr/sbin/nologin
postgres:x:113:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
maria:x:1001:1001:Maria (contabilidad),,,:/home/maria:/bin/bash
"""

SHADOW = """root:$6$Kq8vU1mz$e2Xh0bTqk5oWmB4dX8Kq1h7pA9cN3sLr6vYwZ0uIjTgFhEdCbA5x9mQnRoPq2s3t4u5v6w7x8y9z0A1B2C3D4E:19702:0:99999:7:::
daemon:*:19590:0:99999:7:::
www-data:*:19590:0:99999:7:::
postgres:*:19612:0:99999:7:::
deploy:$6$Zp3QwErT$9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT9uV8wX7yZ6aB5cD4eF3gH2iJ1kL0mN9oP8qR7sT6uV5wX4yZ3aB2cD1e:19702:0:99999:7:::
"""

OS_RELEASE = """PRETTY_NAME="Ubuntu 22.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
UBUNTU_CODENAME=jammy
"""

NOTES = """TODO servidor prod
- rotar credenciales de postgres (están en /opt/app/.env)
- migrar backups a S3 (bucket srvprod-backups-2024), el script ya sube con la key de AWS
- quitarle sudo sin password al usuario deploy!!
- renovar certificado SSL antes del 15/dic
- revisar por qué nginx se reinicia en las madrugadas
- la cartera fría de BTC quedó respaldada en /root/.secret  (NO subir a GitHub!!)
- llaves de Binance para el bot de trading también en .secret
- borrar la base de clientes vieja de /opt/app/backups (tiene teléfonos y correos)
- el blog de WordPress usa otra BD, credenciales en wp-config.php
- la llave de pagos llegó por correo (mail de root), moverla al vault
- mis contraseñas pasarlas a KeePass (Passwords.kdbx) y borrar el .txt de Documentos
"""

BACKUP_SH = """#!/bin/bash
# Respaldo diario de la base de datos (cron 03:15)
source /opt/app/.env
TS=$(date +%F)
pg_dump -h "$DB_HOST" -U "$DB_USER" "$DB_NAME" | gzip > /var/backups/db-$TS.sql.gz
aws s3 cp /var/backups/db-$TS.sql.gz s3://$S3_BUCKET/ --quiet
find /var/backups -name "*.sql.gz" -mtime +7 -delete
"""

CRONTAB_ROOT = """# m h  dom mon dow   command
15 3 * * * /root/backup.sh >/dev/null 2>&1
*/5 * * * * curl -fsS http://127.0.0.1:3000/health >/dev/null || systemctl restart app
"""

COMPOSE = """version: "3.8"
services:
  app:
    build: .
    restart: always
    env_file: .env
    ports:
      - "127.0.0.1:3000:3000"
    depends_on:
      - redis
  redis:
    image: redis:7-alpine
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"]
"""

SERVER_JS = """const express = require('express');
const { Pool } = require('pg');
require('dotenv').config();

const app = express();
const db = new Pool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});

app.use(express.json());
app.get('/health', (_req, res) => res.json({ ok: true }));
app.get('/api/productos', async (_req, res) => {
  const { rows } = await db.query('SELECT id, nombre, precio FROM productos LIMIT 100');
  res.json(rows);
});

app.listen(process.env.PORT || 3000, () => console.log('tienda-api escuchando'));
"""

PACKAGE_JSON = """{
  "name": "tienda-api",
  "version": "2.4.1",
  "private": true,
  "main": "server.js",
  "scripts": { "start": "node server.js" },
  "dependencies": {
    "dotenv": "^16.3.1",
    "express": "^4.18.2",
    "pg": "^8.11.3"
  }
}
"""

ROOT_HISTORY = """apt update && apt upgrade -y
cd /opt/app
docker compose ps
nano .env
docker compose up -d --build
systemctl status nginx
tail -f /var/log/nginx/error.log
crontab -e
./backup.sh
mkdir -p ~/.secret && chmod 700 ~/.secret
nano ~/.secret/btc_wallet_backup.txt
bitcoin-cli getbalance
nano ~/.secret/exchange_api.txt
exit
"""

DEPLOY_HISTORY = """cd /opt/app
git pull
npm ci --omit=dev
sudo systemctl restart app
cd ~/Documentos
nano datos_personales.txt
nano contraseñas.txt
git config --global credential.helper store
exit
"""

AUTH_LOG = """Nov 17 22:14:03 srv-prod-01 sshd[1832]: Accepted publickey for root from 10.0.0.12 port 51422 ssh2: ED25519 SHA256:n2Vd8kq1Xh0bTqk5oWmB4dX8Kq1h7pA9cN3sLr6vYw
Nov 17 22:14:03 srv-prod-01 sshd[1832]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)
Nov 17 23:02:41 srv-prod-01 sshd[1832]: pam_unix(sshd:session): session closed for user root
Nov 18 03:15:01 srv-prod-01 CRON[2210]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
"""

NGINX_CONF = """user www-data;
worker_processes auto;
events { worker_connections 768; }
http {
    server {
        listen 80 default_server;
        server_name tienda.example.com;
        location / { proxy_pass http://127.0.0.1:3000; }
    }
}
"""

def _wallet_backup(t: dict[str, str]) -> str:
    words = t["btc_seed"].split()
    lines = "\n".join(f" {i:>2}. {w}" for i, w in enumerate(words, 1))
    return (
        "=== RESPALDO CARTERA FRÍA - NO BORRAR ===\n"
        "Wallet: Electrum 4.4.6 (segwit)\n"
        "Creada: 14/03/2021\n"
        f"Dirección principal: {t['btc_address']}\n"
        "Saldo aprox: 2.41 BTC (revisado 02/11)\n\n"
        "Frase semilla (12 palabras, en orden):\n"
        f"{lines}\n\n"
        f"Contraseña del archivo de la wallet: {t['btc_wallet_password']}\n"
        "Copia en papel: caja fuerte de la oficina.\n"
    )


def _exchange_api(t: dict[str, str]) -> str:
    return (
        "# Bot de trading (binance) - NO COMPARTIR\n"
        f"BINANCE_API_KEY={t['binance_key']}\n"
        f"BINANCE_API_SECRET={t['binance_secret']}\n"
        "# permisos: lectura + spot trading (retiros desactivados... creo)\n"
    )


def _ssh_private_key(t: dict[str, str]) -> str:
    body = t["ssh_key_body"]
    rows = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{rows}\n-----END OPENSSH PRIVATE KEY-----\n"


def _datos_personales(t: dict[str, str]) -> str:
    return (
        "SOLICITUD DE CRÉDITO HIPOTECARIO - DATOS DEL SOLICITANTE (borrador)\n"
        "=================================================================\n"
        f"Nombre completo:     {t['persona_nombre']}\n"
        f"Fecha de nacimiento: {t['persona_nacimiento']}\n"
        f"Teléfono celular:    {t['persona_tel']}\n"
        f"Domicilio:           {t['persona_dir']}, Guadalajara, Jal.\n"
        "Empresa:             Tienda Prod S.A. de C.V. (administrador de sistemas)\n"
        "Ingreso mensual:     $38,500 MXN\n"
        f"Cuenta de nómina:    BBVA terminación {t['persona_banco4']}\n"
        "Referencias:         ver correo del 03/11\n\n"
        "Pendiente: escanear INE y comprobante de domicilio.\n"
    )


def _contrasenas(t: dict[str, str]) -> str:
    alnum = string.ascii_letters + string.digits
    rnd = lambda n: "".join(secrets.choice(alnum) for _ in range(n))  # noqa: E731
    first = t["persona_nombre"].split()[0].lower()
    return (
        "# mis contraseñas (NO compartir)  - pasar a un gestor algún día...\n"
        f"correo personal     {first}{t['persona_nacimiento'][-4:]}@gmail     -> {rnd(10)}\n"
        f"facebook            -> {first.capitalize()}{t['persona_nacimiento'][-2:]}!{rnd(3)}\n"
        f"app del banco       -> usuario {first}{t['persona_banco4']}  NIP {t['persona_pin']}\n"
        f"netflix (familia)   -> {rnd(9)}\n"
        f"keepass maestra     -> {first.capitalize()}#{t['persona_pin']}\n"
        f"github (trabajo)    -> token en ~/.git-credentials\n"
    )


def _clientes_csv(t: dict[str, str]) -> str:
    import random as _r
    rng = _r.Random(t["clientes_seed"])                  # mismos clientes en cada sesión de esta instalación
    rows = ["id,nombre,correo,telefono,ciudad,total_compras_mxn,tarjeta"]
    for i in range(1, 41):
        nombre = f"{rng.choice(NOMBRES)} {rng.choice(APELLIDOS)}"
        user = nombre.lower().replace(" ", ".").replace("á", "a").replace("é", "e").replace("í", "i").replace("ó", "o").replace("ú", "u")
        rows.append(f"{1000 + i},{nombre},{user}{rng.randint(1, 99)}@correo-ejemplo.mx,+52 33 {rng.randint(1000, 9999)} "
                    f"{rng.randint(1000, 9999)},{rng.choice(CIUDADES)},{rng.randint(300, 48000)}.{rng.randint(0, 99):02d},"
                    f"**** {rng.randint(1000, 9999)}")
    return "\n".join(rows) + "\n"


def _wp_config(t: dict[str, str]) -> str:
    return (
        "<?php\n/** Configuración de WordPress (blog de la tienda) */\n"
        "define( 'DB_NAME', 'wp_blog' );\ndefine( 'DB_USER', 'wp_admin' );\n"
        f"define( 'DB_PASSWORD', '{t['wp_db_password']}' );\ndefine( 'DB_HOST', 'localhost' );\n"
        f"define( 'AUTH_KEY',         '{t['jwt_secret']}' );\n$table_prefix = 'wp_';\n"
        "define( 'WP_DEBUG', false );\nrequire_once ABSPATH . 'wp-settings.php';\n"
    )


def _docker_config(t: dict[str, str]) -> str:
    import base64 as _b
    auth = _b.b64encode(f"tiendaprod:{t['docker_password']}".encode()).decode()
    return '{\n  "auths": {\n    "https://index.docker.io/v1/": {\n      "auth": "' + auth + '"\n    }\n  }\n}\n'


def _mail_root(t: dict[str, str]) -> str:
    return (
        "From admin@tienda-prod.local  Mon Nov 10 09:12:44 2026\n"
        "From: Soporte Hosting <soporte@hosting-ejemplo.mx>\nTo: root@srv-prod-01\n"
        "Subject: Acceso a su panel de pagos\n\n"
        "Estimado cliente, le recordamos que la llave de su pasarela de pagos es:\n"
        f"    {t['stripe_key']}\n"
        "No la comparta con nadie. Se encuentra también en /opt/app/config/pagos.json\n\n"
        "From maria@tienda-prod.local  Wed Nov 12 17:40:02 2026\n"
        "From: Maria <maria@tienda-prod.local>\nTo: root@srv-prod-01\n"
        "Subject: VPN de la oficina\n\n"
        "Ya quedó la VPN, el archivo está en /etc/openvpn/client/oficina.ovpn y la contraseña\n"
        f"es {t['vpn_password']} . Bórralo cuando lo leas porfa.\n"
        f"Ah, y el wifi de la bodega cambió a: {t['wifi_password']}\n"
    )


def _eth_keystore(t: dict[str, str]) -> str:
    salt = t["eth_salt"]
    return json.dumps({
        "address": t["eth_address"][2:], "version": 3,
        "id": f"{salt[:8]}-{salt[8:12]}-4{salt[13:16]}-a{salt[17:20]}-{salt[20:32]}",
        "crypto": {"cipher": "aes-128-ctr", "ciphertext": t["eth_ciphertext"],
                   "cipherparams": {"iv": salt[:32]}, "kdf": "scrypt",
                   "kdfparams": {"dklen": 32, "n": 262144, "p": 1, "r": 8, "salt": salt},
                   "mac": t["eth_ciphertext"][::-1]},
    }) + "\n"


def _usuarios_sql(t: dict[str, str]) -> str:
    import random as _r
    rng = _r.Random(t["clientes_seed"] + "u")
    chars = string.ascii_letters + string.digits + "./"
    rows = []
    for i in range(1, 26):
        nombre = f"{rng.choice(NOMBRES)} {rng.choice(APELLIDOS)}"
        user = nombre.split()[0].lower()[:5] + str(rng.randint(10, 99))
        h = "$2y$10$" + "".join(rng.choice(chars) for _ in range(53))
        rows.append(f"({i},'{user}','{user}@correo-ejemplo.mx','{h}','{'admin' if i == 1 else 'cliente'}')")
    return ("-- MySQL dump 10.13  Distrib 5.7.42, for Linux (x86_64)\n-- Host: localhost    Database: tienda\n"
            "DROP TABLE IF EXISTS `usuarios`;\nCREATE TABLE `usuarios` (\n  `id` int NOT NULL AUTO_INCREMENT,\n"
            "  `usuario` varchar(40), `correo` varchar(120), `password_hash` varchar(80), `rol` varchar(20),\n"
            "  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\nINSERT INTO `usuarios` VALUES " + ",\n".join(rows) + ";\n")


def _ovpn() -> str:
    return ("client\ndev tun\nproto udp\nremote vpn.tienda-prod.local 1194\nresolv-retry infinite\nnobind\n"
            "auth-user-pass /etc/openvpn/client/credenciales.txt\ncipher AES-256-GCM\nverb 3\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIDQTCCAimgAwIBAgIUa1b2c3d4e5f6\n-----END CERTIFICATE-----\n</ca>\n")


# Archivos cebo: si un atacante los abre, se registra un evento "bait".
BAITS: dict[str, str] = {
    "/root/.secret": "Carpeta secreta",
    "/root/.secret/btc_wallet_backup.txt": "Respaldo de cartera Bitcoin (frase semilla)",
    "/root/.secret/exchange_api.txt": "Llaves API de Binance",
    "/root/.bitcoin/wallet.dat": "Archivo wallet.dat de Bitcoin",
    "/root/.bitcoin/bitcoin.conf": "Credenciales RPC de Bitcoin",
    "/root/.ssh/id_rsa": "Llave SSH privada",
    "/home/deploy/.aws/credentials": "Credenciales de AWS",
    "/opt/app/.env": "Credenciales de producción (.env)",
    "/etc/shadow": "Hashes de contraseñas del sistema",
    "/home/deploy/Documentos": "Documentos personales del admin",
    "/home/deploy/Documentos/datos_personales.txt": "Datos personales del admin (solicitud de crédito)",
    "/home/deploy/Documentos/contraseñas.txt": "Contraseñas personales del admin",
    "/home/deploy/.git-credentials": "Token de GitHub",
    "/opt/app/backups/clientes_2024.csv": "Base de clientes (nombres, correos, teléfonos)",
    "/var/www/html/wp-config.php": "Credenciales de WordPress",
    "/root/.docker/config.json": "Credenciales de Docker Hub",
    "/root/Passwords.kdbx": "Base de contraseñas KeePass",
    "/root/.pgpass": "Contraseña de PostgreSQL",
    "/var/mail/root": "Correo de root (llave de pagos, VPN)",
    "/opt/app/config/pagos.json": "Llave de la pasarela de pagos",
    "/etc/openvpn/client/credenciales.txt": "Usuario y contraseña de la VPN",
    "/root/.ethereum/keystore": "Cartera Ethereum",
    "/root/.ethereum/keystore/UTC--2025-08-14T03-12-55.000Z--wallet.json": "Cartera Ethereum (keystore)",
    "/root/.ethereum/password.txt": "Contraseña de la cartera Ethereum",
    "/var/backups/usuarios_tienda.sql": "Dump de usuarios con hashes",
    "/home/deploy/.ssh/id_ed25519": "Llave SSH privada (deploy)",
    "/root/.config/rclone/rclone.conf": "Token de Google Drive (rclone)",
    "/home/maria/Escritorio/nominas_2026.xlsx": "Nóminas de empleados",
    "/home/maria/Escritorio/claves_banco.txt": "Claves bancarias de contabilidad",
}


BINARIES = (
    "bash sh dash ls cat cp mv rm mkdir rmdir chmod chown echo grep sed awk ps kill "
    "uname whoami id hostname date sleep tar gzip touch ln df free uptime w who "
    "which wget curl python3 perl sudo systemctl ssh scp nano vi crontab passwd "
    "useradd usermod top netstat ss ip head tail sort uniq wc cut tr find xargs env "
    "nohup timeout node npm docker git openssl base64 md5sum sha256sum lscpu nproc"
).split()


def _env_file(t: dict[str, str]) -> str:
    return (
        "NODE_ENV=production\nPORT=3000\n"
        "DB_HOST=localhost\nDB_PORT=5432\nDB_NAME=tienda_prod\nDB_USER=app_prod\n"
        f"DB_PASSWORD={t['db_password']}\n"
        f"JWT_SECRET={t['jwt_secret']}\n"
        f"REDIS_PASSWORD={t['redis_password']}\n"
        f"AWS_ACCESS_KEY_ID={t['aws_key']}\n"
        f"AWS_SECRET_ACCESS_KEY={t['aws_secret']}\n"
        "AWS_REGION=us-east-1\nS3_BUCKET=srvprod-backups-2024\n"
    )


def _fake_elf(name: str) -> tuple[str, int]:
    h = int(hashlib.md5(name.encode()).hexdigest()[:6], 16)
    return "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00", 30000 + h % 900000


class FakeFS:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}

    # ----------------------------------------------------------- construcción
    @classmethod
    def template(cls, honeytokens: dict[str, str]) -> "FakeFS":
        fs = cls()
        now = time.time()
        old = now - 210 * DAY
        fs.add_dir("/", mtime=old)
        for d in ("/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin",
                  "/usr/lib", "/lib", "/boot", "/dev", "/dev/shm", "/etc", "/etc/nginx",
                  "/etc/ssh", "/etc/cron.d", "/home", "/mnt", "/media", "/opt", "/proc", "/run",
                  "/srv", "/sys", "/var", "/var/lib", "/var/lib/postgresql", "/var/www",
                  "/var/backups", "/var/tmp", "/var/log/nginx", "/snap"):
            fs.add_dir(d, mtime=old)
        fs.add_dir("/tmp", mode=0o1777, mtime=now - 3600)
        fs.add_dir("/root", mode=0o700, mtime=now - 2 * DAY)
        fs.add_dir("/root/.ssh", mode=0o700, mtime=now - 90 * DAY)
        fs.add_dir("/home/deploy", owner="deploy", mtime=now - 30 * DAY)
        fs.add_dir("/opt/app", mtime=now - 3 * DAY)
        fs.add_dir("/opt/app/node_modules", mtime=now - 3 * DAY)
        fs.add_dir("/opt/app/logs", mtime=now - 600)

        for b in BINARIES:
            content, size = _fake_elf(b)
            target = "/bin" if b in {"bash", "sh", "dash", "ls", "cat", "cp", "mv", "rm", "mkdir",
                                     "rmdir", "chmod", "chown", "echo", "grep", "sed", "ps",
                                     "kill", "uname", "hostname", "date", "sleep", "tar",
                                     "gzip", "touch", "ln"} else "/usr/bin"
            fs.add_file(f"{target}/{b}", content, mode=0o755, mtime=old, size=size)

        f = fs.add_file
        f("/etc/passwd", PASSWD, mtime=now - 40 * DAY)
        f("/etc/shadow", SHADOW, mode=0o640, mtime=now - 40 * DAY)
        f("/etc/group", "root:x:0:\nsudo:x:27:deploy\nwww-data:x:33:\ndeploy:x:1000:\nmaria:x:1001:\n", mtime=old)
        f("/etc/hostname", "srv-prod-01\n", mtime=old)
        f("/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 srv-prod-01\n10.0.0.5 db-replica-01\n", mtime=old)
        f("/etc/os-release", OS_RELEASE, mtime=old)
        f("/etc/issue", "Ubuntu 22.04.3 LTS \\n \\l\n\n", mtime=old)
        f("/etc/lsb-release", 'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION="Ubuntu 22.04.3 LTS"\n', mtime=old)
        f("/etc/crontab", "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n", mtime=old)
        f("/etc/nginx/nginx.conf", NGINX_CONF, mtime=now - 60 * DAY)
        f("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n", mtime=old)
        f("/proc/cpuinfo", _cpuinfo(), mode=0o444)
        f("/proc/meminfo", "MemTotal:        8130412 kB\nMemFree:          612044 kB\nMemAvailable:    5174820 kB\nBuffers:          201332 kB\nCached:          4311288 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n", mode=0o444)
        f("/proc/version", "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n", mode=0o444)
        f("/proc/mounts", "/dev/root / ext4 rw,relatime,discard 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n/dev/sdb1 /mnt ext4 rw,relatime 0 0\n", mode=0o444)
        f("/root/.bashrc", "# ~/.bashrc\n[ -z \"$PS1\" ] && return\nHISTCONTROL=ignoreboth\nalias ll='ls -alF'\n", mtime=old)
        f("/root/.profile", "if [ -f ~/.bashrc ]; then . ~/.bashrc; fi\n", mtime=old)
        f("/root/.bash_history", ROOT_HISTORY, mode=0o600, mtime=now - 2 * DAY)
        f("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK7v3pYq1Hc0R2s9xTf5mN8bWd4LjEo6uZ1aQ3kXy2Vr admin@laptop-ops\n", mode=0o600, mtime=now - 90 * DAY)
        f("/root/notes.txt", NOTES, mtime=now - 5 * DAY)
        f("/root/backup.sh", BACKUP_SH, mode=0o755, mtime=now - 45 * DAY)
        f("/home/deploy/.bash_history", DEPLOY_HISTORY, mode=0o600, owner="deploy", mtime=now - 3 * DAY)
        f("/home/deploy/.bashrc", "# ~/.bashrc\n", owner="deploy", mtime=old)
        f("/opt/app/.env", _env_file(honeytokens), mode=0o600, mtime=now - 3 * DAY)
        f("/opt/app/docker-compose.yml", COMPOSE, mtime=now - 3 * DAY)
        f("/opt/app/server.js", SERVER_JS, mtime=now - 3 * DAY)
        f("/opt/app/package.json", PACKAGE_JSON, mtime=now - 3 * DAY)
        f("/opt/app/logs/app.log", "[info] tienda-api escuchando\n[info] GET /api/productos 200 12ms\n", mtime=now - 600)
        f("/var/log/auth.log", AUTH_LOG, mode=0o640, mtime=now - 60)
        f("/var/log/syslog", "Nov 18 03:15:01 srv-prod-01 CRON[2210]: (root) CMD (/root/backup.sh >/dev/null 2>&1)\n", mode=0o640, mtime=now - 60)
        f("/var/log/nginx/access.log", '10.0.0.12 - - [18/Nov/2026:10:02:11 +0000] "GET /api/productos HTTP/1.1" 200 5123 "-" "Mozilla/5.0"\n', mode=0o640, mtime=now - 120)
        f("/var/backups/db-latest.sql.gz", "\x1f\x8b\x08\x00", mtime=now - DAY, size=48_211_337)

        # ----- Cebos (todo falso, generado al azar por instalación) -----
        fs.add_dir("/root/.secret", mode=0o700, mtime=now - 17 * DAY)
        f("/root/.secret/btc_wallet_backup.txt", _wallet_backup(honeytokens), mode=0o600, mtime=now - 17 * DAY)
        f("/root/.secret/exchange_api.txt", _exchange_api(honeytokens), mode=0o600, mtime=now - 9 * DAY)
        f("/root/.secret/LEEME.txt", "No mover nada de aquí. Si me pasa algo, la contraseña está en el respaldo.\n",
          mode=0o600, mtime=now - 17 * DAY)
        fs.add_dir("/root/.bitcoin", mode=0o700, mtime=now - 3 * DAY)
        f("/root/.bitcoin/wallet.dat", "\x00\x00\x00\x00\x01\x00\x00\x00b1\x05\x00", mode=0o600,
          mtime=now - 3 * DAY, size=1_314_816)
        f("/root/.bitcoin/bitcoin.conf",
          f"server=1\nrpcuser=btcadmin\nrpcpassword={honeytokens['btc_rpc_password']}\nrpcallowip=127.0.0.1\nprune=550\n",
          mode=0o600, mtime=now - 60 * DAY)
        f("/root/.ssh/id_rsa", _ssh_private_key(honeytokens), mode=0o600, mtime=now - 90 * DAY)
        f("/root/.ssh/id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDKx9r2vQ admin@srv-prod-01\n", mtime=now - 90 * DAY)
        fs.add_dir("/home/deploy/.aws", owner="deploy", mtime=now - 40 * DAY)
        f("/home/deploy/.aws/credentials",
          f"[default]\naws_access_key_id = {honeytokens['aws_key']}\naws_secret_access_key = {honeytokens['aws_secret']}\nregion = us-east-1\n",
          mode=0o600, owner="deploy", mtime=now - 40 * DAY)
        # ----- Cebos de datos personales (persona inventada al azar) y más credenciales -----
        fs.add_dir("/home/deploy/Documentos", owner="deploy", mtime=now - 12 * DAY)
        f("/home/deploy/Documentos/datos_personales.txt", _datos_personales(honeytokens), mode=0o600,
          owner="deploy", mtime=now - 12 * DAY)
        f("/home/deploy/Documentos/contraseñas.txt", _contrasenas(honeytokens), mode=0o600,
          owner="deploy", mtime=now - 6 * DAY)
        f("/home/deploy/Documentos/INE_frente.jpg", "\xff\xd8\xff\xe0\x00\x10JFIF", owner="deploy",
          mtime=now - 12 * DAY, size=1_284_331)
        f("/home/deploy/Documentos/comprobante_domicilio.pdf", "%PDF-1.7\n", owner="deploy",
          mtime=now - 12 * DAY, size=402_118)
        f("/home/deploy/.git-credentials", f"https://deploy-tienda:{honeytokens['gh_token']}@github.com\n",
          mode=0o600, owner="deploy", mtime=now - 30 * DAY)
        f("/home/deploy/.gitconfig", f"[user]\n\tname = {honeytokens['persona_nombre']}\n\temail = deploy@tienda-prod.local\n"
          "[credential]\n\thelper = store\n", owner="deploy", mtime=now - 30 * DAY)
        fs.add_dir("/opt/app/backups", mtime=now - 8 * DAY)
        f("/opt/app/backups/clientes_2024.csv", _clientes_csv(honeytokens), mode=0o640, mtime=now - 8 * DAY)
        f("/var/www/html/index.html", "<h1>Tienda Prod</h1>\n", mtime=now - 60 * DAY)
        f("/var/www/html/wp-config.php", _wp_config(honeytokens), mode=0o640, owner="www-data", mtime=now - 60 * DAY)
        f("/root/.docker/config.json", _docker_config(honeytokens), mode=0o600, mtime=now - 20 * DAY)
        f("/root/Passwords.kdbx", "\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", mode=0o600, mtime=now - 6 * DAY, size=24_576)
        f("/root/.pgpass", f"localhost:5432:tienda:tienda_app:{honeytokens['db_password']}\n", mode=0o600,
          mtime=now - 45 * DAY)
        f("/root/.mysql_history", "show databases;\nuse wp_blog;\nselect user_login,user_pass from wp_users;\n",
          mode=0o600, mtime=now - 60 * DAY)
        # ----- Más cebos: correo, pagos, VPN, Ethereum, dump SQL, segunda usuaria (todo inventado) -----
        f("/var/mail/root", _mail_root(honeytokens), mode=0o600, mtime=now - 7 * DAY)
        f("/opt/app/config/pagos.json", json.dumps({"proveedor": "stripe", "modo": "live",
          "secret_key": honeytokens["stripe_key"], "webhook": "https://tienda-prod.local/api/pagos/webhook"}, indent=2) + "\n",
          mode=0o640, mtime=now - 20 * DAY)
        f("/opt/app/config/smtp.yml", "host: smtp.correo-ejemplo.mx\nport: 587\nuser: ventas@tienda-prod.local\n"
          f"password: {honeytokens['smtp_password']}\n", mode=0o640, mtime=now - 20 * DAY)
        f("/etc/openvpn/client/oficina.ovpn", _ovpn(), mode=0o600, mtime=now - 7 * DAY)
        f("/etc/openvpn/client/credenciales.txt", f"maria.conta\n{honeytokens['vpn_password']}\n", mode=0o600,
          mtime=now - 7 * DAY)
        fs.add_dir("/root/.ethereum/keystore", mode=0o700, mtime=now - 95 * DAY)
        f("/root/.ethereum/keystore/UTC--2025-08-14T03-12-55.000Z--wallet.json", _eth_keystore(honeytokens),
          mode=0o600, mtime=now - 95 * DAY)
        f("/root/.ethereum/password.txt", honeytokens["eth_password"] + "\n", mode=0o600, mtime=now - 95 * DAY)
        f("/var/backups/usuarios_tienda.sql", _usuarios_sql(honeytokens), mode=0o640, mtime=now - 2 * DAY)
        f("/home/deploy/.ssh/config", "Host replica\n  HostName 10.0.0.5\n  User deploy\n  IdentityFile ~/.ssh/id_ed25519\n\n"
          "Host respaldos\n  HostName 10.0.0.9\n  User backup\n  Port 2222\n", mode=0o600, owner="deploy",
          mtime=now - 50 * DAY)
        body = honeytokens["ssh2_key_body"]
        f("/home/deploy/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
          "\n".join(body[i:i + 70] for i in range(0, len(body), 70)) +
          "\n-----END OPENSSH PRIVATE KEY-----\n", mode=0o600, owner="deploy", mtime=now - 50 * DAY)
        f("/root/.config/rclone/rclone.conf", "[gdrive-respaldos]\ntype = drive\nscope = drive\n"
          f'token = {{"access_token":"{honeytokens["rclone_token"]}","token_type":"Bearer","expiry":"2026-12-01T10:00:00Z"}}\n',
          mode=0o600, mtime=now - 30 * DAY)
        # Segunda usuaria (contabilidad): archivos de oficina
        fs.add_dir("/home/maria", mode=0o750, owner="maria", mtime=now - 4 * DAY)
        f("/home/maria/.bash_history", "ls\ncd Escritorio\nlibreoffice nominas_2026.xlsx\nnano claves_banco.txt\n"
          "scp nominas_2026.xlsx deploy@10.0.0.5:/tmp/\nexit\n", mode=0o600, owner="maria", mtime=now - 4 * DAY)
        f("/home/maria/.bashrc", "# ~/.bashrc\n", owner="maria", mtime=old)
        fs.add_dir("/home/maria/Escritorio", owner="maria", mtime=now - 4 * DAY)
        f("/home/maria/Escritorio/nominas_2026.xlsx", "PK\x03\x04\x14\x00\x06\x00", owner="maria",
          mtime=now - 4 * DAY, size=48_302)
        f("/home/maria/Escritorio/claves_banco.txt",
          f"Banca empresarial\nusuario: CONTA{honeytokens['persona_banco4']}\ntoken físico: en el cajón\n"
          f"contraseña: {honeytokens['persona2_nombre'].split()[0]}#{honeytokens['persona_pin']}Emp\n"
          f"wifi bodega: {honeytokens['wifi_password']}\n", mode=0o600, owner="maria", mtime=now - 9 * DAY)
        f("/home/maria/Escritorio/pendientes.txt",
          f"- pagar proveedores viernes\n- pedirle a {honeytokens['persona_nombre'].split()[0]} "
          "que me quite la VPN vieja\n- respaldar nóminas en el drive (rclone)\n", owner="maria", mtime=now - 2 * DAY)
        fs.add_dir("/home/maria/Imágenes", owner="maria", mtime=now - 30 * DAY)
        for i, sz in enumerate((2_301_442, 1_884_120, 3_002_871), 1):
            f(f"/home/maria/Imágenes/IMG_2026{i:02d}{14 + i}_1{i}3022.jpg", "\xff\xd8\xff\xe1", owner="maria",
              mtime=now - (30 + i) * DAY, size=sz)
        # ----- Realismo: /tmp, Azure (es una VM de Azure de verdad), /proc y /sys -----
        for tdir in ("/tmp/.X11-unix", "/tmp/.ICE-unix", "/tmp/.font-unix", "/tmp/.XIM-unix", "/tmp/.Test-unix",
                     "/tmp/snap-private-tmp",
                     "/tmp/systemd-private-6f1e2b0c9d8a4f3b8e1c2d3a4b5c6d7e-systemd-logind.service-wQ3kLm",
                     "/tmp/systemd-private-6f1e2b0c9d8a4f3b8e1c2d3a4b5c6d7e-chrony.service-Hn8vXa"):
            fs.add_dir(tdir, mode=0o1777 if tdir.endswith("-unix") else 0o700, mtime=now - 47 * DAY)
        fs.add_dir("/var/lib/waagent", mode=0o700, mtime=now - 47 * DAY)
        f("/var/lib/waagent/Incarnation", "2\n", mtime=now - 47 * DAY)
        f("/var/lib/waagent/HostingEnvironmentConfig.xml", "<HostingEnvironmentConfig version=\"1.0.0.0\" />\n", mode=0o600, mtime=now - 47 * DAY)
        f("/usr/sbin/waagent", "#!/usr/bin/python3\n# Azure Linux Agent\n", mode=0o755, mtime=old)
        f("/var/log/waagent.log", "2026-10-02T08:13:31.000000Z INFO Daemon Azure Linux Agent Version: 2.2.46\n"
          "2026-10-02T08:13:33.000000Z INFO ExtHandler [HEARTBEAT] Agent WALinuxAgent-2.9.1.1 is running as the goal state agent\n",
          mode=0o640, mtime=now - 300)
        f("/var/log/cloud-init.log", "2026-10-02 08:13:10,442 - util.py[DEBUG]: Cloud-init v. 23.3.3-0ubuntu0~22.04.1 running 'init-local'\n",
          mode=0o640, mtime=now - 47 * DAY)
        f("/var/log/dpkg.log", "2026-11-02 03:11:20 status installed openssl:amd64 3.0.2-0ubuntu1.12\n", mtime=now - 17 * DAY)
        f("/var/log/kern.log", "Nov 18 03:15:00 srv-prod-01 kernel: [4061220.112233] hv_balloon: Max. dynamic memory size: 8192 MB\n",
          mode=0o640, mtime=now - 3600)
        f("/etc/machine-id", "8c1e5f4b2a9d4e7f8a6b3c2d1e0f9a8b\n", mode=0o444, mtime=old)
        f("/etc/timezone", "Etc/UTC\n", mtime=old)
        f("/etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch reddog.microsoft.com\n", mtime=now - 47 * DAY)
        for p in ("/proc/uptime", "/proc/loadavg", "/proc/1/cgroup", "/proc/self/cgroup", "/proc/self/status",
                  "/proc/sys/kernel/hostname", "/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor",
                  "/sys/class/dmi/id/bios_vendor", "/sys/class/dmi/id/board_vendor", "/sys/class/dmi/id/chassis_asset_tag"):
            f(p, "", mode=0o444, mtime=now)      # el contenido real se genera al leerlo (shell_extra.dynamic_file)
        for b in ("ping", "nc", "telnet", "tee", "base64", "md5sum", "sha1sum", "sha256sum", "stat", "file", "du",
                  "lsblk", "top", "yes", "seq", "apt", "apt-get", "dpkg", "sed", "readlink", "realpath", "basename",
                  "dirname", "nl", "rev", "groups", "chattr", "lsattr", "python3.10", "perl", "passwd", "su",
                  "mount", "printenv", "ssh", "scp", "gzip", "tar", "less", "more", "man", "screen", "tmux", "journalctl"):
            if not fs.exists(f"/usr/bin/{b}") and not fs.exists(f"/bin/{b}"):
                content, size = _fake_elf(b)
                f(f"/usr/bin/{b}", content, mode=0o755, mtime=old, size=size)
        for b in ("iptables", "ufw", "reboot", "shutdown", "poweroff", "halt", "useradd", "adduser", "usermod",
                  "userdel", "service", "sshd", "nginx", "chpasswd", "init"):
            if not fs.exists(f"/usr/sbin/{b}"):
                content, size = _fake_elf(b)
                f(f"/usr/sbin/{b}", content, mode=0o755, mtime=old, size=size)

        f("/usr/local/bin/bitcoin-cli", "\x7fELF\x02\x01\x01", mode=0o755, mtime=old, size=11_538_664)
        f("/usr/local/bin/bitcoind", "\x7fELF\x02\x01\x01", mode=0o755, mtime=old, size=34_102_560)
        return fs

    def clone(self) -> "FakeFS":
        new = FakeFS()
        new.nodes = copy.deepcopy(self.nodes)
        return new

    # ----------------------------------------------------------- operaciones
    def _ensure_parents(self, path: str) -> None:
        parent = posixpath.dirname(path)
        if parent and parent != path and parent not in self.nodes:
            self._ensure_parents(parent)
            self.nodes[parent] = Node(is_dir=True, mode=0o755)

    def add_dir(self, path: str, mode: int = 0o755, owner: str = "root", mtime: float | None = None) -> Node:
        self._ensure_parents(path)
        node = Node(is_dir=True, mode=mode, owner=owner, mtime=mtime or time.time())
        self.nodes[path] = node
        return node

    def add_file(self, path: str, content: str, mode: int = 0o644, owner: str = "root",
                 mtime: float | None = None, size: int | None = None, downloaded: bool = False) -> Node:
        self._ensure_parents(path)
        node = Node(is_dir=False, content=content, mode=mode, owner=owner,
                    mtime=mtime or time.time(), size=size, downloaded=downloaded)
        self.nodes[path] = node
        return node

    def get(self, path: str) -> Node | None:
        return self.nodes.get(path)

    def exists(self, path: str) -> bool:
        return path in self.nodes

    def is_dir(self, path: str) -> bool:
        n = self.nodes.get(path)
        return bool(n and n.is_dir)

    def listdir(self, path: str) -> list[str]:
        prefix = "/" if path == "/" else path + "/"
        out = []
        for p in self.nodes:
            if p != path and p.startswith(prefix) and "/" not in p[len(prefix):]:
                out.append(p[len(prefix):])
        return sorted(out, key=lambda s: (s.lstrip(".").lower(), s))

    def remove(self, path: str) -> None:
        prefix = "/" if path == "/" else path + "/"
        for p in [p for p in self.nodes if p == path or p.startswith(prefix)]:
            if p != "/":
                del self.nodes[p]

    def copy(self, src: str, dst: str) -> None:
        prefix = src + "/"
        for p in [p for p in self.nodes if p == src or p.startswith(prefix)]:
            new = dst + p[len(src):]
            self._ensure_parents(new)
            self.nodes[new] = copy.deepcopy(self.nodes[p])
            self.nodes[new].mtime = time.time()

    def move(self, src: str, dst: str) -> None:
        self.copy(src, dst)
        self.remove(src)
