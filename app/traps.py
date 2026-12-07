"""Más servicios trampa: Redis (6379), MySQL (3306) y paneles web (WordPress / phpMyAdmin).

Igual que el SSH falso: NADA se ejecuta, no se guarda nada en disco real y nunca se conecta hacia
afuera (un "SLAVEOF" o una URL de malware sólo se registran). Todo aparece en el dashboard con su
protocolo, como cualquier otra sesión.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import struct
import time
from typing import Any

from .session import AppContext, Session

log = logging.getLogger(__name__)

MAX_CMDS = 200
_URL_RX = re.compile(r"(?:https?|ftp|tftp)://[^\s'\"<>|;]+", re.I)


def _register_downloads(s: Session, text: str, tool: str) -> None:
    """Si el payload trae URLs de malware (típico en cron vía Redis), se registran SIN descargarlas."""
    for url in _URL_RX.findall(text)[:5]:
        s.emit("download", {"url": url[:500], "tool": tool, "saved_as": None})


# =============================================================================== Redis
REDIS_INFO = """# Server
redis_version:6.0.16
redis_git_sha1:00000000
redis_mode:standalone
os:Linux 5.15.0-91-generic x86_64
arch_bits:64
tcp_port:6379
uptime_in_seconds:4061220
uptime_in_days:47
executable:/usr/bin/redis-server
config_file:/etc/redis/redis.conf

# Clients
connected_clients:2

# Memory
used_memory:1052712
used_memory_human:1.00M
maxmemory:0

# Persistence
rdb_last_save_time:{now}
aof_enabled:0

# Replication
role:master
connected_slaves:0

# Keyspace
db0:keys={keys},expires=0,avg_ttl=0
"""


def _bulk(s: str | None) -> bytes:
    if s is None:
        return b"$-1\r\n"
    b = s.encode("utf-8", "replace")
    return b"$%d\r\n%s\r\n" % (len(b), b)


def _array(items: list[str]) -> bytes:
    return b"*%d\r\n" % len(items) + b"".join(_bulk(i) for i in items)


class RedisReader:
    def __init__(self, reader: asyncio.StreamReader) -> None:
        self.reader = reader

    async def _line(self) -> bytes:
        line = await self.reader.readuntil(b"\n")
        if len(line) > 65536:
            raise ValueError("línea demasiado larga")
        return line.rstrip(b"\r\n")

    async def command(self) -> list[str] | None:
        first = await self._line()
        if not first:
            return []
        if first[:1] == b"*":                                   # RESP: *N\r\n$len\r\ndato\r\n...
            n = min(int(first[1:] or 0), 64)
            out = []
            for _ in range(n):
                head = await self._line()
                if head[:1] != b"$":
                    return out
                size = min(int(head[1:]), 512 * 1024)
                data = await self.reader.readexactly(size + 2)
                out.append(data[:-2].decode("utf-8", "replace"))
            return out
        return first.decode("utf-8", "replace").split()         # comando "inline" (p. ej. por telnet/nc)


async def handle_redis(ctx: AppContext, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    if len(ctx.active) >= ctx.settings.max_sessions:
        writer.close()
        return
    s = Session(ctx, str(peer[0]), int(peer[1]), protocol="redis")
    s.set_client_version("redis")
    s.start_geo()
    s.exec_mode = True
    store: dict[str, str] = {"backup1": "*/2 * * * * root echo ok", "sesion:admin": "activa"}
    config = {"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "requirepass": "", "appendonly": "no",
              "save": "3600 1 300 100 60 10000", "protected-mode": "no", "bind": "0.0.0.0"}
    rr = RedisReader(reader)
    try:
        for _ in range(MAX_CMDS):
            try:
                cmd = await asyncio.wait_for(rr.command(), timeout=60)
            except (asyncio.IncompleteReadError, ValueError):
                break
            if cmd is None:
                break
            if not cmd:
                continue
            name = cmd[0].upper()
            text = " ".join(cmd)[:2000]
            if not s.logged_in:                                   # Redis sin contraseña: entra directo
                s.logged_in, s.login_ts = True, time.time()
                s.username, s.password = "default", "(Redis sin contraseña)"
                s.emit("login", {"username": "default", "password": "(Redis sin contraseña)", "protocol": "redis"})
            s.record_command(text)
            _register_downloads(s, text, "redis")
            reply: bytes
            if name == "PING":
                reply = b"+PONG\r\n"
            elif name == "AUTH":
                s.attempts += 1
                s.emit("auth", {"username": cmd[1] if len(cmd) > 2 else "default", "password": cmd[-1][:128],
                                "success": True, "attempt": s.attempts, "protocol": "redis"})
                reply = b"+OK\r\n"
            elif name == "INFO":
                reply = _bulk(REDIS_INFO.format(now=int(time.time()) - 600, keys=len(store)).replace("\n", "\r\n"))
            elif name == "CONFIG" and len(cmd) >= 3 and cmd[1].upper() == "GET":
                key = cmd[2].lower()
                hits = [k for k in config if k == key or key == "*"]
                reply = _array([x for k in hits for x in (k, config[k])])
            elif name == "CONFIG" and len(cmd) >= 4 and cmd[1].upper() == "SET":
                config[cmd[2].lower()] = cmd[3]
                reply = b"+OK\r\n"
            elif name == "CONFIG":
                reply = b"+OK\r\n"
            elif name == "SET" and len(cmd) >= 3:
                store[cmd[1]] = cmd[2]
                reply = b"+OK\r\n"
            elif name == "GET" and len(cmd) >= 2:
                reply = _bulk(store.get(cmd[1]))
            elif name == "DEL":
                reply = b":%d\r\n" % sum(1 for k in cmd[1:] if store.pop(k, None) is not None)
            elif name == "KEYS":
                reply = _array(list(store))
            elif name in ("DBSIZE",):
                reply = b":%d\r\n" % len(store)
            elif name in ("FLUSHALL", "FLUSHDB"):
                store.clear()
                reply = b"+OK\r\n"
            elif name in ("SAVE", "BGSAVE"):
                reply = b"+OK\r\n" if name == "SAVE" else b"+Background saving started\r\n"
            elif name in ("SLAVEOF", "REPLICAOF"):
                reply = b"+OK\r\n"                 # se registra, pero JAMÁS se conecta al servidor del atacante
            elif name == "MODULE":
                reply = b"-ERR Error loading the extension. Please check the server logs.\r\n"
            elif name in ("CLIENT", "SELECT", "EXPIRE", "TYPE"):
                reply = b"+OK\r\n"
            elif name == "QUIT":
                writer.write(b"+OK\r\n")
                break
            else:
                reply = b"-ERR unknown command `%s`, with args beginning with: \r\n" % name[:40].encode("utf-8", "replace")
            writer.write(reply)
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    except Exception:  # noqa: BLE001
        log.exception("Error en la sesión Redis %s", s.id)
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
        s.close()


# =============================================================================== MySQL
MYSQL_VERSION = b"5.7.42-0ubuntu0.18.04.1"


def _mysql_packet(seq: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


def _mysql_handshake(conn_id: int) -> bytes:
    salt = os.urandom(20).replace(b"\x00", b"\x01")
    caps = 0xF7FF          # CLIENT_PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH... (sin SSL)
    payload = (b"\x0a" + MYSQL_VERSION + b"\x00" + struct.pack("<I", conn_id) + salt[:8] + b"\x00"
               + struct.pack("<H", caps & 0xFFFF) + b"\x21" + struct.pack("<H", 2)
               + struct.pack("<H", 0x81FF) + bytes([21]) + b"\x00" * 10 + salt[8:] + b"\x00"
               + b"mysql_native_password\x00")
    return _mysql_packet(0, payload)


async def _read_mysql_packet(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    head = await reader.readexactly(4)
    size = int.from_bytes(head[:3], "little")
    if size > 65536:
        raise ValueError("paquete demasiado grande")
    return head[3], await reader.readexactly(size)


async def handle_mysql(ctx: AppContext, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    if len(ctx.active) >= ctx.settings.max_sessions:
        writer.close()
        return
    s = Session(ctx, str(peer[0]), int(peer[1]), protocol="mysql")
    s.set_client_version("mysql")
    s.start_geo()
    try:
        writer.write(_mysql_handshake(int(time.time()) % 100000))
        await writer.drain()
        seq, body = await asyncio.wait_for(_read_mysql_packet(reader), timeout=30)
        user = ""
        if len(body) > 32:
            end = body.find(b"\x00", 32)
            user = body[32:end if end > 0 else None].decode("utf-8", "replace")[:64]
        has_pwd = len(body) > 33 + len(user) and body[33 + len(user)] > 0
        db_name = ""
        try:                                          # base de datos pedida (si viene en el paquete)
            rest = body[33 + len(user):]
            n = rest[0]
            tail = rest[1 + n:]
            if tail and b"\x00" in tail:
                db_name = tail.split(b"\x00", 1)[0].decode("utf-8", "replace")[:64]
        except IndexError:
            pass
        s.attempts += 1
        s.username = user or "(vacío)"
        s.emit("auth", {"username": user, "success": False, "attempt": s.attempts, "protocol": "mysql",
                        "with_password": bool(has_pwd), "database": db_name})
        await asyncio.sleep(0.3)
        msg = f"Access denied for user '{user}'@'{s.ip}' (using password: {'YES' if has_pwd else 'NO'})"
        err = b"\xff" + struct.pack("<H", 1045) + b"#28000" + msg.encode("utf-8", "replace")
        writer.write(_mysql_packet(seq + 1, err))
        await writer.drain()
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
        pass
    except Exception:  # noqa: BLE001
        log.exception("Error en la sesión MySQL %s", s.id)
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
        s.close()


# =============================================================================== Web
class HttpTrap:
    """Agrupa las peticiones web de una misma IP (con pausas < 90 s) en UNA sesión."""

    IDLE = 90.0

    def __init__(self, ctx: AppContext) -> None:
        self.ctx = ctx
        self.sessions: dict[str, tuple[Session, float]] = {}
        self._reaper: asyncio.Task[None] | None = None

    def _session(self, ip: str, ua: str) -> Session:
        now = time.time()
        hit = self.sessions.get(ip)
        if hit and now - hit[1] < self.IDLE and len(hit[0].commands) < MAX_CMDS:
            self.sessions[ip] = (hit[0], now)
            return hit[0]
        if hit:
            hit[0].close()
        s = Session(self.ctx, ip, 80, protocol="http")
        s.set_client_version(("HTTP " + ua)[:200])
        s.start_geo()
        s.exec_mode = True
        self.sessions[ip] = (s, now)
        if self._reaper is None or self._reaper.done():
            self._reaper = asyncio.get_running_loop().create_task(self._reap())
        return s

    async def _reap(self) -> None:
        while self.sessions:
            await asyncio.sleep(20)
            now = time.time()
            for ip, (s, last) in list(self.sessions.items()):
                if now - last >= self.IDLE:
                    self.sessions.pop(ip, None)
                    s.close()

    def request(self, ip: str, method: str, path: str, ua: str, host: str = "", scheme: str = "http") -> Session:
        s = self._session(ip, ua)
        text = f"{method} {path}"[:500]
        via = how_arrived(host)
        if not getattr(s, "http_via", ""):
            s.http_via = via                        # type: ignore[attr-defined]
        # Evento propio ("request"), no "command": así no infla los contadores de comandos de shell.
        s.commands.append((time.time(), text))
        s.emit("request", {"cmd": text, "method": method, "path": path[:400], "ua": ua[:200],
                           "host": host[:120], "via": via, "scheme": scheme})
        _register_downloads(s, path, "web")
        return s

    def login(self, ip: str, ua: str, panel: str, user: str, pwd: str) -> None:
        s = self._session(ip, ua)
        s.attempts += 1
        s.emit("auth", {"username": user[:128], "password": pwd[:128], "success": False, "attempt": s.attempts,
                        "protocol": "http", "panel": panel})

    def bait(self, ip: str, ua: str, path: str, label: str) -> None:
        s = self._session(ip, ua)
        s.emit("bait", {"file": path, "label": label, "how": "lo descargó por web"})


# ------------------------------------------------------------------------- páginas falsas
WP_LOGIN = """<!DOCTYPE html>
<html lang="es-MX"><head><meta charset="UTF-8"><title>Acceder &lsaquo; Tienda Prod &#8212; WordPress</title>
<meta name="robots" content="noindex,nofollow"><meta name="generator" content="WordPress 6.4.2">
<style>body{{background:#f0f0f1;font-family:-apple-system,Segoe UI,Roboto,sans-serif}}#login{{width:320px;margin:8% auto}}
form{{background:#fff;border:1px solid #c3c4c7;padding:26px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
label{{font-size:14px}}input[type=text],input[type=password]{{width:100%;padding:6px;margin:4px 0 16px;font-size:20px;box-sizing:border-box}}
.button{{background:#2271b1;border:0;color:#fff;padding:6px 14px;border-radius:3px;float:right}}
#login_error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:20px}}h1 a{{display:block;text-align:center;color:#3c434a;font-size:22px;text-decoration:none;margin-bottom:24px}}</style>
</head><body class="login"><div id="login"><h1><a href="/">Tienda Prod</a></h1>{error}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Nombre de usuario o correo electrónico</label><input type="text" name="log" id="user_login" value="{user}"></p>
<p><label for="user_pass">Contraseña</label><input type="password" name="pwd" id="user_pass"></p>
<p class="submit"><input type="submit" name="wp-submit" class="button" value="Acceder"></p></form>
<p style="clear:both"></p></div></body></html>"""

PMA_LOGIN = """<!DOCTYPE HTML><html lang="es" dir="ltr"><head><meta charset="utf-8"><title>phpMyAdmin</title>
<meta name="robots" content="noindex,nofollow"><style>body{{font-family:sans-serif;background:#fff}}
.container{{width:330px;margin:60px auto}}fieldset{{border:1px solid #aaa;padding:14px}}input{{width:100%;margin:4px 0 10px}}
.error{{background:#fce4e4;border:1px solid #c00;color:#c00;padding:8px;margin-bottom:10px;font-size:13px}}</style></head>
<body><div class="container"><h1>Bienvenido a phpMyAdmin</h1>{error}
<form method="post" action="/phpmyadmin/index.php"><fieldset><legend>Iniciar sesión</legend>
<label>Usuario:</label><input type="text" name="pma_username" value="{user}"><label>Contraseña:</label>
<input type="password" name="pma_password"><input type="hidden" name="server" value="1"></fieldset>
<input value="Continuar" type="submit"></form><p style="font-size:11px;color:#888">phpMyAdmin 4.9.5deb2</p></div></body></html>"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://deploy-tienda:{gh_token}@github.com/tienda-prod/tienda-api.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""

def how_arrived(host: str) -> str:
    """¿Cómo encontró el bot este servidor?
    - "ip": escribió la IP directa (va recorriendo todas las IPs de internet).
    - "dominio": usó el nombre sslip.io, que sólo es público porque quedó en los registros de
      certificados HTTPS (Certificate Transparency) cuando sacamos el certificado.
    - "otro": un nombre que no es nuestro (bots que mandan un Host inventado o de otro sitio)."""
    h = (host or "").strip().lower()
    h = h.rsplit(":", 1)[0] if h.count(":") == 1 else h          # quita el puerto (no en IPv6)
    if not h or re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", h):
        return "ip"
    if h.endswith("sslip.io") or h.endswith("nip.io"):
        return "dominio"
    return "otro"


# Rutas que se registran pero que no son "de nadie": el navegador o los buscadores normales.
BORING = {"/", "/favicon.ico", "/robots.txt", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"}
