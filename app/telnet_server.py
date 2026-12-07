"""Honeypot Telnet (puerto 23), como el de Cowrie.

Las botnets de IoT (Mirai y sus variantes) atacan sobre todo por Telnet: routers, cámaras y DVRs
con usuario/contraseña de fábrica. Este servidor imita el login de un Ubuntu ("srv-prod-01 login:")
y entrega la MISMA shell falsa que el SSH, así que todo aparece igual en el dashboard.

Nada se ejecuta de verdad. No se negocia nada raro: si el cliente manda comandos Telnet (IAC),
se responde que no (WONT/DONT) y se ignoran.
"""
from __future__ import annotations

import asyncio
import logging
import os
import random

from .session import AppContext, Session
from .ssh_server import (answer_and_log, check_password, is_binary_junk, last_login_line, make_shell, motd,
                         run_and_log)

log = logging.getLogger(__name__)

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
RAW_LOG = os.environ.get("TELNET_RAW_LOG", "").lower() in ("1", "true", "yes")   # depuración: bytes crudos
MAX_LINE = 4096


class TelnetIO:
    """Lee líneas de un cliente Telnet quitando los comandos IAC."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        self._buf = bytearray()

    def write(self, text: str) -> None:
        data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace")
        self.writer.write(data.replace(bytes([IAC]), bytes([IAC, IAC])))

    async def readline(self, timeout: float) -> str | None:
        while True:
            # El PRIMER fin de línea que aparezca (\n, \r\n, \r\0 o \r solo), no uno en orden fijo:
            # si un bot mezcla separadores, buscar "\r\n" primero juntaba o cortaba sus comandos.
            cut = [i for i in (self._buf.find(b"\n"), self._buf.find(b"\r")) if i >= 0]
            if cut:
                idx = min(cut)
                if self._buf[idx:idx + 1] == b"\r" and idx == len(self._buf) - 1:
                    pass                                   # "\r" al final: esperar a ver si sigue "\n" o "\0"
                else:
                    size = 2 if self._buf[idx:idx + 2] in (b"\r\n", b"\r\x00") else 1
                    line = bytes(self._buf[:idx])
                    del self._buf[:idx + size]
                    if RAW_LOG:
                        log.info("telnet raw %r", line[:200])
                    return self._clean(line)
            if len(self._buf) > MAX_LINE:
                line = bytes(self._buf)
                self._buf.clear()
                return self._clean(line)
            chunk = await asyncio.wait_for(self.reader.read(1024), timeout=timeout)
            if not chunk:
                return self._clean(bytes(self._buf)) if self._buf else None
            self._buf.extend(self._strip_iac(chunk))

    def _strip_iac(self, data: bytes) -> bytes:
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= len(data):
                break
            cmd = data[i + 1]
            if cmd == IAC:
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                opt = data[i + 2]
                if cmd == DO:
                    self.writer.write(bytes([IAC, WONT, opt]))
                elif cmd == WILL:
                    self.writer.write(bytes([IAC, DONT, opt]))
                i += 3
            elif cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = len(data) if end < 0 else end + 2
            else:
                i += 2
        return bytes(out)

    @staticmethod
    def _clean(line: bytes) -> str:
        # Backspaces que algunos clientes mandan en modo carácter: se aplican como en una terminal.
        out: list[str] = []
        for ch in line.decode("utf-8", "replace"):
            if ch in "\x08\x7f":
                if out:
                    out.pop()
            elif ch != "\x00":
                out.append(ch)
        return "".join(out)


async def handle_telnet(ctx: AppContext, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    if len(ctx.active) >= ctx.settings.max_sessions:
        writer.close()
        return
    s = Session(ctx, str(peer[0]), int(peer[1]), protocol="telnet")
    s.set_client_version("telnet")
    s.start_geo()
    io = TelnetIO(reader, writer)
    idle = ctx.settings.idle_timeout
    try:
        io.write(f"Ubuntu 22.04.3 LTS\n")
        # --- login (como /bin/login: 3 intentos y corta) ---
        for _ in range(3):
            io.write(f"{ctx.settings.hostname} login: ")
            await writer.drain()
            user = await io.readline(min(idle, 60))
            if user is None:
                return
            io.write("Password: ")
            await writer.drain()
            pwd = await io.readline(min(idle, 60))
            if pwd is None:
                return
            io.write("\n")
            if check_password(ctx, s, user.strip(), pwd):
                break
            await asyncio.sleep(random.uniform(2.0, 3.0))          # /bin/login tarda en rechazar
            io.write("\nLogin incorrect\n")
        else:
            return
        if s.fs is None:
            return

        shell = make_shell(ctx, s, interactive=True)
        shell.color = False            # muchos bots Telnet no entienden colores ANSI
        io.write(motd(shell.user) + last_login_line(ctx, s, shell.user))
        junk = 0
        while not shell.exit_requested:
            io.write(shell.current_prompt())
            await writer.drain()
            line = await io.readline(idle)
            if line is None:
                break
            if shell.pending is not None:
                io.write(await answer_and_log(s, shell, line))
                continue
            if not line.strip():
                continue
            if is_binary_junk(line):
                # Basura binaria: no es un comando de nadie. No se registra; si insiste, se corta.
                junk += 1
                if junk >= 5:
                    break
                continue
            io.write(await run_and_log(s, shell, line))
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    except Exception:  # noqa: BLE001
        log.exception("Error en la sesión Telnet %s", s.id)
    finally:
        try:
            await writer.drain()
            writer.close()
        except Exception:  # noqa: BLE001
            pass
        s.close()


async def start_telnet_server(ctx: AppContext) -> asyncio.base_events.Server:
    s = ctx.settings
    return await asyncio.start_server(lambda r, w: handle_telnet(ctx, r, w), s.ssh_host, s.telnet_port,
                                      reuse_address=True)
