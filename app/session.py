"""Estado de cada conexión SSH y emisión ordenada de eventos (DB + bus)."""
from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from . import analyzer
from .bus import EventBus
from .config import Settings
from .db import Database
from .fake_fs import FakeFS
from .geo import COUNTRY_NAMES, UNKNOWN, GeoInfo, GeoResolver, is_private
from .llm import LLMClient

log = logging.getLogger(__name__)

MAX_DATA = 4000
# Marca de demo en la versión del cliente SSH:  "... demo/<token>/<ip>[/<CC>/<lat>/<lon>]"
_DEMO_RX = re.compile(
    r"demo/([\w-]{1,64})/(\d{1,3}(?:\.\d{1,3}){3})(?:/([A-Z]{2})/(-?\d+(?:\.\d+)?)/(-?\d+(?:\.\d+)?))?"
)


@dataclass
class AppContext:
    settings: Settings
    db: Database
    bus: EventBus
    geo: GeoResolver
    llm: LLMClient
    fs_template: FakeFS
    active: set["Session"] = field(default_factory=set)
    # Coherencia entre visitas (como un servidor real): lo que un atacante deja en el disco sigue ahí
    # si regresa desde la misma IP en las próximas 24 h. Y "Last login" muestra el login anterior.
    fs_by_ip: dict[str, tuple[FakeFS, float]] = field(default_factory=dict)
    lastlog: dict[str, tuple[float, str]] = field(default_factory=dict)
    # Credenciales "válidas" por IP (como Cowrie AuthRandom): ip -> {usuario: (contraseña, ts)}.
    creds_by_ip: dict[str, dict[str, tuple[str, float]]] = field(default_factory=dict)

    def fs_for(self, ip: str, ttl: float = 86400, max_ips: int = 300) -> FakeFS:
        now = time.time()
        hit = self.fs_by_ip.get(ip)
        if hit and now - hit[1] < ttl:
            self.fs_by_ip[ip] = (hit[0], now)
            return hit[0]
        if len(self.fs_by_ip) >= max_ips:                 # descarta el más viejo
            oldest = min(self.fs_by_ip, key=lambda k: self.fs_by_ip[k][1])
            self.fs_by_ip.pop(oldest, None)
        fs = self.fs_template.clone()
        self.fs_by_ip[ip] = (fs, now)
        return fs


class Session:
    def __init__(self, ctx: AppContext, ip: str, port: int, protocol: str = "ssh") -> None:
        self.ctx = ctx
        self.protocol = protocol
        self.id = uuid.uuid4().hex[:12]
        self.ip = ip
        self.real_ip = ip
        self.port = port
        self.started = time.time()
        self.client_version = ""
        self.demo = False
        self.geo: GeoInfo = UNKNOWN
        self._geo_override: GeoInfo | None = None
        self._geo_task: asyncio.Task[GeoInfo] | None = None
        self._geo_started = asyncio.Event()
        self._ident_known = asyncio.Event()     # ya se sabe la versión del cliente (¿es demo?)

        self.username: str | None = None
        self.password: str | None = None
        self.logged_in = False
        self.login_ts: float | None = None
        self.attempts = 0
        self.pty = False
        self.exec_mode = False
        self.commands: list[tuple[float, str]] = []
        self.downloads: list[str] = []
        self.baits: list[str] = []          # archivos cebo que tocó
        self.probes: list[str] = []         # contraseñas de prueba anti-honeypot
        self.pubkeys: list[str] = []        # huellas de llaves SSH que intentó usar
        self.llm_calls = 0
        self.fs: FakeFS | None = None     # se clona al hacer login
        # IPs de IGNORE_IPS (p. ej. tu casa): la shell funciona igual, pero no se guarda ni se publica nada.
        self.ignored = ctx.settings.is_ignored(ip)

        self._queue: asyncio.Queue[tuple[float, str, dict[str, Any]] | None] = asyncio.Queue()
        self._closed = False
        ctx.active.add(self)
        self._worker = asyncio.get_running_loop().create_task(self._run())
        self.emit("connect", {"port": port, "protocol": protocol})

    # ------------------------------------------------------------------ geo / demo
    def set_client_version(self, version: str) -> None:
        self.client_version = (version or "")[:200]
        s = self.ctx.settings
        m = _DEMO_RX.search(self.client_version)
        if m and s.demo_mode and m.group(1) == s.demo_token:
            self.demo = True
            self.ip = m.group(2)
            if m.group(3):
                cc = m.group(3)
                self._geo_override = {
                    "country": COUNTRY_NAMES.get(cc, cc), "country_code": cc, "city": "",
                    "lat": float(m.group(4)), "lon": float(m.group(5)),
                }
            # No se guarda el token en la base de datos.
            self.client_version = _DEMO_RX.sub("", self.client_version).strip()
            self.ignored = False                    # la demo se muestra aunque venga de tu IP de casa
        self._ident_known.set()

    def start_geo(self) -> None:
        if self._geo_task is None and not self.ignored:
            self._geo_task = asyncio.get_running_loop().create_task(self._resolve_geo())
            self._geo_started.set()

    async def _resolve_geo(self) -> GeoInfo:
        if self._geo_override:
            return self._geo_override
        return await self.ctx.geo.lookup(self.ip)

    # ------------------------------------------------------------------ eventos
    def emit(self, etype: str, data: dict[str, Any]) -> None:
        if self._closed and etype != "session_end":
            return
        if etype == "download":
            self.downloads.append(str(data.get("url", "")))
        if etype == "pubkey":
            fp = str(data.get("fingerprint", ""))
            if fp in self.pubkeys:
                return
            self.pubkeys.append(fp)
        if etype == "auth" and data.get("probe"):
            self.probes.append(str(data.get("password", ""))[:40])
        if etype == "bait":
            label = str(data.get("label", ""))
            if label in self.baits:          # cada shell (exec) lleva su cuenta: aquí se deduplica por sesión
                return
            self.baits.append(label)
        self._queue.put_nowait((time.time(), etype, data))

    def record_command(self, cmd: str) -> None:
        now = time.time()
        self.commands.append((now, cmd))
        self.emit("command", {"cmd": cmd[:MAX_DATA]})

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._ident_known.set()
        self.start_geo()
        self._queue.put_nowait(None)

    async def _run(self) -> None:
        """Worker secuencial: garantiza el orden y que todo evento tenga coordenadas."""
        db = self.ctx.db
        # Esperar a conocer la versión del cliente: una IP ignorada (tu casa) SÍ se registra si trae
        # la marca de demostración con el token correcto (ataque de demo para la presentación).
        try:
            await asyncio.wait_for(self._ident_known.wait(), 4)
        except asyncio.TimeoutError:
            pass
        if self.ignored:
            log.info("Conexión %s desde IP ignorada: no se registra", self.id)
            while await self._queue.get() is not None:
                pass
            self.ctx.active.discard(self)
            return
        try:
            try:
                await asyncio.wait_for(self._geo_started.wait(), 3)
            except asyncio.TimeoutError:
                pass
            self.start_geo()
            assert self._geo_task is not None
            try:
                self.geo = await asyncio.wait_for(asyncio.shield(self._geo_task), 5)
            except Exception:  # noqa: BLE001
                self.geo = UNKNOWN
            await db.create_session({
                "id": self.id, "ip": self.ip, "started_at": self.started,
                "client_version": self.client_version, "demo": self.demo, **self.geo,
            })
            while True:
                item = await self._queue.get()
                if item is None:
                    break
                ts, etype, data = item
                try:
                    await self._persist(ts, etype, data)
                except Exception:  # noqa: BLE001
                    log.exception("No se pudo guardar el evento %s", etype)
            await self._finish()
        except Exception:  # noqa: BLE001
            log.exception("Worker de sesión %s falló", self.id)
        finally:
            self.ctx.active.discard(self)

    async def _persist(self, ts: float, etype: str, data: dict[str, Any]) -> None:
        db = self.ctx.db
        if etype == "auth":
            await db.update_session(self.id, n_attempts=self.attempts)
        elif etype == "login":
            await db.update_session(self.id, username=self.username, password=self.password,
                                    logged_in=1, n_attempts=self.attempts)
        elif etype == "connect":
            data = {**data, "client_version": self.client_version}
        event_id = await db.add_event(self.id, ts, etype, data)
        if etype != "output":
            self.ctx.bus.publish(self._payload(event_id, ts, etype, data))

    async def _finish(self) -> None:
        ended = time.time()
        facts = analyzer.SessionFacts(
            ip=self.ip, country=self.geo["country"], username=self.username,
            password=self.password, logged_in=self.logged_in, attempts=self.attempts,
            pty=self.pty, exec_mode=self.exec_mode, login_ts=self.login_ts,
            started=self.started, ended=ended, client_version=self.client_version,
            commands=self.commands, downloads=self.downloads, baits=self.baits, probes=self.probes,
            pubkeys=self.pubkeys, protocol=self.protocol, http_via=getattr(self, "http_via", ""),
        )
        result = await analyzer.analyze(facts, self.ctx.llm)
        await self.ctx.db.update_session(
            self.id, ended_at=ended, kind=result["tipo"], intent=result["intencion"],
            risk=result["riesgo"], summary=result["resumen"], ai_summary=int(result["ai"]),
            n_commands=len(self.commands), n_attempts=self.attempts,
            client_version=self.client_version,
        )
        data = {**result, "duration": round(ended - self.started, 1),
                "commands": len(self.commands), "username": self.username}
        event_id = await self.ctx.db.add_event(self.id, ended, "session_end", data)
        self.ctx.bus.publish(self._payload(event_id, ended, "session_end", data))
        log.info("Sesión %s (%s) cerrada: %s · %s · riesgo %s",
                 self.id, self.ip, result["tipo"], result["intencion"], result["riesgo"])

    def _payload(self, event_id: int, ts: float, etype: str, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": event_id, "session_id": self.id, "ts": ts, "type": etype, "data": data,
            "ip": self.ip, "country": self.geo["country"], "cc": self.geo["country_code"],
            "city": self.geo["city"], "lat": self.geo["lat"], "lon": self.geo["lon"],
            "demo": self.demo, "historical": False,
        }

    @property
    def is_local(self) -> bool:
        return is_private(self.real_ip)
