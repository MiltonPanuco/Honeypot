"""Punto de entrada: SSH falso + API/dashboard en el mismo event loop."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path

import uvicorn

from .bus import EventBus
from .config import load_settings
from .db import Database
from .fake_fs import FakeFS, load_honeytokens
from .geo import GeoResolver
from .llm import LLMClient
from .session import AppContext
from .ssh_server import start_ssh_server
from .telnet_server import start_telnet_server
from . import traps
from .web import create_app


async def backup_loop(db: Database, folder: Path, every_hours: float, keep: int) -> None:
    """Respaldo automático de la base cada N horas; conserva los últimos `keep` archivos."""
    log = logging.getLogger("flytrap.backup")
    folder.mkdir(parents=True, exist_ok=True)
    await asyncio.sleep(120)                       # el primero, 2 min después de arrancar
    while True:
        try:
            dest = folder / f"flytrap-{time.strftime('%Y%m%d-%H%M')}.db"
            await db.backup(dest)
            old = sorted(folder.glob("flytrap-*.db"))[:-keep]
            for f in old:
                f.unlink(missing_ok=True)
            log.info("Respaldo creado: %s", dest.name)
        except Exception:  # noqa: BLE001
            log.exception("No se pudo crear el respaldo")
        await asyncio.sleep(every_hours * 3600)


async def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    log = logging.getLogger("flytrap")

    settings = load_settings()
    db = Database(settings.db_path)
    await db.init()
    ctx = AppContext(
        settings=settings,
        db=db,
        bus=EventBus(),
        geo=GeoResolver(settings.data_dir),
        llm=LLMClient(settings),
        fs_template=FakeFS.template(load_honeytokens(settings.data_dir)),
    )
    # Contraseñas "válidas" por IP de las últimas 24 h: sin esto, cada reinicio (p. ej. un despliegue)
    # le regalaba a cada bot una contraseña nueva y se rompía la coherencia.
    for ip, user, pwd, ts in await db.recent_logins(24):
        creds = ctx.creds_by_ip.setdefault(ip, {})
        if user not in creds and len(creds) < 2:
            creds[user] = (pwd, ts)
    log.info("Credenciales restauradas para %d IPs", len(ctx.creds_by_ip))

    backups = asyncio.create_task(backup_loop(
        db, settings.data_dir / "backups",
        every_hours=float(os.environ.get("BACKUP_HOURS", "6")), keep=int(os.environ.get("BACKUP_KEEP", "28")),
    ))
    ssh = await start_ssh_server(ctx)
    log.info("SSH falso escuchando en %s:%s (banner SSH-2.0-%s)",
             settings.ssh_host, settings.ssh_port, settings.ssh_version)
    telnet = None
    if settings.telnet_enabled:
        telnet = await start_telnet_server(ctx)
        log.info("Telnet falso escuchando en %s:%s", settings.ssh_host, settings.telnet_port)
    extra_servers = []
    for name, port, handler in (("Redis", settings.redis_port, traps.handle_redis),
                                ("MySQL", settings.mysql_port, traps.handle_mysql)):
        if port:
            srv = await asyncio.start_server(lambda r, w, h=handler: h(ctx, r, w), settings.ssh_host, port,
                                             reuse_address=True)
            extra_servers.append(srv)
            log.info("%s falso escuchando en %s:%s", name, settings.ssh_host, port)
    log.info("LLM: %s%s · DEMO_MODE=%s", settings.llm_provider,
             f" ({settings.llm_model})" if settings.llm_enabled else " (desactivado)",
             settings.demo_mode)

    config = uvicorn.Config(
        create_app(ctx), host=settings.web_host, port=settings.web_port,
        log_level="warning", ws_ping_interval=20,
        # Sólo se publica el puerto 8000 hacia Caddy, así que puede confiar en su X-Forwarded-For.
        proxy_headers=settings.trust_proxy, forwarded_allow_ips="*" if settings.trust_proxy else None,
        server_header=False,      # el header "Server" lo pone web.py (finge ser nginx)
    )
    server = uvicorn.Server(config)
    path = f"/{settings.dashboard_token}/" if settings.dashboard_token else "/"
    log.info("Dashboard en http://%s:%s%s", settings.web_host, settings.web_port, path)
    try:
        await server.serve()
    finally:
        backups.cancel()
        ssh.close()
        if telnet is not None:
            telnet.close()
        for srv in extra_servers:
            srv.close()
        for s in list(ctx.active):
            s.close()
        await asyncio.sleep(0.5)
        await ctx.llm.close()
        await ctx.geo.close()
        await db.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
