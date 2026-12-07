"""API REST + WebSocket + dashboard estático (FastAPI).

Si DASHBOARD_TOKEN está definido, todo el dashboard vive en /<token>/ (ruta secreta) y la
raíz de la IP muestra la página por defecto de nginx: quien abra la IP en un navegador
(atacantes, Shodan, Censys…) no descubre que esto es una trampa ni ve ningún dato.
"""
from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import logging
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import patterns, traps
from .geo import is_private
from .session import AppContext

log = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
FAKE_SERVER = "nginx/1.18.0 (Ubuntu)"

NGINX_WELCOME = """<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
    body {
        width: 35em;
        margin: 0 auto;
        font-family: Tahoma, Verdana, Arial, sans-serif;
    }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
"""

NGINX_404 = """<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>
"""


def create_app(ctx: AppContext) -> FastAPI:
    app = FastAPI(title="flytrap", docs_url=None, redoc_url=None, openapi_url=None)
    s = ctx.settings
    prefix = f"/{s.dashboard_token}" if s.dashboard_token else ""
    # Base HTTPS a la que se redirige la ruta secreta si alguien entra por http:// (sale de PUBLIC_URL).
    https_base = ""
    if s.public_url.startswith("https://"):
        https_base = "/".join(s.public_url.split("/")[:3])        # https://52-237-165-124.sslip.io
    router = APIRouter(prefix=prefix)

    http_trap = traps.HttpTrap(ctx)
    tpl_env = (ctx.fs_template.get("/opt/app/.env") or None)
    fake_env = tpl_env.content if tpl_env else "APP_ENV=production\n"
    gc = ctx.fs_template.get("/home/deploy/.git-credentials")
    gh_token = re.search(r"ghp_\w+", gc.content).group(0) if gc and re.search(r"ghp_\w+", gc.content) else "ghp_x"

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "0.0.0.0"

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        # Trampa web: todo lo que llega FUERA de la ruta secreta (y no es "/" o el favicon) es un
        # escáner o un atacante buscando paneles y archivos olvidados. Se registra como sesión "http".
        path0 = request.url.path
        # (Las IPs privadas/locales, p. ej. el healthcheck de Docker, no son atacantes: no se registran.)
        if (prefix and not path0.startswith(prefix) and path0 not in traps.BORING
                and not is_private(client_ip(request))):
            full = path0 + (f"?{request.url.query}" if request.url.query else "")
            http_trap.request(client_ip(request), request.method[:10], full[:400],
                              request.headers.get("user-agent", "")[:200],
                              host=request.headers.get("host", "")[:120],
                              scheme=request.headers.get("x-forwarded-proto", request.url.scheme)[:8])
        # La ruta secreta NUNCA por HTTP sin cifrar: en un WiFi compartido cualquiera podría leerla.
        if (prefix and https_base and request.url.path.startswith(prefix)
                and request.headers.get("x-forwarded-proto", "https") == "http"):
            target = https_base + request.url.path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(target, status_code=308)
        resp = await call_next(request)
        resp.headers["Server"] = FAKE_SERVER
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        path = request.url.path
        if path.startswith(f"{prefix}/api/"):
            resp.headers["Cache-Control"] = "no-store"
        elif path.startswith(prefix or "/"):
            resp.headers["Cache-Control"] = "no-cache"   # revalida con ETag: siempre la última versión
        if prefix:
            resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        return resp

    # Cualquier ruta inexistente responde como un nginx real.
    @app.exception_handler(StarletteHTTPException)
    async def not_found(request: Request, exc: StarletteHTTPException):  # type: ignore[no-untyped-def]
        if exc.status_code == 404:
            return HTMLResponse(NGINX_404, status_code=404)
        return PlainTextResponse(str(exc.detail), status_code=exc.status_code)

    if prefix:
        @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)   # nginx responde HEAD con 200
        async def decoy() -> HTMLResponse:
            return HTMLResponse(NGINX_WELCOME)

        @app.get(prefix, include_in_schema=False)
        async def add_slash() -> RedirectResponse:
            return RedirectResponse(f"{prefix}/")

        # ------------------------------------------------ paneles y archivos falsos (trampa web)
        async def form(request: Request) -> dict[str, str]:
            body = (await request.body())[:16_000].decode("utf-8", "replace")
            return {k: v[0] for k, v in parse_qs(body).items()}

        def ua(request: Request) -> str:
            return request.headers.get("user-agent", "")[:200]

        @app.get("/wp-login.php", include_in_schema=False)
        async def wp_login_page() -> HTMLResponse:
            return HTMLResponse(traps.WP_LOGIN.format(error="", user=""))

        @app.post("/wp-login.php", include_in_schema=False)
        async def wp_login(request: Request) -> HTMLResponse:
            f = await form(request)
            user, pwd = f.get("log", ""), f.get("pwd", "")
            http_trap.login(client_ip(request), ua(request), "WordPress", user, pwd)
            await asyncio.sleep(1.0)
            err = ('<div id="login_error"><strong>Error:</strong> la contraseña que has introducido para el '
                   f'nombre de usuario <strong>{html.escape(user[:60])}</strong> no es correcta.</div>')
            return HTMLResponse(traps.WP_LOGIN.format(error=err, user=html.escape(user[:60], quote=True)))

        @app.get("/wp-admin", include_in_schema=False)
        @app.get("/wp-admin/", include_in_schema=False)
        async def wp_admin() -> RedirectResponse:
            return RedirectResponse("/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1", status_code=302)

        @app.api_route("/xmlrpc.php", methods=["GET", "POST"], include_in_schema=False)
        async def xmlrpc(request: Request) -> PlainTextResponse:
            if request.method == "GET":
                return PlainTextResponse("XML-RPC server accepts POST requests only.", status_code=405)
            body = (await request.body())[:64_000].decode("utf-8", "replace")
            vals = re.findall(r"<string>([^<]{0,128})</string>", body)
            for i in range(0, min(len(vals), 40) - 1, 2):              # wp.getUsersBlogs usuario/contraseña
                http_trap.login(client_ip(request), ua(request), "WordPress XML-RPC", vals[i], vals[i + 1])
            return PlainTextResponse(
                '<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse><fault><value><struct>'
                "<member><name>faultCode</name><value><int>403</int></value></member>"
                "<member><name>faultString</name><value><string>Nombre de usuario o contraseña incorrectos."
                "</string></value></member></struct></value></fault></methodResponse>",
                media_type="text/xml")

        pma_paths = ["/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/myadmin/", "/phpmyadmin/index.php"]

        async def pma_page() -> HTMLResponse:
            return HTMLResponse(traps.PMA_LOGIN.format(error="", user=""))

        async def pma_login(request: Request) -> HTMLResponse:
            f = await form(request)
            user, pwd = f.get("pma_username", ""), f.get("pma_password", "")
            http_trap.login(client_ip(request), ua(request), "phpMyAdmin", user, pwd)
            await asyncio.sleep(0.8)
            err = ('<div class="error">#1045 - Access denied for user '
                   f"'{html.escape(user[:60])}'@'localhost' (using password: YES)</div>")
            return HTMLResponse(traps.PMA_LOGIN.format(error=err, user=html.escape(user[:60], quote=True)))

        for pth in pma_paths:
            app.add_api_route(pth, pma_page, methods=["GET"], include_in_schema=False)
            app.add_api_route(pth, pma_login, methods=["POST"], include_in_schema=False)

        @app.get("/.env", include_in_schema=False)
        async def dot_env(request: Request) -> PlainTextResponse:
            http_trap.bait(client_ip(request), ua(request), "/.env", "Archivo .env público (vía web)")
            return PlainTextResponse(fake_env)

        @app.get("/.git/config", include_in_schema=False)
        async def git_config(request: Request) -> PlainTextResponse:
            http_trap.bait(client_ip(request), ua(request), "/.git/config", "Repositorio .git expuesto (vía web)")
            return PlainTextResponse(traps.GIT_CONFIG.format(gh_token=gh_token))

    @router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @router.get("/api/config")
    async def config() -> dict:
        return {
            "lat": s.server_lat, "lon": s.server_lon, "label": s.server_label,
            "hostname": s.hostname, "public_url": s.public_url,
            "llm": s.llm_provider if s.llm_enabled else "none", "demo": s.demo_mode,
        }

    @router.get("/api/stats")
    async def stats() -> JSONResponse:
        data = dict(await cached("stats", ctx.db.stats, ttl=5))
        data["live"] = {
            "active_sessions": len(ctx.active),
            "llm_used_today": ctx.llm.used_today,
            "llm_budget": s.llm_daily_budget if s.llm_enabled else 0,
            "server_time": time.time(),
            "first_seen": await ctx.db.first_seen(),     # cuándo empezó a recibir ataques
        }
        return JSONResponse(data)

    @router.get("/api/sessions")
    async def sessions_list() -> JSONResponse:
        return JSONResponse(await cached("sessions", ctx.db.list_sessions, ttl=5))

    @router.get("/api/sessions/{session_id}")
    async def session(session_id: str) -> JSONResponse:
        if not session_id.isalnum() or len(session_id) > 32:
            raise HTTPException(404)
        data = await ctx.db.get_session(session_id)
        if data is None:
            raise HTTPException(404)
        return JSONResponse(data)

    # Familias y mapa de calor: cálculo sobre todo el historial, se cachea 60 s.
    cache: dict[str, tuple[float, Any]] = {}
    inflight: dict[str, asyncio.Future[Any]] = {}

    async def cached(key: str, fn, ttl: float = 60) -> Any:  # type: ignore[no-untyped-def]
        """Caché corta + una sola consulta a la vez por clave: aunque 30 personas tengan el panel
        abierto (p. ej. en la expo), la base de datos hace el trabajo una vez, no 30."""
        hit = cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        if key in inflight:
            return await asyncio.shield(inflight[key])
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        inflight[key] = fut
        try:
            value = await fn()
            cache[key] = (time.time(), value)
            fut.set_result(value)
            return value
        except Exception as exc:
            fut.set_exception(exc)
            fut.exception()                       # marcado como leído (evita el aviso de asyncio)
            raise
        finally:
            inflight.pop(key, None)

    @router.get("/api/families")
    async def families() -> JSONResponse:
        async def calc() -> Any:
            rows, cmds = await ctx.db.family_inputs()
            return patterns.build_families(rows, cmds)
        return JSONResponse(await cached("families", calc))

    @router.get("/api/heatmap")
    async def heatmap(tz: int = -360) -> JSONResponse:
        tz = max(-720, min(840, tz))
        async def calc() -> Any:
            return patterns.build_heatmap(await ctx.db.heatmap_inputs(), tz)
        return JSONResponse(await cached(f"heat{tz}", calc))

    @router.get("/api/attackers")
    async def attackers(limit: int = 50, all: bool = False) -> JSONResponse:
        # "Últimos 50" (por defecto) o "Todos" (desde el primer ataque, hasta 5000 IPs).
        n = max(1, min(limit, 5000))
        return JSONResponse(await ctx.db.attackers(days=None if all else 30, limit=n))

    # ---------------------------------------------- visitantes (demo educativa, avisada)
    @router.post("/api/visit")
    async def visit(request: Request) -> JSONResponse:
        raw = await request.body()
        if len(raw) > 16_000:
            raise HTTPException(413)
        try:
            data = _clean(json.loads(raw or b"{}"))
        except ValueError:
            raise HTTPException(400) from None
        ip = request.client.host if request.client else "0.0.0.0"
        geo = await ctx.geo.lookup_detailed(ip)
        vid = await ctx.db.add_visitor(ip, data if isinstance(data, dict) else {}, geo,
                                       s.visitors_ttl_hours)
        ctx.bus.publish({"type": "visit", "ts": time.time(), "historical": False})
        return JSONResponse({"id": vid, "ip": ip, "geo": geo})

    @router.post("/api/visit/{vid}/behavior")
    async def visit_behavior(vid: int, request: Request) -> JSONResponse:
        raw = await request.body()
        if len(raw) > 4000:
            raise HTTPException(413)
        try:
            data = _clean(json.loads(raw or b"{}"))
        except ValueError:
            raise HTTPException(400) from None
        ip = request.client.host if request.client else ""
        if isinstance(data, dict):
            await ctx.db.update_visitor_behavior(vid, ip, data)
        return JSONResponse({"ok": True})

    @router.get("/api/visitors")
    async def visitors(request: Request) -> JSONResponse:
        me = request.client.host if request.client else ""
        rows = await ctx.db.list_visitors(s.visitors_ttl_hours)
        # ¿Cuántas veces entró el mismo dispositivo? (reconocido por su huella, aunque cambie de red o use incógnito)
        fps: dict[str, int] = {}
        for r in rows:
            fp = str(r["data"].get("fp") or "")
            if fp:
                fps[fp] = fps.get(fp, 0) + 1
        for r in rows:
            r["fp_visits"] = fps.get(str(r["data"].get("fp") or ""), 1)
            r["me"] = r["ip"] == me
            if not r["me"]:
                r["ip"] = _mask_ip(r["ip"])
            r["geo"].pop("lat", None)        # coordenadas: no hacen falta para la demo
            r["geo"].pop("lon", None)
            r["geo"].pop("zip", None)
        return JSONResponse({"ttl_hours": s.visitors_ttl_hours, "visitors": rows})

    @router.delete("/api/visitors")
    async def clear_visitors() -> JSONResponse:
        await ctx.db.clear_visitors()
        return JSONResponse({"ok": True})

    @router.get("/api/blocklist.txt", response_class=PlainTextResponse)
    async def blocklist() -> PlainTextResponse:
        ips = await ctx.db.blocklist(30)
        header = (
            "# flytrap — IPs que intentaron entrar por SSH en los últimos 30 días\n"
            f"# Generado: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} · {len(ips)} IPs\n"
        )
        return PlainTextResponse(header + "\n".join(ips) + "\n")

    @router.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        queue = ctx.bus.subscribe()
        try:
            for ev in await ctx.db.recent_events(400):
                ev["historical"] = True
                await socket.send_json(ev)
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=25)
                    await socket.send_json(ev)
                except asyncio.TimeoutError:
                    await socket.send_json({"type": "ping", "ts": time.time()})
        except (WebSocketDisconnect, RuntimeError, ConnectionError):
            pass
        finally:
            ctx.bus.unsubscribe(queue)

    app.include_router(router)
    app.mount(f"{prefix}/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


def _mask_ip(ip: str) -> str:
    """189.195.206.67 -> 189.195.206.x  ·  IPv6: sólo el prefijo /48."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if addr.version == 4:
        return ".".join(ip.split(".")[:3]) + ".x"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address) + "…"


def _clean(value: object, depth: int = 0) -> object:
    """Acepta sólo datos simples y acotados de lo que manda el navegador."""
    if depth > 3:
        return None
    if isinstance(value, dict):
        return {str(k)[:40]: _clean(v, depth + 1) for k, v in list(value.items())[:60]}
    if isinstance(value, list):
        return [_clean(v, depth + 1) for v in value[:20]]
    if isinstance(value, str):
        return value[:300]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:100]
