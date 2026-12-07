"""Persistencia en SQLite (aiosqlite, modo WAL): esquema y consultas del dashboard."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import aiosqlite

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id             TEXT PRIMARY KEY,
    ip             TEXT NOT NULL,
    country        TEXT,
    country_code   TEXT,
    city           TEXT,
    lat            REAL,
    lon            REAL,
    started_at     REAL NOT NULL,
    ended_at       REAL,
    username       TEXT,
    password       TEXT,
    client_version TEXT,
    kind           TEXT,            -- bot | humano | escáner
    intent         TEXT,
    risk           INTEGER,
    summary        TEXT,
    ai_summary     INTEGER DEFAULT 0,
    n_commands     INTEGER DEFAULT 0,
    n_attempts     INTEGER DEFAULT 0,
    logged_in      INTEGER DEFAULT 0,
    demo           INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts         REAL NOT NULL,
    type       TEXT NOT NULL,       -- connect, auth, login, command, output, download, session_end
    data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_ts      ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type    ON events(type);
CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_ip    ON sessions(ip);
CREATE INDEX IF NOT EXISTS idx_sessions_cc    ON sessions(country_code);
-- Visitantes del dashboard (demo educativa con aviso previo). Se borran solos tras VISITORS_TTL_HOURS.
CREATE TABLE IF NOT EXISTS visitors (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      REAL NOT NULL,
    ip      TEXT NOT NULL,
    data    TEXT NOT NULL,          -- lo que reporta el navegador
    geo     TEXT NOT NULL           -- lo que se deduce de la IP
);
CREATE INDEX IF NOT EXISTS idx_visitors_ts ON visitors(ts);
"""

# Columnas de la sesión que se exponen junto a cada evento.
_GEO_COLS = "s.ip, s.country, s.country_code, s.city, s.lat, s.lon, s.demo"


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._db: aiosqlite.Connection | None = None

    @property
    def db(self) -> aiosqlite.Connection:
        assert self._db is not None, "Database.init() no se ha llamado"
        return self._db

    async def init(self) -> None:
        self._db = await aiosqlite.connect(self.path)
        self._db.row_factory = aiosqlite.Row
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.execute("PRAGMA synchronous=NORMAL")
        await self._db.executescript(SCHEMA)
        # Sesiones que quedaron abiertas por un reinicio: se cierran.
        await self._db.execute(
            "UPDATE sessions SET ended_at = started_at WHERE ended_at IS NULL"
        )
        # Nombres de país viejos como 'Países Bajos (los)' → 'Países Bajos'.
        from .geo import clean_country
        cur = await self._db.execute("SELECT DISTINCT country_code, country FROM sessions WHERE country LIKE '%(%'")
        for cc, name in await cur.fetchall():
            new = clean_country(cc or "", name)
            await self._db.execute("UPDATE sessions SET country = ? WHERE country_code = ? AND country = ?",
                                   (new, cc, name))
            await self._db.execute("UPDATE sessions SET summary = replace(summary, ?, ?) WHERE summary LIKE ?",
                                   (name, new, f"%{name}%"))
        await self._db.commit()

    async def backup(self, dest: Path) -> None:
        """Copia consistente de la base (API de respaldo de SQLite: segura aunque esté en uso)."""
        await self.db.commit()

        def _copy() -> None:
            src = sqlite3.connect(self.path)
            dst = sqlite3.connect(dest)
            try:
                with dst:
                    src.backup(dst)
            finally:
                dst.close()
                src.close()

        await asyncio.to_thread(_copy)

    async def close(self) -> None:
        if self._db is not None:
            await self._db.close()

    # ------------------------------------------------------------------ escritura
    async def create_session(self, s: dict[str, Any]) -> None:
        await self.db.execute(
            """INSERT OR REPLACE INTO sessions
               (id, ip, country, country_code, city, lat, lon, started_at, client_version, demo)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (s["id"], s["ip"], s.get("country"), s.get("country_code"), s.get("city"),
             s.get("lat"), s.get("lon"), s["started_at"], s.get("client_version"),
             int(bool(s.get("demo")))),
        )
        await self.db.commit()

    async def update_session(self, session_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        await self.db.execute(
            f"UPDATE sessions SET {cols} WHERE id = ?", (*fields.values(), session_id)
        )
        await self.db.commit()

    async def add_event(self, session_id: str, ts: float, etype: str, data: dict[str, Any]) -> int:
        cur = await self.db.execute(
            "INSERT INTO events (session_id, ts, type, data) VALUES (?,?,?,?)",
            (session_id, ts, etype, json.dumps(data, ensure_ascii=False)),
        )
        await self.db.commit()
        return int(cur.lastrowid or 0)

    # ------------------------------------------------------------------ lectura
    async def recent_events(self, limit: int = 100, per_ip: int = 40) -> list[dict[str, Any]]:
        """Historial para el feed: últimos eventos, pero como mucho `per_ip` por atacante.
        Así un bot que repite miles de veces no tapa a todos los demás."""
        cur = await self.db.execute(
            f"""SELECT * FROM (
                    SELECT e.id, e.session_id, e.ts, e.type, e.data, {_GEO_COLS},
                           ROW_NUMBER() OVER (PARTITION BY s.ip ORDER BY e.id DESC) AS rn
                    FROM events e JOIN sessions s ON s.id = e.session_id
                    WHERE e.type NOT IN ('output', 'junk') AND e.id > (SELECT COALESCE(MAX(id), 0) - 20000 FROM events)
                ) WHERE rn <= ? ORDER BY id DESC LIMIT ?""",
            (per_ip, limit),
        )
        rows = await cur.fetchall()
        return [_event_row(r) for r in reversed(rows)]

    async def stats(self) -> dict[str, Any]:
        async def one(sql: str, *args: Any) -> int:
            cur = await self.db.execute(sql, args)
            row = await cur.fetchone()
            return int(row[0] or 0) if row else 0

        async def top(sql: str) -> list[dict[str, Any]]:
            cur = await self.db.execute(sql)
            return [dict(r) for r in await cur.fetchall()]

        # Comandos: se agrupan por su "forma" (sin las cadenas aleatorias que cada bot cambia en cada
        # sesión) y cada IP cuenta UNA vez por forma. Así un bot repitiendo lo mismo no infla nada.
        from .patterns import normalize
        hour = time.time() - 3600
        cur = await self.db.execute(
            "SELECT s.ip, e.ts, json_extract(e.data, '$.cmd') FROM events e "
            "JOIN sessions s ON s.id = e.session_id WHERE e.type = 'command' ORDER BY e.id")
        forms: dict[str, dict[str, Any]] = {}
        recent_pairs: set[tuple[str, str]] = set()
        for ip, ts, cmd in await cur.fetchall():
            cmd = str(cmd or "")
            key = normalize(cmd)
            f = forms.setdefault(key, {"ips": set(), "example": cmd})
            f["ips"].add(ip)
            f["example"] = cmd
            if ts >= hour:
                recent_pairs.add((ip, key))
        cmd_total = sum(len(f["ips"]) for f in forms.values())
        top_cmds = sorted(forms.values(), key=lambda f: -len(f["ips"]))[:50]

        totals = {
            "sessions": await one("SELECT COUNT(*) FROM sessions"),
            "attempts": await one(
                "SELECT COUNT(DISTINCT s.ip || char(31) || COALESCE(json_extract(e.data, '$.username'), '') "
                "|| char(31) || COALESCE(json_extract(e.data, '$.password'), '')) "
                "FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.type = 'auth'"),
            "logins": await one(
                "SELECT COUNT(DISTINCT s.ip || char(31) || COALESCE(json_extract(e.data, '$.username'), '') "
                "|| char(31) || COALESCE(json_extract(e.data, '$.password'), '')) "
                "FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.type = 'login'"),
            "commands": cmd_total,
            "downloads": await one("SELECT COUNT(*) FROM events WHERE type = 'download'"),
            "unique_ips": await one("SELECT COUNT(DISTINCT ip) FROM sessions"),
            "countries": await one(
                "SELECT COUNT(DISTINCT country_code) FROM sessions "
                "WHERE country_code IS NOT NULL AND country_code NOT IN ('', 'LO', 'XX')"
            ),
        }
        last_hour = {
            "sessions": await one("SELECT COUNT(*) FROM sessions WHERE started_at >= ?", hour),
            "attempts": await one(
                "SELECT COUNT(DISTINCT s.ip || char(31) || COALESCE(json_extract(e.data, '$.username'), '') "
                "|| char(31) || COALESCE(json_extract(e.data, '$.password'), '')) "
                "FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.type = 'auth' AND e.ts >= ?", hour),
            "logins": await one(
                "SELECT COUNT(DISTINCT s.ip || char(31) || COALESCE(json_extract(e.data, '$.username'), '') "
                "|| char(31) || COALESCE(json_extract(e.data, '$.password'), '')) "
                "FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.type = 'login' AND e.ts >= ?", hour),
            "commands": len(recent_pairs),
            "unique_ips": await one("SELECT COUNT(DISTINCT ip) FROM sessions WHERE started_at >= ? AND ip NOT IN "
                                    "(SELECT ip FROM sessions WHERE started_at < ?)", hour, hour),
            "countries": await one("SELECT COUNT(DISTINCT country_code) FROM sessions WHERE started_at >= ? AND "
                                   "country_code NOT IN (SELECT country_code FROM sessions WHERE started_at < ? "
                                   "AND country_code IS NOT NULL)", hour, hour),
        }
        return {
            "totals": totals,
            "last_hour": last_hour,
            "top_passwords": await top(
                """SELECT json_extract(e.data, '$.password') AS value, COUNT(DISTINCT s.ip) AS count
                   FROM events e JOIN sessions s ON s.id = e.session_id
                   WHERE e.type = 'auth' AND json_extract(e.data, '$.password') IS NOT NULL GROUP BY value
                   ORDER BY count DESC LIMIT 50"""
            ),
            "top_usernames": await top(
                """SELECT json_extract(e.data, '$.username') AS value, COUNT(DISTINCT s.ip) AS count
                   FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.type = 'auth' GROUP BY value
                   ORDER BY count DESC LIMIT 50"""
            ),
            "top_countries": await top(
                """SELECT country_code AS code, country AS value, COUNT(*) AS count
                   FROM sessions WHERE country_code IS NOT NULL
                   GROUP BY country_code ORDER BY count DESC LIMIT 50"""
            ),
            "top_commands": [{"value": f["example"], "count": len(f["ips"])} for f in top_cmds],
            "recent_sessions": await top(
                """SELECT id, ip, country, country_code, city, started_at, ended_at,
                          username, password, client_version, kind, intent, risk, summary,
                          ai_summary, n_commands, n_attempts, demo,
                          (SELECT COUNT(*) FROM events e
                           WHERE e.session_id = sessions.id AND e.type = 'bait') AS baits
                   FROM sessions WHERE logged_in = 1
                   ORDER BY started_at DESC LIMIT 20"""
            ),
        }

    async def list_sessions(self, limit: int = 500, per_ip: int = 25, per_ip_top: int = 10) -> list[dict[str, Any]]:
        """Sesiones recientes con las señales que alimentan los filtros (peligro e "interesantes").

        Un solo bot puede abrir cientos de sesiones idénticas; si se tomaran "las últimas N" a secas,
        taparía todo lo demás. Por eso de cada IP se toman sólo sus `per_ip` sesiones más recientes
        más sus `per_ip_top` de mayor riesgo, y se informa cuántas tiene en total (`ip_total`).
        """
        cur = await self.db.execute(
            """SELECT s.id, s.ip, s.country, s.country_code, s.city, s.started_at, s.ended_at,
                      s.username, s.password, s.client_version, s.kind, s.intent, s.risk, s.summary,
                      s.ai_summary, s.n_commands, s.n_attempts, s.logged_in, s.demo,
                      SUM(e.type = 'bait') AS baits,
                      SUM(e.type = 'download') AS downloads,
                      SUM(e.type = 'pubkey') AS pubkeys,
                      SUM(e.type = 'auth' AND json_extract(e.data, '$.probe') = 1) AS probes,
                      SUM(e.type = 'command' AND (json_extract(e.data, '$.cmd') LIKE '%passwd%'
                                                  OR json_extract(e.data, '$.cmd') LIKE '[tecleó en%')) AS passwd_changes,
                      MAX(CASE WHEN e.type = 'connect' THEN json_extract(e.data, '$.protocol') END) AS protocol,
                      s.ip_total
               FROM (SELECT * FROM (
                       SELECT *,
                              ROW_NUMBER() OVER (PARTITION BY ip ORDER BY started_at DESC) AS rn_new,
                              ROW_NUMBER() OVER (PARTITION BY ip ORDER BY risk DESC, started_at DESC) AS rn_risk,
                              COUNT(*) OVER (PARTITION BY ip) AS ip_total
                       FROM sessions)
                     WHERE rn_new <= ? OR rn_risk <= ?
                     ORDER BY started_at DESC LIMIT ?) s
               LEFT JOIN events e ON e.session_id = s.id
               GROUP BY s.id ORDER BY s.started_at DESC""",
            (per_ip, per_ip_top, limit),
        )
        rows = [dict(r) for r in await cur.fetchall()]
        # Primer ataque de cada país (en toda la historia): "país nuevo".
        cur = await self.db.execute(
            # Una sola pasada con ROW_NUMBER (la versión con subconsulta correlacionada tardaba >60 s
            # con 20 mil sesiones y saturaba el CPU).
            "SELECT country_code, id FROM (SELECT country_code, id, ROW_NUMBER() OVER "
            "(PARTITION BY country_code ORDER BY started_at) AS rn FROM sessions WHERE country_code IS NOT NULL) "
            "WHERE rn = 1"
        )
        first_of_country = {r["id"] for r in await cur.fetchall()}
        for r in rows:
            r["reasons"] = _interesting_reasons(r, r["id"] in first_of_country)
            # "Primer ataque de su país" y "entró por Telnet" se muestran, pero son muy comunes:
            # por sí solos no hacen interesante a una sesión.
            r["interesting"] = any(not x.startswith(("🌍", "📟")) for x in r["reasons"])
        return rows

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        cur = await self.db.execute("SELECT * FROM sessions WHERE id = ?", (session_id,))
        row = await cur.fetchone()
        if row is None:
            return None
        session = dict(row)
        cur = await self.db.execute(
            "SELECT id, ts, type, data FROM events WHERE session_id = ? ORDER BY id LIMIT 5000",
            (session_id,),
        )
        session["events"] = [
            {"id": r["id"], "ts": r["ts"], "type": r["type"], "data": json.loads(r["data"])}
            for r in await cur.fetchall()
        ]
        return session

    async def family_inputs(self, days: int = 60) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
        """Sesiones con acceso (o con peticiones registradas) y sus comandos, para agrupar familias."""
        since = time.time() - days * 86400
        cur = await self.db.execute(
            # Protocolo con un JOIN usando el índice por sesión (la subconsulta por fila elegía el índice
            # por tipo y recorría todas las conexiones para cada sesión: >40 s con 20 mil sesiones).
            """SELECT s.id, s.ip, s.country, s.country_code, s.started_at, s.risk,
                      MAX(json_extract(e.data, '$.protocol')) AS protocol
               FROM sessions s
               LEFT JOIN events e INDEXED BY idx_events_session ON e.session_id = s.id AND e.type = 'connect'
               WHERE s.demo = 0 AND s.started_at >= ? AND (s.logged_in = 1 OR s.n_commands > 0)
               GROUP BY s.id""",
            (since,),
        )
        rows = [dict(r) for r in await cur.fetchall()]
        cur = await self.db.execute(
            """SELECT e.session_id, json_extract(e.data, '$.cmd') AS cmd FROM events e
               JOIN sessions s ON s.id = e.session_id
               WHERE e.type IN ('command', 'request') AND s.demo = 0 AND s.started_at >= ? ORDER BY e.id""",
            (since,),
        )
        cmds: dict[str, list[str]] = {}
        for r in await cur.fetchall():
            cmds.setdefault(r["session_id"], []).append(str(r["cmd"] or ""))
        return rows, cmds

    async def heatmap_inputs(self, days: int = 30) -> list[tuple[float, str, str]]:
        cur = await self.db.execute(
            "SELECT started_at, country_code, country FROM sessions WHERE demo = 0 AND started_at >= ?",
            (time.time() - days * 86400,),
        )
        return [(float(r[0]), r[1] or "", r[2] or "") for r in await cur.fetchall()]

    async def recent_logins(self, hours: float = 24) -> list[tuple[str, str, str, float]]:
        """(ip, usuario, contraseña, ts) de los accesos recientes, del más viejo al más nuevo.
        Sirve para que las contraseñas "válidas" de cada IP sobrevivan a un reinicio."""
        cur = await self.db.execute(
            "SELECT s.ip, json_extract(e.data, '$.username'), json_extract(e.data, '$.password'), e.ts "
            "FROM events e JOIN sessions s ON s.id = e.session_id "
            "WHERE e.type = 'login' AND e.ts >= ? AND COALESCE(json_extract(e.data, '$.protocol'), 'ssh') "
            "IN ('ssh', 'telnet') ORDER BY e.id",
            (time.time() - hours * 3600,),
        )
        return [(r[0], str(r[1] or ""), str(r[2] or ""), float(r[3])) for r in await cur.fetchall()]

    async def first_seen(self) -> float | None:
        cur = await self.db.execute("SELECT MIN(started_at) FROM sessions WHERE demo = 0")
        row = await cur.fetchone()
        return float(row[0]) if row and row[0] else None

    async def attackers(self, days: int | None = 30, limit: int = 300) -> list[dict[str, Any]]:
        """Un registro por IP atacante con ubicación y hasta dónde llegó (para el mapa).
        days=None: desde el principio (modo "Todos")."""
        since = 0.0 if days is None else time.time() - days * 86400
        cur = await self.db.execute(
            """WITH last AS (
                   SELECT ip, id, kind, intent, username, password,
                          -- La sesión "representativa" de la IP: la más reciente en la que hizo algo
                          -- (comandos > acceso > cualquiera), para que "Ver replay" muestre lo jugoso.
                          ROW_NUMBER() OVER (PARTITION BY ip ORDER BY (n_commands > 0) DESC, logged_in DESC,
                                             started_at DESC) AS rn
                   FROM sessions WHERE started_at >= ?
               ),
               dl AS (
                   SELECT s.ip, COUNT(*) AS n FROM events e JOIN sessions s ON s.id = e.session_id
                   WHERE e.type = 'download' AND s.started_at >= ? GROUP BY s.ip
               ),
               cmd AS (
                   SELECT s.ip, COUNT(*) AS n FROM events e JOIN sessions s ON s.id = e.session_id
                   WHERE e.type = 'command' AND s.started_at >= ? GROUP BY s.ip
               ),
               bt AS (
                   SELECT s.ip, COUNT(*) AS n FROM events e JOIN sessions s ON s.id = e.session_id
                   WHERE e.type = 'bait' AND s.started_at >= ? GROUP BY s.ip
               )
               SELECT s.ip, MAX(s.country) AS country, MAX(s.country_code) AS country_code,
                      MAX(s.city) AS city, MAX(s.lat) AS lat, MAX(s.lon) AS lon,
                      MAX(s.started_at) AS last_seen, COUNT(*) AS sessions,
                      SUM(s.n_attempts) AS attempts, MAX(s.logged_in) AS logged_in,
                      MAX(s.risk) AS risk, MAX(s.demo) AS demo,
                      COALESCE(MAX(cmd.n), 0) AS commands, COALESCE(MAX(dl.n), 0) AS downloads,
                      COALESCE(MAX(bt.n), 0) AS baits,
                      MAX(last.id) AS last_session, MAX(last.kind) AS kind, MAX(last.intent) AS intent,
                      MAX(last.username) AS username, MAX(last.password) AS password
               FROM sessions s
               LEFT JOIN last ON last.ip = s.ip AND last.rn = 1
               LEFT JOIN dl ON dl.ip = s.ip
               LEFT JOIN cmd ON cmd.ip = s.ip
               LEFT JOIN bt ON bt.ip = s.ip
               WHERE s.started_at >= ? AND s.lat IS NOT NULL
               GROUP BY s.ip ORDER BY last_seen DESC LIMIT ?""",
            (since, since, since, since, since, limit),
        )
        return [dict(r) for r in await cur.fetchall()]

    # ------------------------------------------------------------------ visitantes
    async def add_visitor(self, ip: str, data: dict[str, Any], geo: dict[str, Any],
                          ttl_hours: float, max_rows: int = 1000) -> int:
        now = time.time()
        await self.db.execute("DELETE FROM visitors WHERE ts < ?", (now - ttl_hours * 3600,))
        cur = await self.db.execute(
            "INSERT INTO visitors (ts, ip, data, geo) VALUES (?,?,?,?)",
            (now, ip, json.dumps(data, ensure_ascii=False), json.dumps(geo, ensure_ascii=False)),
        )
        await self.db.execute(
            "DELETE FROM visitors WHERE id NOT IN (SELECT id FROM visitors ORDER BY id DESC LIMIT ?)",
            (max_rows,),
        )
        await self.db.commit()
        return int(cur.lastrowid or 0)

    async def list_visitors(self, ttl_hours: float, limit: int = 300) -> list[dict[str, Any]]:
        cur = await self.db.execute(
            "SELECT id, ts, ip, data, geo FROM visitors WHERE ts >= ? ORDER BY id DESC LIMIT ?",
            (time.time() - ttl_hours * 3600, limit),
        )
        return [
            {"id": r["id"], "ts": r["ts"], "ip": r["ip"],
             "data": json.loads(r["data"]), "geo": json.loads(r["geo"])}
            for r in await cur.fetchall()
        ]

    async def update_visitor_behavior(self, vid: int, ip: str, behavior: dict[str, Any]) -> None:
        """Sólo el mismo navegador (misma IP) puede actualizar su propio registro."""
        await self.db.execute(
            "UPDATE visitors SET data = json_set(data, '$.behavior', json(?)) WHERE id = ? AND ip = ?",
            (json.dumps(behavior, ensure_ascii=False), vid, ip),
        )
        await self.db.commit()

    async def clear_visitors(self) -> None:
        await self.db.execute("DELETE FROM visitors")
        await self.db.commit()

    async def blocklist(self, days: int = 30) -> list[str]:
        """IPs vistas en los últimos N días (excluye sesiones de demo e IPs locales)."""
        since = time.time() - days * 86400
        cur = await self.db.execute(
            """SELECT DISTINCT ip FROM sessions
               WHERE started_at >= ? AND demo = 0
                 AND (country_code IS NULL OR country_code != 'LO')
               ORDER BY ip""",
            (since,),
        )
        return [r[0] for r in await cur.fetchall()]


def _interesting_reasons(r: dict[str, Any], first_of_country: bool) -> list[str]:
    """Por qué una sesión es peculiar (para el filtro ✨ Interesantes). Vacío = sesión común."""
    reasons: list[str] = []
    duration = (r["ended_at"] or r["started_at"]) - r["started_at"]
    if r.get("baits"):
        reasons.append("🪤 cayó en cebos")
    if r.get("kind") == "humano":
        reasons.append("🧑 parece humano")
    if r.get("downloads"):
        reasons.append("⬇ bajó malware")
    if r.get("probes") or "detección de honeypot" in (r.get("intent") or ""):
        reasons.append("🧪 prueba anti-honeypot")
    if r.get("pubkeys"):
        reasons.append("🔑 usó llave SSH")
    if r.get("protocol") == "telnet":
        reasons.append("📟 entró por Telnet")
    if r.get("passwd_changes"):
        reasons.append("🔐 cambió contraseñas")
    if (r.get("n_commands") or 0) >= 15:
        reasons.append(f"💬 {r['n_commands']} comandos")
    if duration >= 120 and r.get("logged_in"):
        reasons.append(f"⏱ {int(duration // 60)} min adentro")
    if "persistencia" in (r.get("intent") or ""):
        reasons.append("📌 intentó quedarse")
    if "cripto" in (r.get("intent") or "") or "minería" in (r.get("intent") or ""):
        reasons.append("🪙 buscaba cripto")
    if first_of_country and r.get("country_code") not in (None, "", "XX", "LO"):
        reasons.append("🌍 primer ataque de su país")
    return reasons


def _event_row(r: aiosqlite.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "session_id": r["session_id"],
        "ts": r["ts"],
        "type": r["type"],
        "data": json.loads(r["data"]),
        "ip": r["ip"],
        "country": r["country"],
        "cc": r["country_code"],
        "city": r["city"],
        "lat": r["lat"],
        "lon": r["lon"],
        "demo": bool(r["demo"]),
    }
