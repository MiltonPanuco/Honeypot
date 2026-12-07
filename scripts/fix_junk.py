"""Reclasifica sesiones "basura" guardadas antes del arreglo: escáneres de otro protocolo que mandaban
bytes binarios al puerto Telnet y que, por un bug, se contaban como logins y comandos.

NO borra nada: crea un respaldo y cambia el tipo de esos eventos a 'junk' (fuera de las estadísticas).
Uso (dentro del contenedor):  python scripts/fix_junk.py
"""
import json
import os
import re
import sqlite3
import sys
import time

DB = sys.argv[1] if len(sys.argv) > 1 else "/data/flytrap.db"
BACKUPS = os.path.join(os.path.dirname(DB), "backups")
os.makedirs(BACKUPS, exist_ok=True)


OTHER_PROTOCOL = re.compile(
    r"^(JDWP-Handshake|(GET|HEAD|POST|OPTIONS|PUT|CONNECT|PRI) \S* ?HTTP/\d|SSH-\d\.\d-|Cookie: mstshash=|"
    r"\*\d+\r?$|\$\d+\r?$|PING\r?$|HELP\r?$|STATS\r?$|stats\r?$|EHLO |HELO )")


def is_junk(text: str) -> bool:
    text = text or ""
    return (any((ord(c) < 32 and c != "\t") or c == "�" or 0x7f <= ord(c) < 0xa0 for c in text)
            or bool(OTHER_PROTOCOL.match(text)))


src = sqlite3.connect(DB)
backup = os.path.join(BACKUPS, f"antes-limpieza-{time.strftime('%Y%m%d-%H%M%S')}.db")
dst = sqlite3.connect(backup)
with dst:
    src.backup(dst)
dst.close()
print("respaldo:", backup)

db = src
changed_events = 0
for eid, etype, data in db.execute(
        "SELECT id, type, data FROM events WHERE type IN ('auth', 'login', 'command', 'output')").fetchall():
    d = json.loads(data)
    vals = [d.get("username", ""), d.get("password", ""), d.get("cmd", "")]
    if any(is_junk(str(v)) for v in vals if v):
        db.execute("UPDATE events SET type = 'junk' WHERE id = ?", (eid,))
        changed_events += 1

fixed_sessions = 0
for sid, user, pwd in db.execute("SELECT id, username, password FROM sessions").fetchall():
    if not (is_junk(user or "") or is_junk(pwd or "")):
        continue
    real_cmds = db.execute("SELECT COUNT(*) FROM events WHERE session_id = ? AND type = 'command'", (sid,)).fetchone()[0]
    real_auth = db.execute("SELECT COUNT(*) FROM events WHERE session_id = ? AND type = 'auth'", (sid,)).fetchone()[0]
    db.execute(
        """UPDATE sessions SET logged_in = 0, username = NULL, password = NULL, n_commands = ?, n_attempts = ?,
               kind = 'escáner', intent = 'sondeo de otro protocolo', risk = 1,
               summary = 'Escáner de otro protocolo: mandó datos binarios (no es SSH/Telnet ni alguien tecleando), '
                         || 'probablemente buscando otro tipo de servicio en este puerto.'
           WHERE id = ?""",
        (real_cmds, real_auth, sid),
    )
    fixed_sessions += 1

db.commit()
totals = {
    "sesiones": db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],
    "lograron entrar": db.execute("SELECT COUNT(*) FROM sessions WHERE logged_in = 1").fetchone()[0],
    "comandos reales": db.execute("SELECT COUNT(*) FROM events WHERE type = 'command'").fetchone()[0],
}
print(f"eventos reclasificados como basura: {changed_events}")
print(f"sesiones corregidas: {fixed_sessions}")
print("ahora:", totals)
db.close()
