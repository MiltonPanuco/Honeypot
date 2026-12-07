"""Patrones sobre los ataques ya guardados: familias de botnets y mapa de calor por hora.

Familias: muchos atacantes (IPs distintas) ejecutan EXACTAMENTE la misma receta de comandos porque son
la misma botnet. Se normalizan los comandos (URLs, IPs, números y cadenas aleatorias se reemplazan por
comodines) y las sesiones con la misma "huella" se agrupan en una familia, a la que se le pone un nombre
según lo que hace.
"""
from __future__ import annotations

import hashlib
import re
import time
from collections import Counter, defaultdict
from typing import Any

_URL = re.compile(r"\b(?:https?|ftp|tftp)://\S+", re.I)
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_RANDOM = re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{8,}\b")
_HEX = re.compile(r"\b[0-9a-f]{6,}\b", re.I)
_NUM = re.compile(r"\d+")
_SPACES = re.compile(r"\s+")


def normalize(cmd: str) -> str:
    c = cmd.strip().lower()
    c = _URL.sub("<url>", c)
    c = _IP.sub("<ip>", c)
    c = _HEX.sub("<x>", c)
    c = _RANDOM.sub("<x>", c)
    c = _NUM.sub("0", c)
    return _SPACES.sub(" ", c)[:200]


def signature(cmds: list[str], protocol: str) -> str:
    seen: list[str] = []
    for c in cmds:
        n = normalize(c)
        if n and n not in seen:
            seen.append(n)
        if len(seen) >= 12:
            break
    if not seen:
        return f"{protocol}:∅"
    return f"{protocol}:" + hashlib.sha1("\n".join(seen).encode()).hexdigest()[:12]


# (nombre, explicación, patrón). Se usa el primero que coincida.
FAMILY_RULES: list[tuple[str, str, re.Pattern[str]]] = [(n, d, re.compile(p, re.I | re.S)) for n, d, p in [
    ("Botnet «mdrfckr»", "Borra las llaves SSH del servidor y planta la suya (firma 'mdrfckr'): quiere volver cuando quiera.",
     r"mdrfckr|chattr -ia \.ssh.*authorized_keys|lockr -ia"),
    ("Secuestro de Redis", "Abusa de un Redis sin contraseña para escribir una tarea cron o una llave SSH en el disco.",
     r"(?m)^(config set (dir|dbfilename)|slaveof|replicaof|module load)"),
    ("Fuerza bruta web", "Prueba usuarios y contraseñas en paneles web (WordPress, phpMyAdmin).",
     r"(post|get) /(wp-login|wp-admin|xmlrpc|phpmyadmin|pma)"),
    ("Cazador de secretos web", "Busca archivos olvidados con credenciales: .env, .git, respaldos.",
     r"get /\S*(\.env|\.git|config\.php|backup|\.sql)"),
    ("Minero de criptomonedas", "Intenta instalar un minero (XMRig y similares) para usar el CPU del servidor.",
     r"xmrig|stratum|minerd|cpuminer|c3pool|supportxmr|nicehash|kdevtmpfsi|\bmine"),
    ("Botnet IoT tipo Mirai", "Familia de botnets de routers y cámaras: usa busybox y baja el binario según la arquitectura.",
     r"busybox|tftp|ftpget|\benable\b.*\bsystem\b|\.(arm\d?|mips|mpsl|sh4|ppc|m68k)\b"),
    ("Descargador de malware", "Baja un script o binario de internet, le da permisos y lo ejecuta.",
     r"(wget|curl)\b.*(chmod|\| ?(ba)?sh)"),
    ("Inyector de llaves SSH", "Agrega su llave pública a authorized_keys para entrar sin contraseña después.",
     r"authorized_keys"),
    ("Secuestrador de cuentas", "Cambia la contraseña del usuario para quedarse con el servidor.",
     r"\bpasswd\b|chpasswd"),
    ("Detector de honeypots", "Hace pruebas raras (sumas, cadenas al azar) para descubrir si es una trampa.",
     r"check_[0-9a-f]|\$\(\(|echo -e .\\x|_small_|honeypot"),
    ("Cazador de routers MikroTik", "Prueba comandos de RouterOS (MikroTik): busca routers para sumarlos a una botnet.",
     r"(?m)^/(ip|system|interface|user) "),
    ("Escáner web despistado", "Le habla HTTP a un puerto de terminal: es un escáner web probando todos los puertos.",
     r"(?m)^(get|post|head) /|user-agent:"),
    ("Comprobador de shell", "Sólo hace eco de una palabra para confirmar que la terminal responde (y luego vuelve o vende el acceso).",
     r"^echo [\w.-]+$"),
    ("Reconocimiento de hardware", "Sólo mide el equipo (CPU, RAM, arquitectura): está decidiendo si vale la pena minar aquí.",
     r"uname|nproc|cpuinfo|lscpu|\bfree\b|meminfo|/proc"),
    ("Explorador de Telnet/IoT", "Revisa la shell de un aparato IoT con comandos mínimos.",
     r"^(sh|shell|system|enable|linuxshell)$"),
]]
VALIDATOR = ("Validador de credenciales",
             "Entra y se va sin hacer nada: sólo comprueba qué contraseñas funcionan (para venderlas o volver después).")
UNNAMED = ("Familia sin nombre", "Receta propia que no coincide con ninguna conocida.")


def name_for(cmds: list[str]) -> tuple[str, str]:
    if not cmds:
        return VALIDATOR
    text = "\n".join(cmds)
    for name, desc, rx in FAMILY_RULES:
        if rx.search(text) if name != "Explorador de Telnet/IoT" else all(rx.match(c.strip().lower()) for c in cmds):
            return name, desc
    return UNNAMED


def build_families(rows: list[dict[str, Any]], cmds: dict[str, list[str]], min_sessions: int = 2,
                   limit: int = 30) -> list[dict[str, Any]]:
    """rows: sesiones con login (id, ip, country, country_code, started_at, risk, protocol)."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[signature(cmds.get(r["id"], []), r.get("protocol") or "ssh")].append(r)
    out = []
    for sig, ss in groups.items():
        if len(ss) < min_sessions:
            continue
        ss.sort(key=lambda r: r["started_at"])
        latest = ss[-1]
        sample = cmds.get(latest["id"], [])
        name, desc = name_for(sample)
        countries = Counter((r.get("country_code") or "", r.get("country") or "—") for r in ss)
        out.append({
            "id": sig.split(":")[-1][:12] if not sig.endswith("∅") else sig.replace(":∅", "-vacia"),
            "name": name, "description": desc,
            "sessions": len(ss), "ips": len({r["ip"] for r in ss}),
            "countries": [{"code": cc, "name": n, "count": k} for (cc, n), k in countries.most_common(8)],
            "first": ss[0]["started_at"], "last": latest["started_at"],
            "risk": max((r.get("risk") or 0) for r in ss),
            "protocols": sorted({r.get("protocol") or "ssh" for r in ss}),
            "commands": [c[:160] for c in sample[:6]], "n_commands": len(sample),
            "sample_session": latest["id"],
        })
    out.sort(key=lambda f: (-f["ips"], -f["sessions"]))
    # Nombres repetidos (dos recetas distintas del mismo tipo): se numeran.
    seen: Counter[str] = Counter()
    for f in out:
        seen[f["name"]] += 1
        if seen[f["name"]] > 1:
            f["name"] = f"{f['name']} · variante {seen[f['name']]}"
    return out[:limit]


DAYS = ["Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom"]


def build_heatmap(rows: list[tuple[float, str, str]], tz_offset_min: int) -> dict[str, Any]:
    """rows: (started_at, country_code, country). tz_offset_min: minutos a sumar a UTC (p. ej. -360)."""
    grid = [[0] * 24 for _ in range(7)]
    by_hour: list[Counter[tuple[str, str]]] = [Counter() for _ in range(24)]
    for ts, cc, country in rows:
        t = time.gmtime(ts + tz_offset_min * 60)
        grid[t.tm_wday][t.tm_hour] += 1
        by_hour[t.tm_hour][(cc or "", country or "—")] += 1
    hours = [sum(grid[d][h] for d in range(7)) for h in range(24)]
    days = [sum(row) for row in grid]
    peak_h = max(range(24), key=lambda h: hours[h]) if any(hours) else None
    peak_d = max(range(7), key=lambda d: days[d]) if any(days) else None
    top = []
    for h in range(24):
        if by_hour[h]:
            (cc, name), n = by_hour[h].most_common(1)[0]
            top.append({"code": cc, "name": name, "count": n})
        else:
            top.append(None)
    return {"days": DAYS, "grid": grid, "hours": hours, "by_day": days, "top_country": top,
            "peak_hour": peak_h, "peak_day": DAYS[peak_d] if peak_d is not None else None,
            "total": sum(hours), "max": max(max(r) for r in grid) if rows else 0}
