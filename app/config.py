"""Configuración centralizada: todo se lee de variables de entorno."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path


def _str(name: str, default: str) -> str:
    return os.environ.get(name, default).strip()


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "si", "sí", "on"}


# Modelo por defecto según proveedor (el más barato y rápido de cada uno).
_DEFAULT_MODELS = {
    "anthropic": "claude-haiku-5-5",
    "openai": "gpt-4o-mini",
    "none": "",
}


@dataclass(frozen=True)
class Settings:
    # --- Rutas ---
    data_dir: Path

    # --- SSH falso ---
    ssh_host: str
    ssh_port: int
    ssh_version: str          # se envía como "SSH-2.0-<ssh_version>"
    hostname: str
    accept_after: int         # acepta cualquier contraseña tras N intentos
    max_sessions: int
    idle_timeout: int         # segundos sin teclear antes de cerrar
    login_timeout: int

    # --- Web ---
    web_host: str
    web_port: int
    server_lat: float
    server_lon: float
    server_label: str
    public_url: str           # opcional: URL para el QR

    # --- LLM ---
    llm_provider: str         # anthropic | openai | none
    llm_api_key: str
    llm_model: str
    llm_base_url: str
    llm_max_calls_per_session: int
    llm_daily_budget: int
    llm_max_tokens: int
    llm_timeout: float
    llm_cache_size: int

    # --- Demo ---
    demo_mode: bool
    demo_token: str

    # --- Telnet (como Cowrie): las botnets de IoT atacan sobre todo por aquí ---
    telnet_enabled: bool = True
    telnet_port: int = 2323

    # --- Más servicios trampa: Redis y MySQL falsos (0 = desactivado) ---
    redis_port: int = 6379
    mysql_port: int = 3306

    # --- Ruta secreta del dashboard (vacío = en la raíz, sólo para desarrollo local) ---
    dashboard_token: str = ""

    # --- Demo "lo que esta página sabe de ti" (visitantes del dashboard, con aviso previo) ---
    visitors_ttl_hours: float = 48.0

    # --- Detrás de un proxy HTTPS (Caddy): usar X-Forwarded-For para la IP real del visitante web ---
    trust_proxy: bool = False

    # --- IPs ignoradas (tu casa, tu escuela…): nunca se guardan ni se muestran ---
    ignore_ips: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

    def is_ignored(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.ignore_ips)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "flytrap.db"

    @property
    def llm_enabled(self) -> bool:
        return self.llm_provider in {"anthropic", "openai"} and (
            bool(self.llm_api_key) or bool(self.llm_base_url)
        )


def _networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """'1.2.3.4, 10.0.0.0/8' -> redes. Entradas inválidas se ignoran con aviso."""
    nets = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            logging.getLogger(__name__).warning("IGNORE_IPS: entrada inválida %r", part)
    return tuple(nets)


def load_settings() -> Settings:
    provider = _str("LLM_PROVIDER", "none").lower()
    if provider not in _DEFAULT_MODELS:
        provider = "none"
    data_dir = Path(_str("DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        data_dir=data_dir,
        ssh_host=_str("SSH_HOST", "0.0.0.0"),
        ssh_port=_int("SSH_PORT", 2222),
        ssh_version=_str("SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
        hostname=_str("FAKE_HOSTNAME", "srv-prod-01"),
        accept_after=max(1, _int("ACCEPT_AFTER", 3)),
        max_sessions=max(1, _int("MAX_SESSIONS", 50)),
        idle_timeout=max(10, _int("IDLE_TIMEOUT", 300)),
        login_timeout=max(10, _int("LOGIN_TIMEOUT", 60)),
        web_host=_str("WEB_HOST", "0.0.0.0"),
        web_port=_int("WEB_PORT", 8000),
        server_lat=_float("SERVER_LAT", 41.88),
        server_lon=_float("SERVER_LON", -87.63),
        server_label=_str("SERVER_LABEL", "Azure · North Central US"),
        public_url=_str("PUBLIC_URL", ""),
        llm_provider=provider,
        llm_api_key=_str("LLM_API_KEY", ""),
        llm_model=_str("LLM_MODEL", "") or _DEFAULT_MODELS[provider],
        llm_base_url=_str("LLM_BASE_URL", ""),
        llm_max_calls_per_session=max(0, _int("LLM_MAX_CALLS_PER_SESSION", 20)),
        llm_daily_budget=max(0, _int("LLM_DAILY_BUDGET", 500)),
        llm_max_tokens=max(32, _int("LLM_MAX_TOKENS", 400)),
        llm_timeout=max(1.0, _float("LLM_TIMEOUT", 8.0)),
        llm_cache_size=max(0, _int("LLM_CACHE_SIZE", 2000)),
        demo_mode=_bool("DEMO_MODE", False),
        demo_token=_str("DEMO_TOKEN", "demo"),
        ignore_ips=_networks(_str("IGNORE_IPS", "")),
        visitors_ttl_hours=max(1.0, _float("VISITORS_TTL_HOURS", 48.0)),
        trust_proxy=_bool("TRUST_PROXY", False),
        telnet_enabled=_bool("TELNET_ENABLED", True),
        telnet_port=_int("TELNET_PORT", 2323),
        redis_port=_int("REDIS_PORT", 6379),
        mysql_port=_int("MYSQL_PORT", 3306),
        dashboard_token=re.sub(r"[^A-Za-z0-9_-]", "", _str("DASHBOARD_TOKEN", ""))[:64],
    )
