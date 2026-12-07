"""Geolocalización de IPs: GeoLite2 local si existe; si no, ip-api.com con caché."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from collections import deque
from pathlib import Path
from typing import Any, TypedDict

import httpx

log = logging.getLogger(__name__)


class GeoInfo(TypedDict):
    country: str
    country_code: str
    city: str
    lat: float | None
    lon: float | None


LOCAL: GeoInfo = {"country": "Local", "country_code": "LO", "city": "", "lat": None, "lon": None}
UNKNOWN: GeoInfo = {"country": "Desconocido", "country_code": "XX", "city": "", "lat": None, "lon": None}

# Nombres en español para los países más comunes (para el modo demo sin red).
COUNTRY_NAMES: dict[str, str] = {
    "CN": "China", "RU": "Rusia", "US": "Estados Unidos", "BR": "Brasil", "IN": "India",
    "VN": "Vietnam", "KR": "Corea del Sur", "DE": "Alemania", "NL": "Países Bajos",
    "ID": "Indonesia", "FR": "Francia", "GB": "Reino Unido", "IR": "Irán", "UA": "Ucrania",
    "MX": "México", "SG": "Singapur", "HK": "Hong Kong", "TW": "Taiwán", "JP": "Japón",
    "AR": "Argentina", "CO": "Colombia", "TR": "Turquía", "PK": "Pakistán", "TH": "Tailandia",
    "ES": "España", "IT": "Italia", "CA": "Canadá", "RO": "Rumania", "BG": "Bulgaria",
    "PH": "Filipinas", "BD": "Bangladés", "PY": "Paraguay", "CL": "Chile", "PE": "Perú", "VE": "Venezuela",
    "EC": "Ecuador", "ZA": "Sudáfrica", "EG": "Egipto", "NG": "Nigeria", "KE": "Kenia", "MA": "Marruecos",
    "PL": "Polonia", "SE": "Suecia", "FI": "Finlandia", "NO": "Noruega", "CH": "Suiza", "AT": "Austria",
    "BE": "Bélgica", "PT": "Portugal", "CZ": "Chequia", "GR": "Grecia", "IL": "Israel", "SA": "Arabia Saudita",
    "AE": "Emiratos Árabes", "MY": "Malasia", "AU": "Australia", "NZ": "Nueva Zelanda", "KZ": "Kazajistán",
    "BY": "Bielorrusia", "MD": "Moldavia", "LT": "Lituania", "LV": "Letonia", "EE": "Estonia", "HU": "Hungría",
    "RS": "Serbia", "SC": "Seychelles", "PA": "Panamá", "CR": "Costa Rica", "GT": "Guatemala", "DO": "República Dominicana",
}


def clean_country(cc: str, name: str) -> str:
    """ip-api en español devuelve cosas como 'Países Bajos (los)': se usa el nombre corto."""
    return COUNTRY_NAMES.get(cc) or re.sub(r"\s*\([^)]*\)\s*$", "", name).strip() or cc


def is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


class GeoResolver:
    def __init__(self, data_dir: Path, cache_size: int = 10000) -> None:
        self._cache: dict[str, GeoInfo] = {}
        self._cache_size = cache_size
        self._reader: Any = None
        self._client: httpx.AsyncClient | None = None
        self._lock = asyncio.Lock()
        self._calls: deque[float] = deque()   # para el límite de tasa de ip-api (45/min)
        mmdb = data_dir / "GeoLite2-City.mmdb"
        if mmdb.exists():
            try:
                import geoip2.database  # type: ignore

                self._reader = geoip2.database.Reader(str(mmdb))
                log.info("Geolocalización con GeoLite2 local: %s", mmdb)
            except Exception as exc:  # noqa: BLE001
                log.warning("No se pudo abrir GeoLite2 (%s); se usará ip-api.com", exc)
        if self._reader is None:
            log.info("Geolocalización con ip-api.com (uso no comercial)")

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
        if self._reader is not None:
            self._reader.close()

    async def lookup(self, ip: str) -> GeoInfo:
        if is_private(ip):
            return LOCAL
        if ip in self._cache:
            return self._cache[ip]
        info = self._lookup_mmdb(ip) if self._reader else await self._lookup_api(ip)
        if info is None:
            return UNKNOWN      # no se cachea, para reintentar después
        if len(self._cache) >= self._cache_size:
            self._cache.pop(next(iter(self._cache)))
        self._cache[ip] = info
        return info

    def _lookup_mmdb(self, ip: str) -> GeoInfo | None:
        try:
            r = self._reader.city(ip)
        except Exception:  # noqa: BLE001
            return None
        cc = r.country.iso_code or "XX"
        return {
            "country": COUNTRY_NAMES.get(cc) or r.country.names.get("es") or r.country.name or cc,
            "country_code": cc,
            "city": r.city.name or "",
            "lat": r.location.latitude,
            "lon": r.location.longitude,
        }

    async def lookup_detailed(self, ip: str) -> dict[str, Any]:
        """Geolocalización completa de un visitante del dashboard (proveedor, red móvil, VPN…)."""
        if is_private(ip):
            return {"local": True, "country": "Red local", "city": "", "isp": "", "org": ""}
        async with self._lock:
            now = time.monotonic()
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            if len(self._calls) >= 40:
                return {}
            self._calls.append(now)
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=3.0)
        try:
            resp = await self._client.get(
                f"http://ip-api.com/json/{ip}",
                params={"lang": "es", "fields": "status,country,countryCode,regionName,city,zip,lat,lon,"
                                                 "timezone,isp,org,as,mobile,proxy,hosting"},
            )
            data = resp.json()
        except Exception:  # noqa: BLE001
            return {}
        if data.get("status") != "success":
            return {}
        data.pop("status", None)
        return {k: (str(v)[:120] if isinstance(v, str) else v) for k, v in data.items()}

    async def _lookup_api(self, ip: str) -> GeoInfo | None:
        async with self._lock:
            # Límite de tasa: ip-api permite 45 peticiones por minuto.
            now = time.monotonic()
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            if len(self._calls) >= 40:
                return None
            self._calls.append(now)
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=3.0)
        try:
            resp = await self._client.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,countryCode,city,lat,lon", "lang": "es"},
            )
            data = resp.json()
        except Exception as exc:  # noqa: BLE001
            log.debug("ip-api falló para %s: %s", ip, exc)
            return None
        if data.get("status") != "success":
            return None
        cc = str(data.get("countryCode") or "XX")[:2].upper()
        return {
            "country": clean_country(cc, str(data.get("country") or cc))[:64],
            "country_code": cc,
            "city": str(data.get("city") or "")[:64],
            "lat": data.get("lat"),
            "lon": data.get("lon"),
        }
