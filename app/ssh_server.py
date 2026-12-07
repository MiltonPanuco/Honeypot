"""Servidor SSH falso con asyncssh: autenticación, shell interactiva y exec."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import random
import re
import time
from pathlib import Path

import asyncssh

from .fake_shell import FakeShell
from .session import AppContext, Session

log = logging.getLogger(__name__)

WEAK_PASSWORDS = {
    "123456", "12345678", "123456789", "1234567890", "1234", "12345", "123", "111111",
    "000000", "123123", "admin", "admin123", "administrator", "root", "root123", "toor",
    "password", "passw0rd", "p@ssw0rd", "P@ssw0rd", "qwerty", "qwe123", "1q2w3e4r", "abc123",
    "test", "test123", "guest", "user", "ubuntu", "pass", "changeme", "default", "raspberry",
    "letmein", "oracle", "postgres", "support", "welcome", "master", "server", "linux",
}

# Palabras típicas de diccionarios de fuerza bruta: si aparecen, la contraseña NO es una "prueba".
_DICT_HINT = re.compile(r"pass|p@ss|word|w0rd|admin|root|qwe|asd|abc|123|love|user|test|server|linux|"
                        r"ubuntu|welcome|master|guest|oracle|default|secret|letmein|dragon|monkey|china|mysql")


def is_probe_password(pw: str) -> bool:
    """¿Contraseña de PRUEBA anti-honeypot? Los bots mandan algo como 'HoneyPot' o una cadena
    aleatoria ('erONRnX2xaCL'): si el servidor la acepta, saben que es una trampa. Nunca se aceptan."""
    low = pw.lower()
    if "honeypot" in low or "honey" in low and "pot" in low:
        return True
    if len(pw) < 10 or not pw.isalnum() or _DICT_HINT.search(low) or re.search(r"(19|20)\d\d", pw):
        return False
    kinds = ["l" if c.islower() else "U" if c.isupper() else "d" for c in pw]
    if len(set(kinds)) < 3:
        return False
    # Las cadenas aleatorias cambian de tipo de carácter todo el tiempo (erONRnX2xaCL);
    # las contraseñas humanas no (Summer2019, dragonBall99X).
    switches = sum(a != b for a, b in zip(kinds, kinds[1:]))
    return switches >= 5


def is_binary_junk(text: str) -> bool:
    """Bytes de control o inválidos: escáneres de OTRO protocolo (TLS, RDP, SMB…) tocando el puerto.
    Ningún login real los aceptaría y no son comandos de nadie."""
    return (any((ord(c) < 32 and c != "\t") or c == "�" or 0x7f <= ord(c) < 0xa0 for c in text)
            or bool(_OTHER_PROTOCOL.match(text)))


# Saludos de OTROS protocolos que llegan en texto: depurador Java, HTTP, clientes SSH, RDP, Redis…
_OTHER_PROTOCOL = re.compile(
    r"^(JDWP-Handshake|(GET|HEAD|POST|OPTIONS|PUT|CONNECT|PRI) \S* ?HTTP/\d|SSH-\d\.\d-|Cookie: mstshash=|"
    r"\*\d+\r?$|\$\d+\r?$|PING\r?$|HELP\r?$|STATS\r?$|stats\r?$|EHLO |HELO )")


class AttemptTracker:
    """Cuenta intentos por IP entre conexiones distintas: muchos bots prueban UNA contraseña por
    conexión y vuelven a conectarse; contando sólo por conexión nunca llegarían a 'entrar'."""

    def __init__(self, ttl: float = 3600, max_ips: int = 50_000) -> None:
        self.ttl, self.max_ips = ttl, max_ips
        self._data: dict[str, tuple[int, float]] = {}

    def hit(self, ip: str) -> int:
        now = time.time()
        count, first = self._data.get(ip, (0, now))
        if now - first > self.ttl:
            count, first = 0, now
        count += 1
        if len(self._data) >= self.max_ips and ip not in self._data:
            self._data.pop(next(iter(self._data)))
        self._data[ip] = (count, first)
        return count


TRACKER = AttemptTracker()


def ensure_host_keys(data_dir: Path) -> list[str]:
    """Genera llaves RSA, ECDSA y ed25519 (las mismas 3 que crea Ubuntu) la primera vez;
    así la huella no cambia entre reinicios."""
    paths = []
    for alg, name in (("ssh-rsa", "ssh_host_rsa_key"), ("ecdsa-sha2-nistp256", "ssh_host_ecdsa_key"),
                      ("ssh-ed25519", "ssh_host_ed25519_key")):
        path = data_dir / name
        if not path.exists():
            key = asyncssh.generate_private_key(alg, key_size=3072) if alg == "ssh-rsa" \
                else asyncssh.generate_private_key(alg)
            key.write_private_key(str(path))
            log.info("Llave de host generada: %s", path)
        paths.append(str(path))
    return paths


def motd(user: str) -> str:
    now = dt.datetime.now()
    return (
        "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
        " * Documentation:  https://help.ubuntu.com\n"
        " * Management:     https://landscape.canonical.com\n"
        " * Support:        https://ubuntu.com/advantage\n\n"
        f"  System information as of {now:%a %b %d %H:%M:%S UTC %Y}\n\n"
        "  System load:  0.08               Processes:             187\n"
        "  Usage of /:   37.9% of 28.89GB   Users logged in:       0\n"
        "  Memory usage: 36%                IPv4 address for eth0: 10.0.0.4\n"
        "  Swap usage:   0%\n\n"
        "Expanded Security Maintenance for Applications is not enabled.\n\n"
        "3 updates can be applied immediately.\n"
        "To see these additional updates run: apt list --upgradable\n\n"
    )


class HoneypotServer(asyncssh.SSHServer):
    def __init__(self, ctx: AppContext) -> None:
        self.ctx = ctx
        self.session: Session | None = None
        self.conn: asyncssh.SSHServerConnection | None = None

    # ---------------------------------------------------------------- conexión
    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        if len(self.ctx.active) >= self.ctx.settings.max_sessions:
            log.warning("MAX_SESSIONS alcanzado; se rechaza conexión")
            asyncio.get_running_loop().call_soon(conn.abort)
            return
        peer = conn.get_extra_info("peername") or ("0.0.0.0", 0)
        self.session = Session(self.ctx, str(peer[0]), int(peer[1]))
        if not self.session.ignored:
            log.info("Conexión %s desde %s:%s", self.session.id, peer[0], peer[1])

    def connection_lost(self, exc: Exception | None) -> None:
        if self.session:
            # Escáneres que sólo leen el banner: guardamos su versión de cliente si alcanzó a mandarla.
            if not self.session.client_version and self.conn is not None:
                self.session.set_client_version(str(self.conn.get_extra_info("client_version") or ""))
            self.session.close()

    # ---------------------------------------------------------------- autenticación
    def begin_auth(self, username: str) -> bool:
        if self.session and self.conn:
            if not self.session.client_version:
                self.session.set_client_version(str(self.conn.get_extra_info("client_version") or ""))
            self.session.start_geo()
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True              # Ubuntu anuncia "publickey,password"; anunciar sólo password delata

    def kbdint_auth_supported(self) -> bool:
        return False             # Ubuntu 22.04: KbdInteractiveAuthentication no

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        """Nunca se acepta una llave, pero se registra (muchas botnets usan siempre la misma)."""
        s = self.session
        if s is not None:
            try:
                fp = key.get_fingerprint()
                comment = (key.get_comment() or "")[:60]
            except Exception:  # noqa: BLE001
                fp, comment = "?", ""
            s.emit("pubkey", {"username": username[:128], "fingerprint": fp,
                              "algorithm": key.get_algorithm(), "comment": comment})
        return False

    async def validate_password(self, username: str, password: str) -> bool:
        s = self.session
        if s is None:
            return False
        ok = check_password(self.ctx, s, username, password)
        if not ok:
            # OpenSSH + PAM tardan ~2 s en rechazar una contraseña. Responder al instante delata.
            await asyncio.sleep(random.uniform(1.8, 2.6))
            if s.attempts >= 6 and self.conn is not None:       # MaxAuthTries 6
                self.conn.disconnect(asyncssh.DISC_NO_MORE_AUTH_METHODS_AVAILABLE,
                                     "Too many authentication failures")
        return ok


def check_password(ctx: AppContext, s: Session, username: str, password: str) -> bool:
    """Política de login compartida por SSH y Telnet. Registra el intento y, si entra, el login."""
    s.attempts += 1
    per_ip = TRACKER.hit(s.real_ip)
    # Usuario o contraseña vacíos: un servidor real (PermitEmptyPasswords no) JAMÁS los acepta.
    # Los bots lo prueban justamente para detectar honeypots.
    probe = (is_probe_password(password) or not password or not username.strip()
             or is_binary_junk(username) or is_binary_junk(password))
    need = ctx.settings.accept_after
    user, pwd = username[:128], password[:128]
    ok = not probe and _consistent_login(ctx, s, user, pwd,
                                         password in WEAK_PASSWORDS or s.attempts >= need or per_ip >= need)
    s.emit("auth", {"username": user, "password": pwd, "success": ok, "attempt": s.attempts,
                    "probe": probe, "protocol": s.protocol})
    if ok and not s.logged_in:
        s.username, s.password = user, pwd
        s.logged_in = True
        s.login_ts = time.time()
        s.fs = ctx.fs_for(s.real_ip)
        s.emit("login", {"username": user, "password": pwd, "protocol": s.protocol})
    return ok


MAX_ACCOUNTS_PER_IP = 2
CREDS_TTL = 86400


def _consistent_login(ctx: AppContext, s: Session, user: str, pwd: str, would_accept: bool) -> bool:
    """Coherencia de contraseñas (como Cowrie "AuthRandom"): en un servidor real cada usuario tiene
    UNA contraseña. Cuando una funciona desde una IP, a partir de ahí sólo esa sirve para ese usuario,
    y como mucho hay 2 cuentas "válidas" por IP. Si aceptáramos todo, los bots que validan listas de
    credenciales verían 30 contraseñas distintas funcionando y sabrían que es una trampa."""
    key = s.ip if s.demo else s.real_ip
    now = time.time()
    creds = ctx.creds_by_ip.setdefault(key, {})
    for u in [u for u, (_, ts) in creds.items() if now - ts > CREDS_TTL]:
        del creds[u]
    if user in creds:
        return pwd == creds[user][0]
    if not would_accept or len(creds) >= MAX_ACCOUNTS_PER_IP:
        return False
    creds[user] = (pwd, now)
    if len(ctx.creds_by_ip) > 50_000:                       # límite de memoria
        ctx.creds_by_ip.pop(next(iter(ctx.creds_by_ip)))
    return True


def last_login_line(ctx: AppContext, s: Session, user: str) -> str:
    """'Last login' como Ubuntu: el login anterior de ese usuario (si no hay, uno del admin)."""
    prev = ctx.lastlog.get(user)
    if prev:
        ts, ip = prev
        text = f"Last login: {dt.datetime.fromtimestamp(ts):%a %b %d %H:%M:%S %Y} from {ip}\n"
    else:
        ago = dt.datetime.now() - dt.timedelta(hours=14, minutes=23)
        text = f"Last login: {ago:%a %b %d %H:%M:%S %Y} from 10.0.0.12\n"
    if not s.ignored:
        ctx.lastlog[user] = (time.time(), s.ip)
    return text


def make_shell(ctx: AppContext, s: Session, interactive: bool, width: int = 80) -> FakeShell:
    assert s.fs is not None
    return FakeShell(
        fs=s.fs, username=s.username or "root", hostname=ctx.settings.hostname, llm=ctx.llm,
        host=s, interactive=interactive, client_ip=s.ip, client_port=s.port, width=width,
        lastlog=ctx.lastlog, protocol=s.protocol,
    )


# -------------------------------------------------------------------- procesos
async def handle_process(process: asyncssh.SSHServerProcess) -> None:
    conn = process.channel.get_connection()
    server = conn.get_owner()
    session: Session | None = getattr(server, "session", None)
    ctx: AppContext | None = getattr(server, "ctx", None)
    if session is None or ctx is None or session.fs is None:
        process.exit(1)
        return

    pty = process.get_terminal_type() is not None
    session.pty = session.pty or pty
    width = (process.get_terminal_size() or (80, 24))[0] or 80
    shell = make_shell(ctx, session, interactive=pty, width=width)

    try:
        if process.command is not None:
            await _exec(process, session, shell)
        else:
            await _interactive(process, session, shell, pty, ctx)
    except (asyncssh.Error, ConnectionError, BrokenPipeError, OSError):
        pass
    except Exception:  # noqa: BLE001
        log.exception("Error en la sesión %s", session.id)
    finally:
        try:
            process.exit(shell.status if process.command is not None else 0)
        except Exception:  # noqa: BLE001
            pass


async def run_and_log(session: Session, shell: FakeShell, line: str) -> str:
    session.record_command(line)
    output = await shell.run(line)
    if output:
        session.emit("output", {"cmd": line[:200], "output": output[:4000]})
    return output


async def answer_and_log(session: Session, shell: FakeShell, line: str) -> str:
    """Respuesta a un programa interactivo (passwd, su, adduser…): se registra lo que escribió."""
    program = shell.pending.program if shell.pending else "?"
    session.record_command(f"[tecleó en {program}] {line}")
    output = shell.answer(line)
    if output:
        session.emit("output", {"cmd": program, "output": output[:4000]})
    return output


async def _exec(process: asyncssh.SSHServerProcess, session: Session, shell: FakeShell) -> None:
    """ssh host 'comando' — muy común en bots."""
    session.exec_mode = True
    command = str(process.command or "")[:8000]
    output = await run_and_log(session, shell, command)
    process.stdout.write(output)


async def _interactive(process: asyncssh.SSHServerProcess, session: Session, shell: FakeShell,
                       pty: bool, ctx: AppContext) -> None:
    idle_timeout = ctx.settings.idle_timeout
    chan = process.channel
    if pty:
        process.stdout.write(motd(shell.user) + last_login_line(ctx, session, shell.user))
        try:
            chan.register_key("\t", shell.complete)        # autocompletado con Tab, como bash
        except Exception:  # noqa: BLE001
            pass
    show_prompt = True
    while not shell.exit_requested:
        if pty and show_prompt:
            process.stdout.write(shell.current_prompt())
        show_prompt = True
        if pty and shell.pending is not None:
            try:
                chan.set_echo(shell.pending.echo)          # contraseñas: sin eco, como el real
            except Exception:  # noqa: BLE001
                pass
        try:
            line = await asyncio.wait_for(process.stdin.readline(), timeout=idle_timeout)
        except asyncssh.TerminalSizeChanged as exc:
            shell.width = exc.width or shell.width
            show_prompt = False
            continue
        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            if shell.pending is not None:
                shell.cancel_pending()
            process.stdout.write("^C\n")
            continue
        except asyncio.TimeoutError:
            process.stdout.write("\ntimed out waiting for input: auto-logout\n")
            break
        except (asyncssh.DisconnectError, asyncssh.ConnectionLost, ConnectionError):
            break
        finally:
            if pty:
                try:
                    chan.set_echo(True)
                except Exception:  # noqa: BLE001
                    pass
        if line == "":           # EOF (Ctrl-D o el cliente cerró stdin)
            if pty:
                process.stdout.write("logout\n")
            break
        line = line.rstrip("\r\n")
        if shell.pending is not None:
            process.stdout.write(await answer_and_log(session, shell, line))
            continue
        if not line.strip():
            continue
        output = await run_and_log(session, shell, line)
        process.stdout.write(output)


# Algoritmos EXACTOS (y en el mismo orden) que anuncia OpenSSH 8.9p1 de Ubuntu 22.04.
# Así herramientas como ssh-audit o las huellas HASSH ven un OpenSSH normal, no "asyncssh".
OPENSSH_89 = {
    "kex_algs": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
                 "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                 "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
                 "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"],
    "encryption_algs": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
                        "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
    "mac_algs": ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
                 "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
                 "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
    "compression_algs": ["none", "zlib@openssh.com"],
}


def _openssh_algs() -> dict[str, list[str]]:
    """Filtra la lista de OpenSSH a lo que esta versión de asyncssh realmente soporta."""
    from asyncssh import compression, encryption, kex, mac
    supported = {
        "kex_algs": kex.get_kex_algs(),
        "encryption_algs": encryption.get_encryption_algs(), "mac_algs": mac.get_mac_algs(),
        "compression_algs": compression.get_compression_algs(),
    }
    out = {}
    for opt, wanted in OPENSSH_89.items():
        have = {a.decode() for a in supported[opt]}
        out[opt] = [a for a in wanted if a in have]
    return out


def _load_host_keys(paths: list[str]) -> list[asyncssh.SSHKey]:
    """Carga las llaves y deja que la RSA anuncie sólo rsa-sha2-512/256, como OpenSSH 8.9
    (asyncssh por defecto añade variantes '@ssh.com' que delatan que no es OpenSSH)."""
    keys = []
    for p in paths:
        key = asyncssh.read_private_key(p)
        if key.get_algorithm() == "ssh-rsa":
            key.sig_algorithms = (b"rsa-sha2-512", b"rsa-sha2-256")
        keys.append(key)
    return keys


async def start_ssh_server(ctx: AppContext) -> asyncssh.SSHAcceptor:
    s = ctx.settings
    keys = _load_host_keys(ensure_host_keys(s.data_dir))
    return await asyncssh.create_server(
        lambda: HoneypotServer(ctx),
        s.ssh_host,
        s.ssh_port,
        server_host_keys=keys,
        server_version=s.ssh_version,
        process_factory=handle_process,
        encoding="utf-8",
        errors="replace",
        login_timeout=s.login_timeout,
        line_editor=True,
        agent_forwarding=False,
        allow_scp=False,
        x11_forwarding=False,
        reuse_address=True,
        **_openssh_algs(),
    )
