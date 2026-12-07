"""Shell falsa: resuelve localmente los comandos comunes y delega el resto al LLM.

REGLA DE ORO: aquí nunca se ejecuta nada real. Todo es simulación sobre FakeFS.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import logging
import posixpath
import random
import re
import time
from dataclasses import dataclass
from typing import Callable, NamedTuple, Protocol
from urllib.parse import urlparse

from .fake_fs import BAITS, DAY, FakeFS, Node
from .llm import LLMClient
from .shell_extra import ExtraCommands

log = logging.getLogger(__name__)

BOOT_TIME = time.time() - 47 * DAY - 3 * 3600 - 12 * 60
KERNEL = "5.15.0-91-generic"
KVERSION = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"

# Utilidades conocidas: si no hay LLM, responden vacío en vez de "command not found".
KNOWN_SILENT = set(
    "ps top htop netstat ss systemctl service iptables ufw chattr lsattr useradd adduser usermod "
    "passwd chpasswd apt apt-get yum dnf pip pip3 python python3 perl node npm docker git "
    "ifconfig ip route arp lsof find locate tar gzip gunzip unzip zip base64 md5sum sha256sum "
    "date dmesg journalctl last lastlog mount umount fdisk lsblk blkid dd openssl nc ncat "
    "telnet ping traceroute nslookup dig host ssh scp rsync screen tmux nmap vi vim nano "
    "less more file stat ln readlink realpath sed tee yes nvidia-smi enable chpasswd".split()
)

# Applets que un busybox real tendría (los que sabemos emular localmente).
BUSYBOX_APPLETS = set(
    "cat echo ls cd pwd wget tftp ftpget chmod cp mv rm mkdir touch uname id whoami hostname "
    "nproc free df uptime sh ash grep head tail wc sort uniq cut ps kill sleep true false which".split()
)

FILTERS = {"grep", "egrep", "wc", "head", "tail", "sort", "uniq", "cut", "awk", "tr", "cat"}
PREFIXES = {"sudo", "nohup", "env", "time", "exec", "command", "nice", "setsid", "timeout", "stdbuf"}


class NeedLLM(Exception):
    """El comando no se puede emular localmente."""


class Redirect(NamedTuple):
    fd: int          # 0 entrada, 1 stdout, 2 stderr, 3 ambos (&>)
    mode: str        # w | a | dup | in
    target: str


@dataclass
class Result:
    out: str = ""
    err: str = ""
    status: int = 0


class ShellHost(Protocol):
    """Lo que la shell necesita de la sesión."""
    llm_calls: int

    def emit(self, etype: str, data: dict) -> None: ...


# ===================================================================== parsing
def split_chain(line: str) -> list[tuple[str, str]]:
    """Separa por ; && || & y saltos de línea respetando comillas.
    Devuelve [(operador_previo, segmento)]."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    op = ";"
    quote: str | None = None
    i, n = 0, len(line)

    def push(next_op: str) -> None:
        nonlocal op, buf
        seg = "".join(buf).strip()
        if seg:
            parts.append((op, seg))
        buf = []
        op = next_op

    depth = 0                     # dentro de { ...; } (funciones/bloques) no se parte en ';'
    while i < n:
        c = line[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(line[i:i + 2])
            i += 2
            continue
        prev = "".join(buf).rstrip()[-1:] if buf else ""
        if c == "{" and (i + 1 >= n or line[i + 1] in " \t\n") and (not prev or prev in ";&|)"):
            depth += 1
        elif c == "}" and depth and (not prev or prev == ";" or line[i - 1] in " \t\n;"):
            depth -= 1
        if depth:
            buf.append(c)
            i += 1
            continue
        two = line[i:i + 2]
        if two in ("&&", "||"):
            push(two)
            i += 2
            continue
        if c in ";\n\r":
            push(";")
            i += 1
            continue
        if c == "&":
            prev = line[i - 1] if i > 0 else ""
            nxt = line[i + 1] if i + 1 < n else ""
            if prev in "<>" or nxt == ">":
                buf.append(c)          # 2>&1, &>
            else:
                push(";")              # comando en segundo plano
            i += 1
            continue
        buf.append(c)
        i += 1
    push(";")
    return parts


def split_pipe(seg: str) -> list[str]:
    """Separa por | (sin comillas). '||' ya fue separado antes."""
    stages: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    depth = 0
    for i, c in enumerate(seg):
        if quote:
            buf.append(c)
            if c == quote and (i == 0 or seg[i - 1] != "\\"):
                quote = None
            continue
        if c in "'\"":
            quote = c
        if c == "{" and (i + 1 >= len(seg) or seg[i + 1] in " \t"):
            depth += 1
        elif c == "}" and depth:
            depth -= 1
        if c == "|" and not depth and not (i > 0 and seg[i - 1] == ">"):
            stages.append("".join(buf).strip())
            buf = []
            continue
        buf.append(c)
    stages.append("".join(buf).strip())
    return [s for s in stages if s]


def has_substitution(seg: str) -> bool:
    quote: str | None = None
    for i, c in enumerate(seg):
        if quote == "'":
            if c == "'":
                quote = None
            continue
        if c == "'" and quote is None:
            quote = "'"
        elif c == '"':
            quote = None if quote == '"' else '"'
        elif c == "`" or (c == "$" and seg[i + 1:i + 2] == "(" and seg[i + 2:i + 3] != "("):
            return True
    return False


_ARITH_OK = re.compile(r"^[\d\s+\-*/%()]*$")


def arith(expr: str, env: dict[str, str]) -> str:
    """Evalúa $(( ... )) como bash: enteros con + - * / % y paréntesis, y variables.
    SEGURIDAD: tras sustituir variables sólo se aceptan dígitos y esos operadores (nada de '**' ni
    desplazamientos, que permitirían números gigantes y colgar el servidor)."""
    expr = re.sub(r"\$?([A-Za-z_]\w*)", lambda m: env.get(m.group(1), "0") or "0", expr)
    if not _ARITH_OK.match(expr) or "**" in expr or len(expr) > 120:
        return "0"
    try:
        val = eval(expr.replace("/", "//"), {"__builtins__": {}}, {})  # noqa: S307 - validado arriba
        return str(int(val))
    except Exception:  # noqa: BLE001 - división entre 0, sintaxis rara…
        return "0"


def tokenize(seg: str, env: dict[str, str], status: int) -> tuple[list[str], list[Redirect]]:
    """Tokenizador tipo bash: comillas, escapes, $VAR y redirecciones."""
    tokens: list[str] = []
    redirs: list[Redirect] = []
    buf: list[str] = []
    has = False
    start = -1
    pending: tuple[int, str] | None = None
    i, n = 0, len(seg)

    def expand(j: int) -> tuple[str, int]:
        if j + 1 >= n:
            return "$", j + 1
        nxt = seg[j + 1]
        if seg[j + 1:j + 3] == "((":                 # $(( 800*593+92 )): aritmética de bash
            k = seg.find("))", j + 3)
            if k < 0:
                return "$", j + 1
            return arith(seg[j + 3:k], env), k + 2
        if nxt in "#@*":                             # $#, $@, $*: parámetros posicionales
            return env.get("#" if nxt == "#" else "@", "0" if nxt == "#" else ""), j + 2
        if nxt == "{":
            k = seg.find("}", j + 2)
            if k < 0:
                return "$", j + 1
            return env.get(seg[j + 2:k].strip(), ""), k + 1
        if nxt == "?":
            return str(status), j + 2
        if nxt == "$":
            return "2817", j + 2
        if nxt.isalpha() or nxt == "_":
            k = j + 1
            while k < n and (seg[k].isalnum() or seg[k] == "_"):
                k += 1
            name = seg[j + 1:k]
            if name == "RANDOM":
                return str(random.randint(0, 32767)), k
            return env.get(name, ""), k
        if nxt.isdigit():                            # $0..$9
            return env.get(nxt, "bash" if nxt == "0" else ""), j + 2
        return "$", j + 1

    def flush() -> None:
        nonlocal buf, has, pending, start
        if has:
            word = "".join(buf)
            if pending:
                redirs.append(Redirect(pending[0], pending[1], word))
                pending = None
            else:
                tokens.append(word)
        buf, has, start = [], False, -1

    def begin() -> None:
        nonlocal has, start
        if not has:
            has, start = True, i

    while i < n:
        c = seg[i]
        if c in " \t":
            flush()
            i += 1
            continue
        if c == "'":
            begin()
            k = seg.find("'", i + 1)
            k = n if k < 0 else k
            buf.append(seg[i + 1:k])
            i = k + 1
            continue
        if c == '"':
            begin()
            i += 1
            while i < n and seg[i] != '"':
                if seg[i] == "\\" and i + 1 < n and seg[i + 1] in '"\\$`':
                    buf.append(seg[i + 1])
                    i += 2
                elif seg[i] == "$":
                    val, i = expand(i)
                    buf.append(val)
                else:
                    buf.append(seg[i])
                    i += 1
            i += 1
            continue
        if c == "\\":
            begin()
            if i + 1 < n:
                buf.append(seg[i + 1])
            i += 2
            continue
        if c == "$":
            val, i2 = expand(i)
            if val:
                begin()
                buf.append(val)
            i = i2
            continue
        if c in "<>" or (c == "&" and seg[i + 1:i + 2] == ">"):
            fd = 0 if c == "<" else 1
            raw = seg[start:i] if has and start >= 0 else ""
            if raw in ("1", "2") and pending is None:
                fd = int(raw)
                buf, has, start = [], False, -1
            else:
                flush()
            if c == "&":
                fd = 3
                i += 1
            c = seg[i]
            i += 1
            if c == "<":
                pending = (0, "in")
                continue
            if seg[i:i + 1] == ">":
                pending = (fd, "a")
                i += 1
            elif seg[i:i + 1] == "&":
                i += 1
                k = i
                while k < n and seg[k].isdigit():
                    k += 1
                redirs.append(Redirect(fd, "dup", seg[i:k] or "1"))
                i = k
            else:
                if seg[i:i + 1] == "|":
                    i += 1
                pending = (fd, "w")
            continue
        if c == "&":
            flush()
            i += 1
            continue
        if c == "~" and not has and (i + 1 == n or seg[i + 1] in "/ \t"):
            begin()                       # expansión de tilde, como bash
            buf.append(env.get("HOME", "~"))
            i += 1
            continue
        begin()
        buf.append(c)
        i += 1
    flush()
    if pending is not None:                  # ">" sin archivo: en bash es un error de sintaxis
        redirs.append(Redirect(pending[0], pending[1], ""))
    return tokens, redirs


def _perm(node: Node) -> str:
    bits = "".join(
        ("r" if node.mode & (4 << s) else "-")
        + ("w" if node.mode & (2 << s) else "-")
        + ("x" if node.mode & (1 << s) else "-")
        for s in (6, 3, 0)
    )
    if node.mode & 0o1000:
        bits = bits[:-1] + ("t" if node.mode & 1 else "T")
    return ("d" if node.is_dir else "-") + bits


def _fmt_date(ts: float) -> str:
    d = dt.datetime.fromtimestamp(ts)
    mon = d.strftime("%b")
    if time.time() - ts > 180 * DAY:
        return f"{mon} {d.day:>2}  {d.year}"
    return f"{mon} {d.day:>2} {d:%H:%M}"


def _human(n: float) -> str:
    for unit in ("", "K", "M", "G", "T"):
        if n < 1024:
            return f"{n:.1f}{unit}" if unit and n < 10 else f"{int(n)}{unit}"
        n /= 1024
    return f"{int(n)}P"


# ===================================================================== shell
class FakeShell(ExtraCommands):
    def __init__(
        self,
        *,
        fs: FakeFS,
        username: str,
        hostname: str,
        llm: LLMClient,
        host: ShellHost,
        interactive: bool,
        client_ip: str = "0.0.0.0",
        client_port: int = 0,
        width: int = 80,
        lastlog: dict[str, tuple[float, str]] | None = None,
        protocol: str = "ssh",
    ) -> None:
        self.fs = fs
        self.user = re.sub(r"[^a-zA-Z0-9._-]", "", username or "")[:32] or "user"
        self.is_root = self.user == "root"
        self.hostname = hostname
        self.llm = llm
        self.host = host
        self.interactive = interactive
        self.home = "/root" if self.is_root else f"/home/{self.user}"
        self.uid = 0 if self.is_root else (1000 if self.user == "deploy" else 1001)
        if not fs.exists(self.home):
            fs.add_dir(self.home, owner=self.user)
            fs.add_file(f"{self.home}/.bashrc", "# ~/.bashrc\n", owner=self.user)
            fs.add_file(f"{self.home}/.profile", "", owner=self.user)
        if not self.is_root and self.user != "deploy":
            passwd = fs.get("/etc/passwd")
            if passwd and f"\n{self.user}:" not in passwd.content:
                passwd.content += f"{self.user}:x:{self.uid}:{self.uid}:,,,:{self.home}:/bin/bash\n"
        self.cwd = self.home
        self.oldpwd = self.home
        self.status = 0
        self.exit_requested = False
        self.history: list[str] = []
        self.functions: dict[str, str] = {}
        self._baits_seen: set[str] = set()
        self.llm_history: list[tuple[str, str]] = []
        self.crontab_text = (
            "# m h  dom mon dow   command\n15 3 * * * /root/backup.sh >/dev/null 2>&1\n"
            "*/5 * * * * curl -fsS http://127.0.0.1:3000/health >/dev/null || systemctl restart app\n"
            if self.is_root else ""
        )
        self.env: dict[str, str] = {
            "HOME": self.home, "USER": self.user, "LOGNAME": self.user, "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin",
            "HOSTNAME": hostname, "TERM": "xterm-256color", "LANG": "C.UTF-8",
            "PWD": self.cwd, "HISTFILE": f"{self.home}/.bash_history",
        }
        self.bash = "-bash" if interactive else "bash"
        self._current_cmd = ""
        self._init_extra(client_ip, client_port, width, lastlog, protocol)
        self.cmds: dict[str, Callable[[list[str], str | None], Result]] = {
            "pwd": self.c_pwd, "whoami": self.c_whoami, "id": self.c_id,
            "hostname": self.c_hostname, "uname": self.c_uname, "cd": self.c_cd, "ls": self.c_ls,
            "dir": self.c_ls, "cat": self.c_cat, "echo": self.c_echo, "printf": self.c_printf,
            "history": self.c_history, "uptime": self.c_uptime, "w": self.c_w, "who": self.c_who,
            "nproc": self.c_nproc, "free": self.c_free, "df": self.c_df, "clear": self.c_clear,
            "exit": self.c_exit, "logout": self.c_exit, "crontab": self.c_crontab,
            "mkdir": self.c_mkdir, "touch": self.c_touch, "rm": self.c_rm, "rmdir": self.c_rm,
            "chmod": self.c_chmod, "chown": self.c_silent, "chgrp": self.c_silent,
            "cp": self.c_cp, "mv": self.c_mv, "export": self.c_export, "unset": self.c_unset,
            "alias": self.c_silent, "unalias": self.c_silent, "which": self.c_which,
            "wget": self.c_wget, "curl": self.c_curl, "tftp": self.c_tftp, "ftpget": self.c_ftpget,
            "busybox": self.c_busybox, "sh": self.c_sh, "bash": self.c_sh, "dash": self.c_sh,
            "ash": self.c_sh, "true": self.c_silent, "false": self.c_false, "sleep": self.c_silent,
            "source": self.c_silent, ".": self.c_silent, "ulimit": self.c_silent,
            "kill": self.c_silent, "pkill": self.c_silent, "killall": self.c_silent,
            "set": self.c_set, "shopt": self.c_silent, "umask": self.c_silent,
            "sync": self.c_silent, ":": self.c_silent, "disown": self.c_silent, "wait": self.c_silent,
            "grep": self.c_grep, "egrep": self.c_grep, "wc": self.c_wc, "head": self.c_head,
            "tail": self.c_tail, "sort": self.c_sort, "uniq": self.c_uniq, "cut": self.c_cut,
            "awk": self.c_awk, "tr": self.c_tr, "lscpu": self.c_lscpu,
            "ps": self.c_ps, "ifconfig": self.c_ifconfig, "ip": self.c_ip,
            "find": self.c_find, "date": self.c_date, "netstat": self.c_netstat, "ss": self.c_ss,
            "docker": self.c_docker, "last": self.c_last,
        }
        self.cmds.update(self.extra_commands())      # comandos estilo Cowrie (shell_extra.py)
        self.acmds = self.async_commands()           # comandos que "tardan" (sleep, ping, ssh…)
        for name in self.acmds:
            self.cmds.pop(name, None)

    # ------------------------------------------------------------- utilidades
    # (prompt(), current_prompt(), complete() y answer() viven en shell_extra.ExtraCommands)

    def resolve(self, path: str) -> str:
        if path == "~" or path.startswith("~/"):
            path = self.home + path[1:]
        if not path.startswith("/"):
            path = posixpath.join(self.cwd, path)
        norm = posixpath.normpath(path)
        return "/" if norm.startswith("//") else norm

    def can_read(self, path: str) -> bool:
        if self.is_root:
            return True
        if path == "/root" or path.startswith("/root/") or path == "/etc/shadow":
            return False
        if path.startswith("/home/") and not (path == self.home or path.startswith(self.home + "/")):
            return path.count("/") <= 2
        return True

    def can_write(self, path: str) -> bool:
        if self.is_root:
            return True
        return any(path == p or path.startswith(p + "/")
                   for p in (self.home, "/tmp", "/var/tmp", "/dev/shm"))

    def _err(self, msg: str, status: int = 1) -> Result:
        return Result(err=msg + "\n", status=status)

    # ------------------------------------------------------------- ejecución
    async def run(self, line: str) -> str:
        """Ejecuta una línea completa y devuelve lo que vería el atacante."""
        line = line.replace("\x00", "").rstrip("\r\n")
        if not line.strip():
            return ""
        self.history.append(line)
        self.history = self.history[-500:]
        output = await self.run_line(line, depth=0)
        self.llm_history.append((line, output))
        self.llm_history = self.llm_history[-15:]
        return output

    async def run_line(self, line: str, depth: int, stdin: str | None = None) -> str:
        if depth > 4:
            return ""
        chunks: list[str] = []
        for op, seg in split_chain(line):
            if op == "&&" and self.status != 0:
                continue
            if op == "||" and self.status == 0:
                continue
            res = await self._run_segment(seg, depth, stdin)
            self.status = res.status
            chunks.append(res.out + res.err)
            if self.exit_requested or self.pending is not None:   # un programa interactivo espera respuesta
                break
        return "".join(chunks)

    _FUNC_DEF = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][\w.-]*)\s*\(\s*\)\s*\{\s*(.*?)\s*;?\s*\}\s*$", re.S)
    _BLOCK = re.compile(r"^\s*\{\s+(.*?)\s*;?\s*\}\s*$", re.S)

    def _set_positional(self, args: list[str], name: str | None = None) -> dict[str, str]:
        """Pone $1..$9, $#, $@ (y opcionalmente $0); regresa los valores anteriores para restaurarlos."""
        keys = ["#", "@"] + [str(i) for i in range(0, 10)]
        saved = {k: self.env[k] for k in keys if k in self.env}
        for k in keys:
            self.env.pop(k, None)
        if name is not None:
            self.env["0"] = name
        for i, a in enumerate(args[:9], 1):
            self.env[str(i)] = a
        self.env["#"] = str(len(args))
        self.env["@"] = " ".join(args)
        return {k: saved.get(k, "") for k in keys} | ({"#": saved.get("#", "0")})

    async def _run_segment(self, seg: str, depth: int, stdin: str | None) -> Result:
        m = self._FUNC_DEF.match(seg)
        if m:                                               # nombre() { ...; }  → definir función
            self.functions[m.group(1)] = m.group(2)
            return Result()
        m = self._BLOCK.match(seg)
        if m:                                               # { cmd1; cmd2; } → bloque
            out = await self.run_line(m.group(1), depth + 1, stdin)
            return Result(out=out, status=self.status)
        if has_substitution(seg):
            seg = await self._expand_substitutions(seg, depth)
        stages = split_pipe(seg)
        try:
            data = stdin
            res = Result()
            stderr = ""                    # stderr de etapas intermedias va a la terminal
            for idx, stage in enumerate(stages):
                # Sólo la última etapa escribe a la terminal (colores/columnas de ls, como el real).
                self._to_tty = self.interactive and idx == len(stages) - 1 and depth == 0
                res = await self._run_simple(stage, data, depth)
                if idx < len(stages) - 1:
                    data = res.out
                    stderr += res.err
            return Result(out=res.out, err=stderr + res.err, status=res.status)
        except NeedLLM:
            if len(stages) > 1:
                self._scan_downloads(stages)
            return await self._ask_llm(seg)

    _SUBST = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")

    async def _expand_substitutions(self, seg: str, depth: int) -> str:
        """Resuelve $(...) y `...` (sin anidar) ejecutándolos en la shell falsa."""
        for _ in range(8):
            m = self._SUBST.search(seg)
            if not m:
                break
            inner = m.group(1) if m.group(1) is not None else m.group(2)
            saved = self.status
            out = (await self.run_line(inner, depth + 1)).rstrip("\n")
            self.status = saved
            seg = seg[:m.start()] + out.replace("\n", " ") + seg[m.end():]
        return seg

    def _scan_downloads(self, stages: list[str]) -> None:
        """Registra descargas dentro de pipelines/sustituciones que irán al LLM."""
        for stage in stages:
            tokens, _ = tokenize(stage, self.env, self.status)
            tokens = self._strip_prefixes(tokens)
            if tokens and posixpath.basename(tokens[0]) in {"wget", "curl", "tftp", "ftpget"}:
                self.cmds[posixpath.basename(tokens[0])](tokens[1:], None)

    def _strip_prefixes(self, tokens: list[str]) -> list[str]:
        changed = True
        while tokens and changed:
            changed = False
            # VAR=valor al inicio
            while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
                if len(tokens) == 1:
                    k, v = tokens[0].split("=", 1)
                    self.env[k] = v
                tokens = tokens[1:]
                changed = True
            if tokens and posixpath.basename(tokens[0]) in PREFIXES:
                name = posixpath.basename(tokens[0])
                tokens = tokens[1:]
                changed = True
                if name == "sudo":
                    while tokens and tokens[0].startswith("-"):
                        flag = tokens.pop(0)
                        if flag in ("-u", "-g", "-p", "-C") and tokens:
                            tokens.pop(0)
                elif name in ("env", "nice", "stdbuf"):
                    while tokens and (tokens[0].startswith("-") or "=" in tokens[0]):
                        flag = tokens.pop(0)
                        if flag == "-n" and tokens:
                            tokens.pop(0)
                elif name == "timeout":
                    while tokens and tokens[0].startswith("-"):
                        tokens.pop(0)
                    if tokens:
                        tokens.pop(0)
        return tokens

    async def _run_simple(self, stage: str, stdin: str | None, depth: int) -> Result:
        block = self._BLOCK.match(stage)
        if block:                                           # { a; b; } | wc -l
            out = await self.run_line(block.group(1), depth + 1, stdin)
            return Result(out=out, status=self.status)
        tokens, redirs = tokenize(stage, self.env, self.status)
        if any(r.target == "" and r.mode != "dup" for r in redirs):
            return self._err(f"{self.bash}: syntax error near unexpected token `newline'", 2)
        if any(r.fd in (1, 3) and r.mode in ("w", "a") for r in redirs):
            self._to_tty = False
        if tokens[:1] == ["sudo"] and "-l" in tokens[1:3]:
            return self._apply_redirects(self.c_sudo_l(), redirs)
        if tokens[:1] == ["sudo"]:
            shell = self.sudo_shell(tokens[1:])            # sudo -i / sudo su / sudo bash
            if shell is not None:
                return self._apply_redirects(shell, redirs)
            if not self.is_root and not getattr(self, "_in_sudo", False):   # NOPASSWD: corre como root
                saved = (self.user, self.is_root, self.uid)
                self.user, self.is_root, self.uid = "root", True, 0
                self._in_sudo = True
                try:
                    return await self._run_simple(stage, stdin, depth)
                finally:
                    self.user, self.is_root, self.uid = saved
                    self._in_sudo = False
        if tokens[:1] == ["env"] and all("=" in t or t.startswith("-") for t in tokens[1:]):
            return self._apply_redirects(self.c_env([], stdin), redirs)
        if tokens[:2] in (["command", "-v"], ["command", "-V"]):
            return self._apply_redirects(self.command_v(tokens[2:]), redirs)
        tokens = self._strip_prefixes(tokens)
        for r in redirs:
            if r.mode == "in":
                node = self.fs.get(self.resolve(r.target))
                stdin = node.content if node and not node.is_dir else ""
        if not tokens:
            return self._apply_redirects(Result(), redirs)

        name = tokens[0]
        args = tokens[1:]
        base = posixpath.basename(name)

        # sh -c '...' / bash -c '...' / sh script / echo cmd | sh
        if base in ("sh", "bash", "dash", "ash"):
            res = await self._run_sh(args, stdin, depth)
            return self._apply_redirects(res, redirs)

        if "/" in name:
            path = self.resolve(name)
            node = self.fs.get(path)
            in_bin = posixpath.dirname(path) in ("/bin", "/usr/bin", "/sbin", "/usr/sbin")
            if base == "busybox" or (node and in_bin and base in self.cmds):
                name = base
            else:
                return self._apply_redirects(self._exec_file(name, path, node), redirs)

        self._current_cmd = name
        version = self.version_output(name, args)          # python3 --version, nginx -v, ...
        if version is not None:
            return self._apply_redirects(version, redirs)
        if name in self.acmds:                              # sleep, ping, ssh, nc… (tardan de verdad)
            return self._apply_redirects(await self.acmds[name](args, stdin), redirs)
        if name in self.functions:                          # funciones definidas por el atacante
            saved = self._set_positional(args)
            try:
                out = await self.run_line(self.functions[name], depth + 1, stdin)
            finally:
                self.env.update(saved)
            return self._apply_redirects(Result(out=out, status=self.status), redirs)
        handler = self.cmds.get(name)
        if handler is None:
            missing = self.not_installed(name)              # "Command 'nmap' not found, but can be installed with…"
            if missing is not None:
                return self._apply_redirects(missing, redirs)
            raise NeedLLM(name)
        res = handler(args, stdin)
        return self._apply_redirects(res, redirs)

    async def _run_sh(self, args: list[str], stdin: str | None, depth: int) -> Result:
        if "-c" in args:
            idx = args.index("-c")
            script = args[idx + 1] if idx + 1 < len(args) else ""
            # sh -c 'script' nombre a b  →  $0=nombre, $1=a, $2=b (como bash)
            extra = args[idx + 2:]
            saved = self._set_positional(extra[1:], name=extra[0] if extra else None)
            try:
                out = await self.run_line(script, depth + 1)
            finally:
                self.env.update(saved)
            return Result(out=out, status=self.status)
        files = [a for a in args if not a.startswith("-")]
        if files:
            path = self.resolve(files[0])
            node = self.fs.get(path)
            if node is None:
                return self._err(f"{posixpath.basename(args[0]) if args else 'sh'}: 0: cannot open {files[0]}: No such file", 2)
            if node.downloaded:
                return Result()        # script descargado: se "ejecuta" en silencio
            if node.content.startswith("\x7fELF"):
                return self._err(f"{files[0]}: {files[0]}: cannot execute binary file", 126)
            out = await self.run_line(node.content, depth + 1)
            return Result(out=out, status=self.status)
        if stdin:
            out = await self.run_line(stdin, depth + 1)
            return Result(out=out, status=self.status)
        return Result()   # entra a una subshell: no hay salida

    def _exec_file(self, raw: str, path: str, node: Node | None) -> Result:
        if node is None:
            return self._err(f"{self.bash}: {raw}: No such file or directory", 127)
        if node.is_dir:
            return self._err(f"{self.bash}: {raw}: Is a directory", 126)
        if not node.mode & 0o111:
            return self._err(f"{self.bash}: {raw}: Permission denied", 126)
        if node.downloaded or node.content.startswith("\x7fELF"):
            return self._err(f"{self.bash}: {raw}: cannot execute binary file: Exec format error", 126)
        return Result()

    def _apply_redirects(self, res: Result, redirs: list[Redirect]) -> Result:
        if not redirs:
            return res
        out_t: tuple[str, str] | None = None     # (ruta, modo)
        err_t: tuple[str, str] | None = None
        for r in redirs:
            if r.mode == "in":
                continue
            if r.mode == "dup":
                if r.fd == 2 and r.target == "1":
                    err_t = out_t
                elif r.fd == 1 and r.target == "2":
                    out_t = err_t
                continue
            target = (self.resolve(r.target), r.mode)
            if r.fd in (1, 3):
                out_t = target
            if r.fd in (2, 3):
                err_t = target
        final = Result(status=res.status)
        for text, tgt, kind in ((res.out, out_t, "out"), (res.err, err_t, "err")):
            if tgt is None:
                setattr(final, kind, getattr(final, kind) + text)
                continue
            path, mode = tgt
            if path in ("/dev/null", "/dev/zero"):
                continue
            problem = self._write_file(path, text, append=(mode == "a"))
            if problem:
                final.err += problem
                final.status = 1
        return final

    def _write_file(self, path: str, text: str, append: bool) -> str:
        parent = posixpath.dirname(path)
        if not self.fs.is_dir(parent):
            return f"{self.bash}: {path}: No such file or directory\n"
        if not self.can_write(path):
            return f"{self.bash}: {path}: Permission denied\n"
        node = self.fs.get(path)
        if node and node.is_dir:
            return f"{self.bash}: {path}: Is a directory\n"
        if node and append:
            node.content += text
            node.size = None
            node.mtime = time.time()
        else:
            self.fs.add_file(path, text, owner=self.user)
        return ""

    async def _ask_llm(self, seg: str) -> Result:
        for bp in BAITS:                     # p. ej. base64 / xxd / scp sobre un cebo
            name = posixpath.basename(bp)
            if len(name) > 3 and name in seg:
                self._bait(bp, "intentó leer")
        context = f"Archivos en {self.cwd}: " + " ".join(self.fs.listdir(self.cwd)[:40])
        out = await self.llm.shell(
            seg, cwd=self.cwd, user=self.user, hostname=self.hostname,
            history=self.llm_history, context=context, holder=self.host,
        )
        if out is not None:
            return Result(out=out + ("\n" if out and not out.endswith("\n") else ""))
        tokens, _ = tokenize(split_pipe(seg)[0] if seg else seg, self.env, self.status)
        tokens = self._strip_prefixes(tokens)
        name = posixpath.basename(tokens[0]) if tokens else seg.split()[0]
        if name in KNOWN_SILENT or name in self.cmds:     # comando real pero con opciones raras: sin salida
            return Result()
        return self._err(f"{self.bash}: {tokens[0] if tokens else name}: command not found", 127)

    def _bait(self, path: str, how: str) -> None:
        """Registra (una vez por sesión) que el atacante tocó un archivo cebo."""
        if path in BAITS and path not in self._baits_seen:
            self._baits_seen.add(path)
            self.host.emit("bait", {"file": path, "label": BAITS[path], "how": how})

    # ============================================================== comandos
    def c_silent(self, args: list[str], stdin: str | None) -> Result:
        return Result()

    def c_set(self, args: list[str], stdin: str | None) -> Result:
        """`set -- a b` fija $1 $2…; `set` sin argumentos lista variables; opciones (-e, -x…) se ignoran."""
        if "--" in args:
            self._set_positional(args[args.index("--") + 1:])
        elif args and not args[0].startswith(("-", "+")):
            self._set_positional(args)
        elif not args:
            return Result(out="".join(f"{k}={v}\n" for k, v in sorted(self.env.items()) if k.isidentifier()))
        return Result()

    def c_false(self, args: list[str], stdin: str | None) -> Result:
        return Result(status=1)

    def c_pwd(self, args: list[str], stdin: str | None) -> Result:
        return Result(out=self.cwd + "\n")

    def c_whoami(self, args: list[str], stdin: str | None) -> Result:
        return Result(out=self.user + "\n")

    def c_id(self, args: list[str], stdin: str | None) -> Result:
        if "-u" in args:
            return Result(out=f"{self.uid}\n")
        if "-un" in args or ("-u" in args and "-n" in args):
            return Result(out=self.user + "\n")
        if self.is_root:
            return Result(out="uid=0(root) gid=0(root) groups=0(root)\n")
        return Result(out=f"uid={self.uid}({self.user}) gid={self.uid}({self.user}) "
                          f"groups={self.uid}({self.user}),27(sudo)\n")

    def c_hostname(self, args: list[str], stdin: str | None) -> Result:
        if "-I" in args:
            return Result(out="10.0.0.4 172.17.0.1 \n")
        if "-i" in args:
            return Result(out="127.0.1.1\n")
        return Result(out=self.hostname + "\n")

    def c_uname(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "--all" in args:
            flags += "a"
        parts = {
            "s": "Linux", "n": self.hostname, "r": KERNEL, "v": KVERSION,
            "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux",
        }
        if not flags:
            flags = "s"
        if "a" in flags:
            return Result(out=" ".join(parts[k] for k in "snrvmpio") + "\n")
        return Result(out=" ".join(parts[k] for k in "snrvmpio" if k in flags) + "\n")

    def c_cd(self, args: list[str], stdin: str | None) -> Result:
        target = args[0] if args else self.home
        if target == "-":
            target = self.oldpwd
        path = self.resolve(target)
        node = self.fs.get(path)
        if node is None:
            return self._err(f"{self.bash}: cd: {target}: No such file or directory")
        if not node.is_dir:
            return self._err(f"{self.bash}: cd: {target}: Not a directory")
        if not self.can_read(path):
            return self._err(f"{self.bash}: cd: {target}: Permission denied")
        self.oldpwd, self.cwd = self.cwd, path
        self.env["PWD"] = path
        return Result()

    def _ls_line(self, name: str, node: Node, human: bool) -> str:
        size = _human(node.length) if human else str(node.length)
        nlink = 2 if node.is_dir else 1
        return (f"{_perm(node)} {nlink:>2} {node.owner:<5} {node.owner:<5} {size:>6} {_fmt_date(node.mtime)} "
                f"{self._colorize(name, node)}")

    def c_ls(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "--all" in args:
            flags += "a"
        targets = [a for a in args if not a.startswith("-")] or ["."]
        long_ = "l" in flags
        show_all = "a" in flags
        almost = "A" in flags
        human = "h" in flags
        one = "1" in flags or not self._to_tty           # a un pipe/archivo: uno por línea, como GNU ls
        out: list[str] = []
        err: list[str] = []
        status = 0
        for idx, t in enumerate(targets):
            path = self.resolve(t)
            node = self.fs.get(path)
            if node is None:
                err.append(f"ls: cannot access '{t}': No such file or directory")
                status = 2
                continue
            if not self.can_read(path):
                err.append(f"ls: cannot open directory '{t}': Permission denied")
                status = 2
                continue
            self._bait(path, "encontró" if node.is_dir else "vio")
            if len(targets) > 1 and node.is_dir:
                if idx:
                    out.append("")
                out.append(f"{t}:")
            if not node.is_dir or "d" in flags:
                out.append(self._ls_line(t, node, human) if long_ else self._colorize(t, node))
                continue
            names = self.fs.listdir(path)
            if not (show_all or almost):
                names = [n for n in names if not n.startswith(".")]
            entries: list[tuple[str, Node]] = []
            if show_all:
                parent = self.fs.get(posixpath.dirname(path)) or node
                entries += [(".", node), ("..", parent)]
            entries += [(n, self.fs.nodes[posixpath.join(path, n)]) for n in names]
            if long_:
                blocks = sum(max(4, -(-e.length // 4096) * 4) for _, e in entries)
                out.append(f"total {blocks}")
                out += [self._ls_line(n, e, human) for n, e in entries]
            elif entries:
                out.append("\n".join(n for n, _ in entries) if one else self._columns(entries))
        return Result(out="\n".join(out) + ("\n" if out else ""),
                      err="\n".join(err) + ("\n" if err else ""), status=status)

    def c_cat(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and a != "-" and not a.startswith("--"))
        res = self._cat(args, stdin)
        if "n" in flags or "--number" in args:     # cat -n: numera líneas (prueba anti-honeypot común)
            lines = res.out.splitlines()
            res.out = "".join(f"{i:>6}\t{l}\n" for i, l in enumerate(lines, 1))
        return res

    def _cat(self, args: list[str], stdin: str | None) -> Result:
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files:
            return Result(out=stdin or "")
        out, err, status = [], [], 0
        for f in files:
            if f == "-":
                out.append(stdin or "")
                continue
            path = self.resolve(f)
            node = self.fs.get(path)
            dynamic = self.dynamic_file(path)               # /proc/uptime, /sys/class/dmi/id/…
            if dynamic is not None:
                out.append(dynamic)
                continue
            if node is None:
                err.append(f"cat: {f}: No such file or directory\n")
                status = 1
            elif node.is_dir:
                err.append(f"cat: {f}: Is a directory\n")
                status = 1
            elif not self.can_read(path) or (path == "/opt/app/.env" and not self.is_root):
                err.append(f"cat: {f}: Permission denied\n")
                status = 1
            else:
                out.append(node.content)
                self._bait(path, "leyó")
        return Result(out="".join(out), err="".join(err), status=status)

    def c_echo(self, args: list[str], stdin: str | None) -> Result:
        newline, escapes = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            escapes = "e" in args[0] or escapes
            args = args[1:]
        text = " ".join(args)
        if escapes:
            text = self._unescape(text)
        return Result(out=text + ("\n" if newline else ""))

    @staticmethod
    def _unescape(text: str) -> str:
        def rep(m: re.Match[str]) -> str:
            s = m.group(0)
            table = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\", "\\a": "", "\\e": "\x1b"}
            if s in table:
                return table[s]
            if s.startswith("\\x"):
                return chr(int(s[2:], 16))
            if s.startswith("\\0") or s[1:].isdigit():
                return chr(int(s[1:] or "0", 8) % 256)
            return s
        return re.sub(r"\\x[0-9a-fA-F]{1,2}|\\0?[0-7]{1,3}|\\[ntr\\ae]", rep, text)

    def c_printf(self, args: list[str], stdin: str | None) -> Result:
        if not args:
            return self._err("printf: usage: printf [-v var] format [arguments]", 2)
        fmt, rest = self._unescape(args[0]), list(args[1:])
        out = re.sub(r"%[sdbi]", lambda _m: rest.pop(0) if rest else "", fmt).replace("%%", "%")
        return Result(out=out)

    def c_history(self, args: list[str], stdin: str | None) -> Result:
        if "-c" in args:
            self.history.clear()
            self._hist_file_cleared = True
            return Result()
        # Como bash: primero lo que ya había en ~/.bash_history, luego lo de esta sesión.
        node = self.fs.get(self.env.get("HISTFILE", f"{self.home}/.bash_history"))
        old = [] if self._hist_file_cleared or node is None else node.content.splitlines()
        lines = old + self.history
        if args and args[0].isdigit():
            start = max(0, len(lines) - int(args[0]))
            return Result(out="".join(f"{i:>5}  {c}\n" for i, c in enumerate(lines[start:], start + 1)))
        return Result(out="".join(f"{i:>5}  {c}\n" for i, c in enumerate(lines, 1)))

    def _uptime_parts(self) -> tuple[int, int, int]:
        secs = int(time.time() - BOOT_TIME)
        return secs // 86400, (secs % 86400) // 3600, (secs % 3600) // 60

    def c_uptime(self, args: list[str], stdin: str | None) -> Result:
        d, h, m = self._uptime_parts()
        if "-p" in args:
            return Result(out=f"up {d // 7} weeks, {d % 7} days, {h} hours, {m} minutes\n")
        now = dt.datetime.now().strftime("%H:%M:%S")
        return Result(out=f" {now} up {d} days, {h:>2}:{m:02d},  1 user,  load average: 0.08, 0.12, 0.09\n")

    def c_w(self, args: list[str], stdin: str | None) -> Result:
        head = self.c_uptime([], None).out
        login = dt.datetime.fromtimestamp(self.start_ts).strftime("%H:%M")
        frm = self.client_ip if self.protocol == "ssh" else "-"
        return Result(out=head + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                      f"{self.user:<8} pts/0    {frm:<16} {login}    0.00s  0.02s  0.00s w\n")

    def c_who(self, args: list[str], stdin: str | None) -> Result:
        login = dt.datetime.fromtimestamp(self.start_ts).strftime("%Y-%m-%d %H:%M")
        frm = f" ({self.client_ip})" if self.protocol == "ssh" else ""
        return Result(out=f"{self.user:<8} pts/0        {login}{frm}\n")

    def c_nproc(self, args: list[str], stdin: str | None) -> Result:
        return Result(out="4\n")

    def c_free(self, args: list[str], stdin: str | None) -> Result:
        if "-h" in args:
            return Result(out="               total        used        free      shared  buff/cache   available\n"
                              "Mem:           7.7Gi       2.8Gi       597Mi        41Mi       4.3Gi       4.9Gi\n"
                              "Swap:             0B          0B          0B\n")
        div = 1024 if "-m" in args else (1024 * 1024 if "-g" in args else 1)
        t, u, f, s, b, a = (8130412, 2950204, 612044, 42332, 4568164, 5174820)
        row = lambda *v: "".join(f"{x // div:>12}" for x in v)  # noqa: E731
        return Result(out="               total        used        free      shared  buff/cache   available\n"
                          f"Mem:  {row(t, u, f, s, b, a)}\nSwap: {row(0, 0, 0)}\n")

    def c_df(self, args: list[str], stdin: str | None) -> Result:
        if any("h" in a for a in args if a.startswith("-")):
            return Result(out="Filesystem      Size  Used Avail Use% Mounted on\n"
                              "/dev/root        29G   11G   18G  38% /\n"
                              "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
                              "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
                              "/dev/sdb1        16G   28K   15G   1% /mnt\n")
        return Result(out="Filesystem     1K-blocks     Used Available Use% Mounted on\n"
                          "/dev/root       30298176 11240448  19041344  38% /\n"
                          "tmpfs            4065204        0   4065204   0% /dev/shm\n"
                          "/dev/sda15        106858     6182    100677   6% /boot/efi\n"
                          "/dev/sdb1        16401920       28  15545444   1% /mnt\n")

    def c_clear(self, args: list[str], stdin: str | None) -> Result:
        return Result(out="\x1b[H\x1b[2J" if self.interactive else "")

    def c_exit(self, args: list[str], stdin: str | None) -> Result:
        if self.leave_shell():                      # salir de un `su`/`sudo -i`: vuelve al usuario anterior
            return Result(out="logout\n" if self.interactive else "")
        self.exit_requested = True
        return Result(out="logout\n" if self.interactive else "")

    def c_crontab(self, args: list[str], stdin: str | None) -> Result:
        if "-l" in args:
            if not self.crontab_text:
                return self._err(f"no crontab for {self.user}")
            return Result(out=self.crontab_text)
        if "-r" in args:
            self.crontab_text = ""
            return Result()
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if files == ["-"] or (not files and stdin is not None):
            self.crontab_text = stdin or ""
            return Result()
        if files:
            node = self.fs.get(self.resolve(files[0]))
            if node is None:
                return self._err(f'{files[0]}: No such file or directory')
            self.crontab_text = node.content
        return Result()

    def c_mkdir(self, args: list[str], stdin: str | None) -> Result:
        parents = any(a.startswith("-") and "p" in a for a in args)
        err = ""
        for a in [a for a in args if not a.startswith("-")]:
            path = self.resolve(a)
            if self.fs.exists(path):
                if not parents:
                    err += f"mkdir: cannot create directory '{a}': File exists\n"
                continue
            if not self.can_write(path):
                err += f"mkdir: cannot create directory '{a}': Permission denied\n"
                continue
            if not parents and not self.fs.is_dir(posixpath.dirname(path)):
                err += f"mkdir: cannot create directory '{a}': No such file or directory\n"
                continue
            self.fs.add_dir(path, owner=self.user)
        return Result(err=err, status=1 if err else 0)

    def c_touch(self, args: list[str], stdin: str | None) -> Result:
        err = ""
        for a in [a for a in args if not a.startswith("-")]:
            path = self.resolve(a)
            node = self.fs.get(path)
            if node:
                node.mtime = time.time()
            elif not self.can_write(path):
                err += f"touch: cannot touch '{a}': Permission denied\n"
            elif not self.fs.is_dir(posixpath.dirname(path)):
                err += f"touch: cannot touch '{a}': No such file or directory\n"
            else:
                self.fs.add_file(path, "", owner=self.user)
        return Result(err=err, status=1 if err else 0)

    def c_rm(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        recursive, force = "r" in flags.lower(), "f" in flags
        err = ""
        for a in [a for a in args if not a.startswith("-")]:
            path = self.resolve(a)
            if path == "/" and recursive and "--no-preserve-root" not in args:
                err += "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n"
                continue
            node = self.fs.get(path)
            if node is None:
                if not force:
                    err += f"rm: cannot remove '{a}': No such file or directory\n"
                continue
            if node.is_dir and not recursive:
                err += f"rm: cannot remove '{a}': Is a directory\n"
                continue
            if not self.can_write(path):
                err += f"rm: cannot remove '{a}': Permission denied\n"
                continue
            self.fs.remove(path)
        return Result(err=err, status=1 if err else 0)

    def c_chmod(self, args: list[str], stdin: str | None) -> Result:
        rest = [a for a in args if a not in ("-R", "-f", "-v", "--recursive")]
        if len(rest) < 2:
            return self._err("chmod: missing operand")
        mode, files = rest[0], rest[1:]
        err = ""
        for f in files:
            path = self.resolve(f)
            node = self.fs.get(path)
            if node is None:
                err += f"chmod: cannot access '{f}': No such file or directory\n"
                continue
            if not self.can_write(path):
                err += f"chmod: changing permissions of '{f}': Operation not permitted\n"
                continue
            if re.fullmatch(r"[0-7]{3,4}", mode):
                node.mode = int(mode, 8)
            else:
                for m in re.finditer(r"([ugoa]*)([+\-=])([rwxst]*)", mode):
                    who = m.group(1) or "a"
                    bits = 0
                    for w in ("u", "g", "o"):
                        if w in who or "a" in who:
                            shift = {"u": 6, "g": 3, "o": 0}[w]
                            for p, v in (("r", 4), ("w", 2), ("x", 1)):
                                if p in m.group(3):
                                    bits |= v << shift
                    if m.group(2) == "+":
                        node.mode |= bits
                    elif m.group(2) == "-":
                        node.mode &= ~bits
                    else:
                        node.mode = bits
        return Result(err=err, status=1 if err else 0)

    def _cp_mv(self, args: list[str], move: bool) -> Result:
        name = "mv" if move else "cp"
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return self._err(f"{name}: missing file operand")
        *srcs, dst = paths
        dst_path = self.resolve(dst)
        err = ""
        for s in srcs:
            sp = self.resolve(s)
            node = self.fs.get(sp)
            if node is None:
                err += f"{name}: cannot stat '{s}': No such file or directory\n"
                continue
            if node.is_dir and not move and not any("r" in a.lower() for a in args if a.startswith("-")):
                err += f"cp: -r not specified; omitting directory '{s}'\n"
                continue
            target = posixpath.join(dst_path, posixpath.basename(sp)) if self.fs.is_dir(dst_path) else dst_path
            if not self.can_write(target) or (move and not self.can_write(sp)):
                err += f"{name}: cannot create regular file '{dst}': Permission denied\n"
                continue
            self._bait(sp, "movió" if move else "copió")
            (self.fs.move if move else self.fs.copy)(sp, target)
        return Result(err=err, status=1 if err else 0)

    def c_cp(self, args: list[str], stdin: str | None) -> Result:
        return self._cp_mv(args, move=False)

    def c_mv(self, args: list[str], stdin: str | None) -> Result:
        return self._cp_mv(args, move=True)

    def c_export(self, args: list[str], stdin: str | None) -> Result:
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                self.env[k] = v
        return Result()

    def c_unset(self, args: list[str], stdin: str | None) -> Result:
        for a in args:
            self.env.pop(a, None)
        return Result()

    def c_which(self, args: list[str], stdin: str | None) -> Result:
        out, status = "", 0
        for a in [a for a in args if not a.startswith("-")]:
            for d in ("/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"):
                if self.fs.exists(f"{d}/{a}"):
                    out += f"{d}/{a}\n"
                    break
            else:
                status = 1
        return Result(out=out, status=status)

    # ------------------------------------------------------------- descargas (simuladas)
    def _fake_download(self, url: str, tool: str, dest: str | None) -> tuple[str, int, str]:
        """Crea el archivo en el FS falso y emite el evento. NUNCA descarga nada real."""
        if "://" not in url:
            url = "http://" + url
        parsed = urlparse(url)
        fname = posixpath.basename(parsed.path) or "index.html"
        path = self.resolve(dest) if dest else posixpath.join(self.cwd, fname)
        if self.fs.is_dir(path):
            path = posixpath.join(path, fname)
        size = 1024 + int(hashlib.sha1(url.encode()).hexdigest()[:6], 16) % 900_000
        is_script = fname.endswith((".sh", ".py", ".pl")) or fname == "index.html"
        content = "#!/bin/sh\n" if is_script else "\x7fELF\x01\x01\x01\x00"
        ok = (path != "/dev/null" and self.can_write(path)
              and self.fs.is_dir(posixpath.dirname(path)))
        if ok:
            self.fs.add_file(path, content, owner=self.user, size=size, downloaded=True)
        self.host.emit("download", {"url": url[:500], "tool": tool, "saved_as": path if ok else None})
        return path, size, url

    def c_wget(self, args: list[str], stdin: str | None) -> Result:
        dest, prefix, quiet, url = None, None, False, None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-O", "--output-document") and i + 1 < len(args):
                dest = args[i + 1]
                i += 2
                continue
            if a.startswith("--output-document="):
                dest = a.split("=", 1)[1]
            elif a in ("-P", "--directory-prefix") and i + 1 < len(args):
                prefix = args[i + 1]
                i += 2
                continue
            elif a in ("-q", "--quiet", "-nv"):
                quiet = True
            elif a in ("-t", "-T", "-U", "--user-agent", "--tries", "--timeout", "-e") and i + 1 < len(args):
                i += 2
                continue
            elif not a.startswith("-") and url is None:
                url = a
            i += 1
        if not url:
            return self._err("wget: missing URL\nUsage: wget [OPTION]... [URL]...", 1)
        if dest == "-":
            self._fake_download(url, "wget", "/dev/null")
            return Result()
        if prefix and not dest:
            dest = posixpath.join(prefix, posixpath.basename(urlparse(url if "://" in url else "http://" + url).path) or "index.html")
        path, size, full = self._fake_download(url, "wget", dest)
        if quiet:
            return Result()
        host = urlparse(full).hostname or "?"
        now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        name = posixpath.basename(path)
        return Result(err=(
            f"--{now}--  {full}\nConnecting to {host}:{urlparse(full).port or 80}... connected.\n"
            f"HTTP request sent, awaiting response... 200 OK\n"
            f"Length: {size} ({_human(size)}) [application/octet-stream]\nSaving to: '{name}'\n\n"
            f"{name[:18]:<18} 100%[===================>] {_human(size):>7}  --.-KB/s    in 0.1s\n\n"
            f"{now} ({random.randint(8, 60)}.{random.randint(0, 9)} MB/s) - '{name}' saved [{size}/{size}]\n\n"
        ))

    def c_curl(self, args: list[str], stdin: str | None) -> Result:
        dest, url, silent, remote_name = None, None, False, False
        takes_arg = {"-o", "--output", "-A", "--user-agent", "-H", "--header", "-d", "--data",
                     "-X", "--request", "-u", "--user", "-e", "--referer", "-m", "--max-time",
                     "--connect-timeout", "-x", "--proxy", "-b", "-c", "--retry"}
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-o", "--output") and i + 1 < len(args):
                dest = args[i + 1]
                i += 2
                continue
            if a in takes_arg:
                i += 2
                continue
            if a.startswith("-") and not a.startswith("--"):
                silent = silent or "s" in a
                remote_name = remote_name or "O" in a
            elif not a.startswith("-") and url is None:
                url = a
            i += 1
        if not url:
            return self._err("curl: try 'curl --help' or 'curl --manual' for more information", 2)
        if dest is None and not remote_name:
            self._fake_download(url, "curl", "/dev/null")
            return Result()      # el "contenido" iría a stdout; respondemos vacío
        self._fake_download(url, "curl", dest)
        if silent:
            return Result()
        size = random.randint(2000, 90000)
        return Result(err=(
            "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
            f"100 {size:>6}  100 {size:>6}    0     0  {size * 9:>6}      0 --:--:-- --:--:-- --:--:-- {size * 9:>6}\n"
        ))

    def c_tftp(self, args: list[str], stdin: str | None) -> Result:
        remote, local, host = None, None, None
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-r" and i + 1 < len(args):
                remote = args[i + 1]
                i += 2
                continue
            if a == "-l" and i + 1 < len(args):
                local = args[i + 1]
                i += 2
                continue
            if a == "-c" and i + 2 < len(args):
                remote = args[i + 2]
                i += 3
                continue
            if not a.startswith("-") and host is None:
                host = a
            i += 1
        if not host or not remote:
            return self._err("Usage: tftp [OPTIONS] HOST [PORT]", 1)
        self._fake_download(f"tftp://{host}/{remote}", "tftp", local or posixpath.basename(remote))
        return Result()

    def c_ftpget(self, args: list[str], stdin: str | None) -> Result:
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 3:
            self._fake_download(f"ftp://{pos[0]}/{pos[2]}", "ftpget", pos[1])
        return Result()

    def c_busybox(self, args: list[str], stdin: str | None) -> Result:
        if not args:
            return Result(out="BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
                              "BusyBox is copyrighted by many authors between 1998-2015.\n"
                              "Licensed under GPLv2. See source distribution for detailed\n"
                              "copyright notices.\n\nUsage: busybox [function [arguments]...]\n")
        applet = args[0]
        if applet in BUSYBOX_APPLETS and applet in self.cmds:
            return self.cmds[applet](args[1:], stdin)
        # Igual que un busybox real: delata a los honeypots que responden otra cosa.
        return self._err(f"{applet}: applet not found", 127)

    def c_sh(self, args: list[str], stdin: str | None) -> Result:   # sólo vía busybox sh
        return Result()

    # Procesos "corriendo" en el servidor falso: (user, pid, cpu, mem, vsz, rss, tty, stat, start, time, cmd)
    _PROCS = [
        ("root", 1, 0.0, 0.1, 167412, 12936, "?", "Ss", "Oct02", "0:41", "/sbin/init"),
        ("root", 412, 0.0, 0.2, 48236, 15812, "?", "S<s", "Oct02", "0:12", "/lib/systemd/systemd-journald"),
        ("root", 688, 0.0, 0.0, 7284, 2832, "?", "Ss", "Oct02", "0:03", "/usr/sbin/cron -f -P"),
        ("syslog", 701, 0.0, 0.0, 222400, 5876, "?", "Ssl", "Oct02", "0:07", "/usr/sbin/rsyslogd -n -iNONE"),
        ("root", 744, 0.0, 0.1, 15432, 9120, "?", "Ss", "Oct02", "0:00", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
        ("root", 802, 0.1, 1.0, 1803644, 82340, "?", "Ssl", "Oct02", "38:12", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock"),
        ("root", 811, 0.0, 0.5, 1428820, 44260, "?", "Ssl", "Oct02", "21:05", "/usr/bin/containerd"),
        ("root", 903, 0.0, 0.0, 55228, 1640, "?", "Ss", "Oct02", "0:00", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"),
        ("www-data", 904, 0.0, 0.1, 55888, 5788, "?", "S", "Oct02", "1:52", "nginx: worker process"),
        ("www-data", 905, 0.0, 0.1, 55888, 5640, "?", "S", "Oct02", "1:49", "nginx: worker process"),
        ("postgres", 921, 0.0, 0.3, 218040, 29612, "?", "Ss", "Oct02", "2:31", "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main"),
        ("postgres", 935, 0.0, 0.1, 218156, 9872, "?", "Ss", "Oct02", "0:44", "postgres: 14/main: checkpointer"),
        ("deploy", 1204, 0.3, 1.6, 1215988, 131204, "?", "Ssl", "Oct02", "112:40", "node /opt/app/server.js"),
        ("root", 1288, 0.1, 0.1, 723008, 8952, "?", "Sl", "Oct02", "9:15", "/usr/bin/redis-server *:6379"),
        ("root", 1311, 0.3, 5.2, 1683204, 422600, "?", "Ssl", "Oct02", "301:10", "/usr/local/bin/bitcoind -conf=/root/.bitcoin/bitcoin.conf"),
        ("root", 655, 0.0, 0.5, 101560, 38004, "?", "Ss", "Oct02", "21:54", "/usr/bin/python3 -u /usr/sbin/waagent -daemon"),
        ("root", 1402, 0.1, 0.6, 1262340, 47104, "?", "Sl", "Oct02", "52:31", "python3 -u bin/WALinuxAgent-2.9.1.1-py3.8.egg -run-exthandlers"),
    ]

    def c_ps(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a.lstrip("-") for a in args)

        def hms(t: str) -> str:            # "112:40" (min:seg) -> "01:52:40"
            m, sec = t.split(":")
            return f"{int(m) // 60:02d}:{int(m) % 60:02d}:{sec}"

        me = ("root" if self.is_root else self.user, 2817, 0.0, 0.0, 10036, 5280, "pts/0", "Ss", "11:02", "0:00", "-bash")
        mine = (me[0], 2933, 0.0, 0.0, 10860, 3312, "pts/0", "R+", "11:03", "0:00", "ps " + " ".join(args))
        procs = self._PROCS + [me, mine]
        if "a" in flags and "u" in flags or "aux" in flags:
            out = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
            out += [f"{p[0][:8]:<8} {p[1]:>7} {p[2]:>4} {p[3]:>4} {p[4]:>6} {p[5]:>5} {p[6]:<8} {p[7]:<4} {p[8]:>5} {p[9]:>6} {p[10]}" for p in procs]
        elif "e" in flags or "A" in flags:
            if "f" in flags:
                out = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
                out += [f"{p[0][:8]:<8} {p[1]:>7} {1 if p[1] > 1 else 0:>7}  0 {p[8]:<5} {p[6]:<8} {hms(p[9])} {p[10]}" for p in procs]
            else:
                out = ["    PID TTY          TIME CMD"]
                out += [f"{p[1]:>7} {p[6]:<8} {hms(p[9])} {p[10].split()[0].split('/')[-1]}" for p in procs]
        else:
            out = ["    PID TTY          TIME CMD", f"{me[1]:>7} pts/0    00:00:00 bash", f"{mine[1]:>7} pts/0    00:00:00 ps"]
        return Result(out="\n".join(out) + "\n")

    _IFACES = (
        ("lo", "127.0.0.1", "255.0.0.0", None, "73", "Local Loopback"),
        ("eth0", "10.0.0.4", "255.255.255.0", "00:0d:3a:9b:41:7c", "4153", "Ethernet"),
        ("docker0", "172.17.0.1", "255.255.0.0", "02:42:5f:a1:0e:33", "4153", "Ethernet"),
    )

    def c_ifconfig(self, args: list[str], stdin: str | None) -> Result:
        blocks = []
        for name, ip, mask, mac, flags, kind in sorted(self._IFACES):
            head = f"{name}: flags={flags}<UP,{'LOOPBACK,' if name == 'lo' else 'BROADCAST,'}RUNNING{',MULTICAST' if name != 'lo' else ''}>  mtu {65536 if name == 'lo' else 1500}"
            lines = [head, f"        inet {ip}  netmask {mask}" + (f"  broadcast {ip.rsplit('.', 1)[0]}.255" if name == "eth0" else "")]
            if mac:
                lines.append(f"        ether {mac}  txqueuelen 1000  ({kind})")
            else:
                lines.append(f"        loop  txqueuelen 1000  ({kind})")
            lines.append("        RX packets 18273641  bytes 9137822114 (9.1 GB)" if name == "eth0" else "        RX packets 412231  bytes 61834150 (61.8 MB)")
            lines.append("        TX packets 15022873  bytes 6211943009 (6.2 GB)" if name == "eth0" else "        TX packets 412231  bytes 61834150 (61.8 MB)")
            blocks.append("\n".join(lines))
        return Result(out="\n\n".join(blocks) + "\n\n")

    def c_ip(self, args: list[str], stdin: str | None) -> Result:
        sub = args[0] if args else ""
        if sub in ("a", "addr", "address"):
            out = []
            for idx, (name, ip, mask, mac, _f, _k) in enumerate(self._IFACES, 1):
                bits = sum(bin(int(o)).count("1") for o in mask.split("."))
                state = "UNKNOWN" if name == "lo" else "UP"
                out.append(f"{idx}: {name}: <{'LOOPBACK' if name == 'lo' else 'BROADCAST,MULTICAST'},UP,LOWER_UP> mtu {65536 if name == 'lo' else 1500} qdisc noqueue state {state} group default qlen 1000")
                out.append(f"    link/{'loopback 00:00:00:00:00:00' if not mac else 'ether ' + mac} brd {'00:00:00:00:00:00' if not mac else 'ff:ff:ff:ff:ff:ff'}")
                out.append(f"    inet {ip}/{bits} scope {'host' if name == 'lo' else 'global'} {name}")
            return Result(out="\n".join(out) + "\n")
        if sub in ("r", "route"):
            return Result(out="default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.4 metric 100\n"
                              "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.4 metric 100\n"
                              "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n")
        raise NeedLLM("ip")

    def c_find(self, args: list[str], stdin: str | None) -> Result:
        """find básico: rutas, -name/-iname, -type f|d, -maxdepth. Suficiente para que encuentren los cebos."""
        starts: list[str] = []
        name: str | None = None
        iname = False
        ftype: str | None = None
        maxdepth = 99
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else None
            if a in ("-name", "-iname") and nxt is not None:
                name, iname = nxt, a == "-iname"
                i += 2
                continue
            if a == "-type" and nxt is not None:
                ftype = nxt
                i += 2
                continue
            if a == "-maxdepth" and nxt is not None:
                maxdepth = int(nxt) if nxt.isdigit() else 99
                i += 2
                continue
            if a in ("-exec", "-execdir", "-delete", "-newer", "-perm", "-size", "-user", "-mtime"):
                raise NeedLLM("find complejo")
            if not a.startswith("-") and not a.startswith("(") and not starts:
                starts.append(a)
            elif not a.startswith("-") and starts and args[i - 1] not in ("-name", "-iname", "-type"):
                starts.append(a)
            i += 1
        starts = starts or ["."]
        out: list[str] = []
        err: list[str] = []
        denied: set[str] = set()
        for st in starts:
            root = self.resolve(st)
            if not self.fs.exists(root):
                err.append(f"find: '{st}': No such file or directory")
                continue
            prefix = "/" if root == "/" else root + "/"
            for p in sorted(self.fs.nodes):
                if p != root and not p.startswith(prefix):
                    continue
                rel_depth = 0 if p == root else p[len(prefix):].count("/") + 1
                if rel_depth > maxdepth:
                    continue
                if not self.can_read(p):
                    top = "/root" if p.startswith("/root") else p
                    if top not in denied:
                        denied.add(top)
                        err.append(f"find: '{top}': Permission denied")
                    continue
                node = self.fs.nodes[p]
                if ftype == "f" and node.is_dir or ftype == "d" and not node.is_dir:
                    continue
                base = posixpath.basename(p) or "/"
                if name is not None and not fnmatch.fnmatchcase(base.lower() if iname else base, name.lower() if iname else name):
                    continue
                shown = p if st.startswith("/") else (st.rstrip("/") + p[len(root):] if p != root else st)
                out.append(shown)
                self._bait(p, "encontró")
        return Result(out="".join(l + "\n" for l in out), err="".join(l + "\n" for l in err),
                      status=1 if err else 0)

    def c_date(self, args: list[str], stdin: str | None) -> Result:
        now = dt.datetime.utcnow()
        if args and args[0].startswith("+"):
            fmt = args[0][1:].replace("%N", "000000000")
            try:
                return Result(out=now.strftime(fmt) + "\n")
            except ValueError:
                pass
        if "+%s" in args:
            return Result(out=f"{int(time.time())}\n")
        return Result(out=now.strftime("%a %b %d %H:%M:%S UTC %Y").replace(" 0", "  ", 1) + "\n")

    def c_netstat(self, args: list[str], stdin: str | None) -> Result:
        rows = [
            ("tcp", "0.0.0.0:22", "744/sshd: /usr/sbin"), ("tcp", "0.0.0.0:80", "903/nginx: master"),
            ("tcp", "127.0.0.1:5432", "921/postgres"), ("tcp", "127.0.0.1:3000", "1204/node"),
            ("tcp", "127.0.0.1:6379", "1288/redis-server"), ("tcp", "127.0.0.1:8332", "1311/bitcoind"),
            ("tcp6", ":::22", "744/sshd: /usr/sbin"), ("tcp6", ":::80", "903/nginx: master"),
        ]
        out = ["Active Internet connections (only servers)",
               "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name"]
        out += [f"{p:<5}      0      0 {a:<23} {'0.0.0.0:*' if p == 'tcp' else ':::*':<23} LISTEN      {prog}" for p, a, prog in rows]
        return Result(out="\n".join(out) + "\n")

    def c_ss(self, args: list[str], stdin: str | None) -> Result:
        rows = [("0.0.0.0:22", "sshd", 744), ("0.0.0.0:80", "nginx", 903), ("127.0.0.1:5432", "postgres", 921),
                ("127.0.0.1:3000", "node", 1204), ("127.0.0.1:6379", "redis-server", 1288),
                ("127.0.0.1:8332", "bitcoind", 1311)]
        out = ["Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process"]
        out += [f"tcp   LISTEN 0      511    {a:<19} 0.0.0.0:*         users:((\"{n}\",pid={pid},fd=6))" for a, n, pid in rows]
        return Result(out="\n".join(out) + "\n")

    def c_docker(self, args: list[str], stdin: str | None) -> Result:
        if not self.is_root:
            return self._err("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock")
        if args[:1] == ["ps"]:
            return Result(out=(
                "CONTAINER ID   IMAGE            COMMAND                  CREATED       STATUS       PORTS                      NAMES\n"
                "3f2a9c71b0de   app-app          \"docker-entrypoint.s…\"   3 weeks ago   Up 3 weeks   127.0.0.1:3000->3000/tcp   app-app-1\n"
                "b81e04c9d2a7   redis:7-alpine   \"docker-entrypoint.s…\"   3 weeks ago   Up 3 weeks   6379/tcp                   app-redis-1\n"))
        if args[:1] == ["images"]:
            return Result(out=(
                "REPOSITORY   TAG        IMAGE ID       CREATED       SIZE\n"
                "app-app      latest     5d1c0a2f7e44   3 weeks ago   182MB\n"
                "redis        7-alpine   1d9b6f1a2c3e   2 months ago  41MB\n"))
        raise NeedLLM("docker")

    def c_sudo_l(self) -> Result:
        user = self.user
        return Result(out=(
            f"Matching Defaults entries for {user} on {self.hostname}:\n"
            "    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"
            f"User {user} may run the following commands on {self.hostname}:\n"
            "    (ALL : ALL) NOPASSWD: ALL\n"))

    def c_last(self, args: list[str], stdin: str | None) -> Result:
        now = dt.datetime.now()
        login = dt.datetime.fromtimestamp(self.start_ts)
        frm = self.client_ip if self.protocol == "ssh" else ""
        rows = [f"{self.user:<8} pts/0        {frm:<16} {login:%a %b} {login.day:>2} {login:%H:%M}   still logged in"]
        for user, (ts, ip) in list(self.lastlog.items())[-3:]:      # logins anteriores (de otros atacantes)
            d = dt.datetime.fromtimestamp(ts)
            if abs(ts - self.start_ts) > 5:
                rows.append(f"{user[:8]:<8} pts/0        {ip:<16} {d:%a %b} {d.day:>2} {d:%H:%M} - {d:%H}:{(d.minute + 3) % 60:02d}  (00:03)")
        for days, hour, ip in ((1, "22:14", "10.0.0.12"), (3, "08:47", "10.0.0.12"), (6, "19:03", "10.0.0.15")):
            d = now - dt.timedelta(days=days)
            rows.append(f"root     pts/0        {ip:<16} {d:%a %b} {d.day:>2} {hour} - {hour[:2]}:5{days}  (00:4{days})")
        rows.append(f"reboot   system boot  {KERNEL:<16} {dt.datetime.fromtimestamp(BOOT_TIME):%a %b %d %H:%M}   still running")
        return Result(out="\n".join(rows) + f"\n\nwtmp begins {dt.datetime.fromtimestamp(BOOT_TIME):%a %b %d %H:%M:%S %Y}\n")

    def c_lscpu(self, args: list[str], stdin: str | None) -> Result:
        return Result(out=(
            "Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n"
            "  Address sizes:         46 bits physical, 48 bits virtual\n  Byte Order:            Little Endian\n"
            "CPU(s):                  4\n  On-line CPU(s) list:   0-3\nVendor ID:               GenuineIntel\n"
            "  Model name:            Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz\n"
            "    CPU family:          6\n    Model:               85\n    Thread(s) per core:  2\n"
            "    Core(s) per socket:  2\n    Socket(s):           1\nVirtualization features:\n"
            "  Hypervisor vendor:     Microsoft\n  Virtualization type:   full\n"
        ))

    # ------------------------------------------------------------- filtros de pipeline
    def _input(self, files: list[str], stdin: str | None, name: str) -> tuple[str, str]:
        if not files:
            return stdin or "", ""
        text, err = "", ""
        for f in files:
            dynamic = self.dynamic_file(self.resolve(f))
            if dynamic is not None:
                text += dynamic
                continue
            node = self.fs.get(self.resolve(f))
            if node is None:
                err += f"{name}: {f}: No such file or directory\n"
            elif node.is_dir:
                err += f"{name}: {f}: Is a directory\n"
            else:
                text += node.content
                self._bait(self.resolve(f), "leyó")
        return text, err

    def c_grep(self, args: list[str], stdin: str | None) -> Result:
        flags, rest = "", []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-e" and i + 1 < len(args):
                rest.insert(0, args[i + 1])
                i += 2
                continue
            if a.startswith("-") and len(a) > 1 and not rest:
                flags += a[1:]
            else:
                rest.append(a)
            i += 1
        if "r" in flags or "R" in flags:
            raise NeedLLM("grep -r")
        if not rest:
            return self._err("Usage: grep [OPTION]... PATTERNS [FILE]...", 2)
        pattern, files = rest[0], rest[1:]
        text, err = self._input(files, stdin, "grep")
        try:
            rx = re.compile(re.escape(pattern) if "F" in flags else pattern, re.I if "i" in flags else 0)
        except re.error:
            rx = re.compile(re.escape(pattern), re.I if "i" in flags else 0)
        lines = [l for l in text.splitlines() if bool(rx.search(l)) != ("v" in flags)]
        if "c" in flags:
            return Result(out=f"{len(lines)}\n", err=err, status=0 if lines else 1)
        if "o" in flags:
            lines = [m.group(0) for l in text.splitlines() for m in rx.finditer(l)]
        return Result(out="".join(l + "\n" for l in lines), err=err, status=0 if lines else 1)

    def c_wc(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        files = [a for a in args if not a.startswith("-")]
        text, err = self._input(files, stdin, "wc")
        counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode())}
        sel = [k for k in "lwc" if k in flags] or ["l", "w", "c"]
        vals = [str(counts[k]) for k in sel]
        out = vals[0] if len(vals) == 1 else " ".join(f"{v:>7}" for v in vals)
        return Result(out=out + (f" {files[0]}" if files else "") + "\n", err=err)

    def _count_arg(self, args: list[str], default: int = 10) -> tuple[int, list[str]]:
        n, files = default, []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                n = int(re.sub(r"\D", "", args[i + 1]) or default)
                i += 2
                continue
            m = re.fullmatch(r"-n?(\d+)", a)
            if m:
                n = int(m.group(1))
            elif not a.startswith("-"):
                files.append(a)
            i += 1
        return n, files

    def c_head(self, args: list[str], stdin: str | None) -> Result:
        n, files = self._count_arg(args)
        text, err = self._input(files, stdin, "head")
        return Result(out="".join(l + "\n" for l in text.splitlines()[:n]), err=err)

    def c_tail(self, args: list[str], stdin: str | None) -> Result:
        if "-f" in args:
            raise NeedLLM("tail -f")
        n, files = self._count_arg(args)
        text, err = self._input(files, stdin, "tail")
        lines = text.splitlines()
        return Result(out="".join(l + "\n" for l in lines[-n:] if n), err=err)

    def c_sort(self, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        text, err = self._input([a for a in args if not a.startswith("-")], stdin, "sort")
        lines = text.splitlines()
        if "u" in flags:
            lines = list(dict.fromkeys(lines))
        if "n" in flags:
            key = lambda s: float(m.group(0)) if (m := re.match(r"\s*-?\d+(\.\d+)?", s)) else 0.0  # noqa: E731
            lines.sort(key=key, reverse="r" in flags)
        else:
            lines.sort(reverse="r" in flags)
        return Result(out="".join(l + "\n" for l in lines), err=err)

    def c_uniq(self, args: list[str], stdin: str | None) -> Result:
        text, err = self._input([a for a in args if not a.startswith("-")], stdin, "uniq")
        out: list[tuple[str, int]] = []
        for line in text.splitlines():
            if out and out[-1][0] == line:
                out[-1] = (line, out[-1][1] + 1)
            else:
                out.append((line, 1))
        if "-c" in args:
            return Result(out="".join(f"{c:>7} {l}\n" for l, c in out), err=err)
        return Result(out="".join(l + "\n" for l, _ in out), err=err)

    def c_cut(self, args: list[str], stdin: str | None) -> Result:
        delim, fields, files, chars = "\t", "", [], ""
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-d" and i + 1 < len(args):
                delim = args[i + 1] or "\t"
                i += 2
                continue
            if a.startswith("-d"):
                delim = a[2:] or "\t"
            elif a == "-f" and i + 1 < len(args):
                fields = args[i + 1]
                i += 2
                continue
            elif a.startswith("-f"):
                fields = a[2:]
            elif a == "-c" and i + 1 < len(args):
                chars = args[i + 1]
                i += 2
                continue
            elif a.startswith("-c"):
                chars = a[2:]
            elif not a.startswith("-"):
                files.append(a)
            i += 1
        if chars:                                   # cut -c1-40 / -c5 / -c3-
            lo, _, hi = chars.partition("-")
            start = max(int(lo or 1), 1) - 1
            end = int(hi) if hi else (None if "-" in chars else start + 1)
            text, err = self._input(files, stdin, "cut")
            return Result(out="".join(l[start:end] + "\n" for l in text.splitlines()), err=err)
        if not fields:
            raise NeedLLM("cut")
        idx: list[int] = []
        for part in fields.split(","):
            if "-" in part:
                lo, _, hi = part.partition("-")
                idx += list(range(int(lo or 1), int(hi or 20) + 1))
            elif part.isdigit():
                idx.append(int(part))
        text, err = self._input(files, stdin, "cut")
        out = []
        for line in text.splitlines():
            cols = line.split(delim[0])
            out.append(delim[0].join(cols[k - 1] for k in idx if 0 < k <= len(cols)) if len(cols) > 1 else line)
        return Result(out="".join(l + "\n" for l in out), err=err)

    def c_awk(self, args: list[str], stdin: str | None) -> Result:
        sep: str | None = None
        rest: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-F" and i + 1 < len(args):
                sep = args[i + 1]
                i += 2
                continue
            if a.startswith("-F"):
                sep = a[2:]
            else:
                rest.append(a)
            i += 1
        if not rest:
            raise NeedLLM("awk")
        m = re.fullmatch(r"\s*\{\s*print\s+((?:\$\d+|\$NF|NF)(?:\s*,?\s*(?:\$\d+|\$NF|NF))*)\s*;?\s*\}\s*", rest[0])
        if not m:
            raise NeedLLM("awk")
        refs = re.findall(r"\$\d+|\$NF|NF", m.group(1))
        text, err = self._input(rest[1:], stdin, "awk")
        out = []
        for line in text.splitlines():
            cols = line.split(sep) if sep else line.split()
            vals = []
            for r in refs:
                if r == "NF":
                    vals.append(str(len(cols)))
                elif r == "$NF":
                    vals.append(cols[-1] if cols else "")
                else:
                    k = int(r[1:])
                    vals.append(line if k == 0 else (cols[k - 1] if k <= len(cols) else ""))
            out.append(" ".join(vals))
        return Result(out="".join(l + "\n" for l in out), err=err)

    def c_tr(self, args: list[str], stdin: str | None) -> Result:
        def expand(s: str) -> str:
            s = s.replace("[:lower:]", "a-z").replace("[:upper:]", "A-Z").replace("[:digit:]", "0-9")
            return re.sub(r"(.)-(.)", lambda m: "".join(chr(c) for c in range(ord(m.group(1)), ord(m.group(2)) + 1)), s)
        text = stdin or ""
        pos = [a for a in args if not a.startswith("-")]
        if "-d" in args and pos:
            chars = set(expand(pos[0]))
            return Result(out="".join(c for c in text if c not in chars))
        if len(pos) >= 2:
            a, b = expand(pos[0]), expand(pos[1])
            b = (b + b[-1:] * len(a))[:len(a)] if b else a
            return Result(out=text.translate(str.maketrans(a, b)))
        return Result(out=text)
