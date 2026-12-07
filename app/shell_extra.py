"""Comandos y comportamientos extra de la shell falsa, inspirados en Cowrie.

Se usa como "mixin" de FakeShell. Aquí vive todo lo que hace que la terminal se sienta como un
Ubuntu 22.04 real: programas interactivos (passwd, su, adduser), autocompletado con Tab, colores,
apt-get, ping, ssh/nc salientes (que "no conectan"), gcc, tar, systemctl, versiones, etc.

REGLA DE ORO: nada se ejecuta ni se conecta de verdad. Todo es simulado.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import os
import posixpath
import random
import re
import shlex
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable

if TYPE_CHECKING:  # pragma: no cover
    from .fake_shell import Result

# ------------------------------------------------------------------ colores (como Ubuntu)
C_RESET = "\x1b[0m"
C_DIR = "\x1b[01;34m"
C_EXEC = "\x1b[01;32m"
C_STICKY = "\x1b[30;42m"
C_ARCHIVE = "\x1b[01;31m"
C_LINK = "\x1b[01;36m"

# Programas que NO vienen instalados en un Ubuntu Server: el mensaje real de command-not-found.
NOT_INSTALLED = {
    "nmap": "nmap", "htop": "htop", "gcc": "gcc", "cc": "gcc", "make": "make", "unzip": "unzip",
    "zip": "zip", "masscan": "masscan", "zmap": "zmap", "hydra": "hydra", "john": "john",
    "ncat": "ncat", "nvidia-smi": "nvidia-utils-535", "php": "php8.1-cli", "java": "openjdk-11-jre-headless",
    "ruby": "ruby", "go": "golang-go", "yum": "yum", "dnf": "dnf", "lynx": "lynx", "sqlmap": "sqlmap",
    "whois": "whois", "traceroute": "traceroute", "ifconfig": "net-tools", "netstat": "net-tools",
    "pip": "python3-pip", "pip3": "python3-pip", "xmrig": None, "minerd": None, "tor": "tor",
    "proxychains": "proxychains", "socat": "socat", "nikto": "nikto",
}

VERSIONS = {
    "python3": "Python 3.10.12", "python3.10": "Python 3.10.12",
    "perl": "\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi\n"
            "(with 60 registered patches, see perl -V for more detail)\n\nCopyright 1987-2021, Larry Wall\n",
    "node": "v18.19.0", "npm": "10.2.3", "git": "git version 2.34.1",
    "openssl": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)",
    "curl": "curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 "
            "libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.16\n"
            "Release-Date: 2022-01-05\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 "
            "pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp\nFeatures: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 "
            "HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets zstd",
    "wget": "GNU Wget 1.21.2 built on linux-gnu.\n\n-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls\n"
            "+ntlm +opie +psl +ssl/openssl",
    "bash": "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2020 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n"
            "This is free software; you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.",
    "docker": "Docker version 24.0.7, build 24.0.7-0ubuntu2~22.04.1",
    "psql": "psql (PostgreSQL) 14.10 (Ubuntu 14.10-0ubuntu0.22.04.1)",
    "sudo": "Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\nSudoers file grammar version 48\nSudoers I/O plugin version 1.9.9\nSudoers audit plugin version 1.9.9",
    "tar": "tar (GNU tar) 1.34\nCopyright (C) 2021 Free Software Foundation, Inc.",
    "ls": "ls (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.",
    "redis-server": "Redis server v=7.2.3 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build=7b8617dd94058f85",
    "bitcoind": "Bitcoin Core version v25.0.0\nCopyright (C) 2009-2023 The Bitcoin Core developers",
    "bitcoin-cli": "Bitcoin Core RPC client version v25.0.0",
    "gzip": "gzip 1.10\nCopyright (C) 2018 Free Software Foundation, Inc.",
    "grep": "grep (GNU grep) 3.7\nCopyright (C) 2021 Free Software Foundation, Inc.",
}
STDERR_VERSIONS = {"nginx": "nginx version: nginx/1.18.0 (Ubuntu)",
                   "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022"}

SHELL_BUILTINS = set("alias bg bind break builtin caller cd command compgen complete continue declare dirs disown "
                     "echo enable eval exec exit export false fc fg getopts hash help history jobs kill let local "
                     "logout mapfile popd printf pushd pwd read readonly return set shift shopt source suspend test "
                     "times trap true type typeset ulimit umask unalias unset wait".split())

SERVICES = {
    "nginx": ("A high performance web server and a reverse proxy server", 903,
              ['"nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"', '"nginx: worker process"'], "6.2M"),
    "ssh": ("OpenBSD Secure Shell server", 744, ['"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"'], "7.1M"),
    "postgresql": ("PostgreSQL RDBMS", 921, ["/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main"], "41.3M"),
    "docker": ("Docker Application Container Engine", 802, ["/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock"], "88.4M"),
    "cron": ("Regular background program processing daemon", 688, ['/usr/sbin/cron -f -P'], "1.9M"),
    "redis-server": ("Advanced key-value store", 1288, ['"/usr/bin/redis-server *:6379"'], "9.8M"),
    "bitcoind": ("Bitcoin daemon", 1311, ["/usr/local/bin/bitcoind -conf=/root/.bitcoin/bitcoin.conf"], "412.6M"),
    "app": ("tienda-api (Node.js)", 1204, ["node /opt/app/server.js"], "131.2M"),
    "walinuxagent": ("Azure Linux Agent", 655, ["/usr/bin/python3 -u /usr/sbin/waagent -daemon"], "38.0M"),
}
SERVICE_ALIASES = {"sshd": "ssh", "postgres": "postgresql", "redis": "redis-server", "waagent": "walinuxagent"}


@dataclass
class Ask:
    """Programa interactivo esperando que el atacante escriba algo (contraseña, sí/no…)."""
    program: str
    prompts: list[tuple[str, bool]]                 # (texto del prompt, ¿se ve lo que escribe?)
    finish: Callable[[list[str]], str]
    answers: list[str] = field(default_factory=list)

    @property
    def echo(self) -> bool:
        return self.prompts[len(self.answers)][1]

    @property
    def prompt(self) -> str:
        return self.prompts[len(self.answers)][0]


def fake_ip(host: str) -> str:
    """IP determinista para un nombre de host (nunca se resuelve nada de verdad)."""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    h = hashlib.md5(host.encode()).digest()
    return f"{h[0] % 200 + 20}.{h[1]}.{h[2]}.{h[3] % 250 + 1}"


class ExtraCommands:
    """Mixin para FakeShell. Usa self.fs, self.env, self.cwd, self.user… definidos allá."""

    # Atributos que provee FakeShell (anotados para el lector).
    fs: Any
    env: dict[str, str]
    cwd: str
    home: str
    user: str
    uid: int
    is_root: bool
    hostname: str
    interactive: bool
    history: list[str]
    exit_requested: bool
    host: Any

    def _init_extra(self, client_ip: str, client_port: int, width: int,
                    lastlog: dict[str, tuple[float, str]] | None, protocol: str) -> None:
        self.client_ip = client_ip
        self.client_port = client_port
        self.width = max(20, width or 80)
        self.lastlog = lastlog if lastlog is not None else {}
        self.protocol = protocol
        self.pending: Ask | None = None
        self.color = self.interactive
        self._to_tty = False
        self._user_stack: list[dict[str, Any]] = []
        self._hist_file_cleared = False
        self.start_ts = time.time()
        if protocol == "ssh":
            self.env.update({
                "SSH_CLIENT": f"{client_ip} {client_port} 22",
                "SSH_CONNECTION": f"{client_ip} {client_port} 10.0.0.4 22",
            })
            if self.interactive:
                self.env["SSH_TTY"] = "/dev/pts/0"
        self.env.update({
            "MAIL": f"/var/mail/{self.user}", "SHLVL": "1", "XDG_SESSION_ID": str(random.randint(400, 900)),
            "XDG_SESSION_TYPE": "tty", "XDG_SESSION_CLASS": "user", "XDG_RUNTIME_DIR": f"/run/user/{self.uid}",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{self.uid}/bus", "MOTD_SHOWN": "pam", "_": "/usr/bin/env",
        })

    def extra_commands(self) -> dict[str, Callable[..., Any]]:
        return {
            "apt": self.c_apt, "apt-get": self.c_apt, "gcc": self.c_gcc, "cc": self.c_gcc,
            "tar": self.c_tar, "gzip": self.c_gzip, "gunzip": self.c_gzip, "chattr": self.c_silent_root,
            "lsattr": self.c_lsattr, "base64": self.c_base64, "md5sum": self.c_hash, "sha1sum": self.c_hash,
            "sha256sum": self.c_hash, "tee": self.c_tee, "ln": self.c_ln, "stat": self.c_stat, "file": self.c_file,
            "du": self.c_du, "mount": self.c_mount, "lsblk": self.c_lsblk, "ulimit": self.c_ulimit,
            "systemctl": self.c_systemctl, "service": self.c_service, "iptables": self.c_iptables,
            "ufw": self.c_ufw, "reboot": self.c_reboot, "shutdown": self.c_reboot, "poweroff": self.c_reboot,
            "halt": self.c_reboot, "init": self.c_init, "help": self.c_help, "type": self.c_type,
            "groups": self.c_groups, "passwd": self.c_passwd, "chpasswd": self.c_silent_root,
            "useradd": self.c_useradd, "adduser": self.c_adduser, "usermod": self.c_silent_root,
            "userdel": self.c_silent_root, "su": self.c_su, "yes": self.c_yes, "seq": self.c_seq,
            "top": self.c_top, "python3": self.c_python, "python3.10": self.c_python, "perl": self.c_perl,
            "node": self.c_node, "env": self.c_env, "printenv": self.c_printenv, "dpkg": self.c_dpkg,
            "basename": self.c_basename, "dirname": self.c_dirname, "readlink": self.c_readlink,
            "realpath": self.c_readlink, "nl": self.c_nl, "rev": self.c_rev, "sed": self.c_sed,
        }

    def async_commands(self) -> dict[str, Callable[[list[str], str | None], Awaitable["Result"]]]:
        return {"sleep": self.a_sleep, "ping": self.a_ping, "ssh": self.a_ssh, "scp": self.a_scp,
                "nc": self.a_nc, "netcat": self.a_nc, "telnet": self.a_telnet}

    # ================================================================== prompt, colores y Tab
    def prompt(self) -> str:
        cwd = self.cwd
        if cwd == self.home:
            cwd = "~"
        elif cwd.startswith(self.home + "/"):
            cwd = "~" + cwd[len(self.home):]
        sym = "#" if self.is_root else "$"
        if self.color:            # Ubuntu con TERM=xterm-256color: prompt verde/azul
            return f"\x1b[01;32m{self.user}@{self.hostname}\x1b[00m:\x1b[01;34m{cwd}\x1b[00m{sym} "
        return f"{self.user}@{self.hostname}:{cwd}{sym} "

    def current_prompt(self) -> str:
        return self.pending.prompt if self.pending is not None else self.prompt()

    def answer(self, line: str) -> str:
        """Entrega una línea al programa interactivo en curso."""
        ask = self.pending
        if ask is None:
            return ""
        ask.answers.append(line)
        if len(ask.answers) < len(ask.prompts):
            return ""
        self.pending = None
        return ask.finish(ask.answers)

    def cancel_pending(self) -> None:
        self.pending = None

    def _colorize(self, name: str, node: Any) -> str:
        if not (self.color and self._to_tty):
            return name
        if node.is_dir:
            code = C_STICKY if node.mode & 0o1002 == 0o1002 else C_DIR
        elif node.mode & 0o111:
            code = C_EXEC
        elif re.search(r"\.(tar|tgz|gz|zip|bz2|xz|7z|rar|deb)$", name):
            code = C_ARCHIVE
        else:
            return name
        return f"{C_RESET}{code}{name}{C_RESET}"

    def _columns(self, items: list[tuple[str, Any]]) -> str:
        """Acomoda nombres en columnas (orden por columna) como GNU ls en una terminal."""
        names = [n for n, _ in items]
        if not names:
            return ""
        width = self.width
        for cols in range(min(len(names), 12), 0, -1):
            rows = -(-len(names) // cols)
            colw = [max(len(names[i]) for i in range(c * rows, min((c + 1) * rows, len(names)))) + 2
                    for c in range(cols) if c * rows < len(names)]
            if sum(colw) - 2 <= width or cols == 1:
                break
        lines = []
        for r in range(rows):
            parts = []
            for c, w in enumerate(colw):
                i = c * rows + r
                if i >= len(items):
                    continue
                name, node = items[i]
                pad = "" if c == len(colw) - 1 or (c + 1) * rows + r >= len(items) else " " * (w - len(name))
                parts.append(self._colorize(name, node) + pad)
            lines.append("".join(parts).rstrip())
        return "\n".join(lines)

    def all_command_names(self) -> set[str]:
        names = set(self.cmds) | SHELL_BUILTINS  # type: ignore[attr-defined]
        for d in ("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin"):
            names |= set(self.fs.listdir(d)) if self.fs.is_dir(d) else set()
        return names

    def complete(self, line: str, pos: int) -> tuple[str, int]:
        """Autocompletado con Tab (comandos y rutas), como bash."""
        if self.pending is not None:
            return line, pos
        before, after = line[:pos], line[pos:]
        start = max(before.rfind(c) for c in " \t;|&") + 1
        word = before[start:]
        head = before[:start].rstrip()
        is_cmd = (not head or head[-1] in ";|&") and "/" not in word
        if is_cmd:
            cands = sorted(c for c in self.all_command_names() if c.startswith(word))
            kinds = {c: " " for c in cands}
            typed = word
        else:
            dpart, _, prefix = word.rpartition("/")
            base = "/" if word.startswith("/") and dpart == "" else (self.resolve(dpart) if dpart else self.cwd)  # type: ignore[attr-defined]
            names = self.fs.listdir(base) if self.fs.is_dir(base) and self.can_read(base) else []  # type: ignore[attr-defined]
            cands = [n for n in names if n.startswith(prefix) and (prefix.startswith(".") or not n.startswith("."))]
            kinds = {n: "/" if self.fs.is_dir(posixpath.join(base, n)) else " " for n in cands}
            typed = prefix
        if not cands:
            return line, pos
        common = os.path.commonprefix(cands)
        ext = common[len(typed):]
        if len(cands) == 1:
            ext += kinds[cands[0]]
        if not ext:
            return line, pos
        return before + ext + after, pos + len(ext)

    # ================================================================== cambio de usuario
    def _become(self, user: str) -> None:
        self._user_stack.append({k: getattr(self, k) for k in ("user", "is_root", "uid", "home", "cwd")}
                                | {"env": dict(self.env)})
        self.user = user
        self.is_root = user == "root"
        self.uid = 0 if self.is_root else 1000
        self.home = "/root" if self.is_root else f"/home/{user}"
        self.cwd = self.home
        self.env.update({"HOME": self.home, "USER": user, "LOGNAME": user, "PWD": self.home,
                         "HISTFILE": f"{self.home}/.bash_history"})
        self.bash = "-bash"  # type: ignore[attr-defined]

    def leave_shell(self) -> bool:
        """`exit` dentro de un `su`/`sudo -i`: regresa al usuario anterior."""
        if not self._user_stack:
            return False
        prev = self._user_stack.pop()
        self.env = prev.pop("env")
        for k, v in prev.items():
            setattr(self, k, v)
        return True

    def sudo_shell(self, rest: list[str]) -> "Result | None":
        """sudo -i / sudo su / sudo bash… (deploy y usuarios nuevos tienen NOPASSWD)."""
        from .fake_shell import Result
        if rest in (["-i"], ["-s"], ["su"], ["su", "-"], ["-su"], ["bash"], ["sh"], ["su", "root"],
                    ["-u", "root", "-i"], ["su", "-", "root"], ["-i", "-u", "root"]):
            if not self.is_root:
                self._become("root")
            elif rest[:1] == ["-i"] or rest[-1:] == ["-"]:
                self.cwd = self.home
            return Result()
        return None

    # ================================================================== archivos dinámicos
    def dynamic_file(self, path: str) -> str | None:
        up = time.time() - _boot_time()
        files = {
            "/proc/uptime": f"{up:.2f} {up * 3.71:.2f}\n",
            "/proc/loadavg": f"0.{random.randint(5, 14):02d} 0.{random.randint(8, 16):02d} 0.09 1/187 {2900 + int(up) % 500}\n",
            "/proc/1/cgroup": "0::/init.scope\n",
            "/proc/self/cgroup": "0::/user.slice/user-0.slice/session-412.scope\n",
            "/proc/sys/kernel/hostname": f"{self.hostname}\n",
            "/proc/self/status": f"Name:\tcat\nUmask:\t0022\nState:\tR (running)\nTgid:\t{3000 + int(up) % 900}\nUid:\t{self.uid}\t{self.uid}\t{self.uid}\t{self.uid}\n",
            "/sys/class/dmi/id/product_name": "Virtual Machine\n",
            "/sys/class/dmi/id/sys_vendor": "Microsoft Corporation\n",
            "/sys/class/dmi/id/bios_vendor": "Microsoft Corporation\n",
            "/sys/class/dmi/id/board_vendor": "Microsoft Corporation\n",
            "/sys/class/dmi/id/chassis_asset_tag": "7783-7084-3265-9085-8269-3286-77\n",
        }
        return files.get(path)

    # ================================================================== "no instalado"
    def not_installed(self, name: str) -> "Result | None":
        from .fake_shell import Result
        if name == "python":
            return Result(err="Command 'python' not found, did you mean:\n  command 'python3' from deb python3\n"
                              "  command 'python' from deb python-is-python3\n", status=127)
        if name not in NOT_INSTALLED or any(self.fs.exists(f"{d}/{name}") for d in ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin")):
            return None
        pkg = NOT_INSTALLED[name]
        if pkg is None:
            return Result(err=f"{self.bash}: {name}: command not found\n", status=127)  # type: ignore[attr-defined]
        sudo = "" if self.is_root else "sudo "
        return Result(err=f"Command '{name}' not found, but can be installed with:\n{sudo}apt install {pkg}\n", status=127)

    def version_output(self, name: str, args: list[str]) -> "Result | None":
        from .fake_shell import Result
        if args not in (["--version"], ["-V"], ["-v"], ["version"]):
            return None
        if name in STDERR_VERSIONS and args in (["-v"], ["-V"]):
            return Result(err=STDERR_VERSIONS[name] + "\n")
        if name in VERSIONS and not (name in ("perl",) and args == ["-V"]):
            if name == "ls" and args != ["--version"]:
                return None
            return Result(out=VERSIONS[name].rstrip("\n") + "\n")
        return None

    # ================================================================== comandos
    def c_silent_root(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.is_root:
            return Result(err="Permission denied\n", status=1)
        return Result()

    def c_apt(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in ("list",) and "--upgradable" in args:
            return Result(out="Listing... Done\nlibssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
                              "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
                              "linux-image-virtual/jammy-updates 5.15.0.94.91 amd64 [upgradable from: 5.15.0.91.88]\n")
        if not self.is_root and sub in ("update", "install", "upgrade", "remove", "purge"):
            return Result(err="E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                              "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", status=100)
        if sub == "update":
            return Result(out="Hit:1 http://azure.archive.ubuntu.com/ubuntu jammy InRelease\n"
                              "Get:2 http://azure.archive.ubuntu.com/ubuntu jammy-updates InRelease [128 kB]\n"
                              "Hit:3 http://azure.archive.ubuntu.com/ubuntu jammy-backports InRelease\n"
                              "Get:4 http://azure.archive.ubuntu.com/ubuntu jammy-security InRelease [129 kB]\n"
                              "Fetched 257 kB in 1s (312 kB/s)\nReading package lists... Done\n"
                              "Building dependency tree... Done\nReading state information... Done\n"
                              "3 packages can be upgraded. Run 'apt list --upgradable' to see them.\n")
        if sub == "install":
            pkgs = [a for a in args[args.index("install") + 1:] if not a.startswith("-")]
            if not pkgs:
                return Result(out="Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
                                  "0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n")
            out = ["Reading package lists... Done", "Building dependency tree... Done", "Reading state information... Done"]
            new = []
            for p in pkgs:
                binname = {"python3-pip": "pip3", "net-tools": "ifconfig", "nvidia-utils-535": "nvidia-smi"}.get(p, p)
                if any(self.fs.exists(f"{d}/{binname}") for d in ("/usr/bin", "/bin", "/usr/local/bin")):
                    out.append(f"{p} is already the newest version.")
                else:
                    new.append((p, binname))
            if new:
                size = sum(len(p) * 173 + 211 for p, _ in new)
                out += ["The following NEW packages will be installed:", "  " + " ".join(p for p, _ in new),
                        f"0 upgraded, {len(new)} newly installed, 0 to remove and 3 not upgraded.",
                        f"Need to get {size} kB of archives.",
                        f"After this operation, {size * 3} kB of additional disk space will be used."]
                for i, (p, _) in enumerate(new, 1):
                    out.append(f"Get:{i} http://azure.archive.ubuntu.com/ubuntu jammy/universe amd64 {p} amd64 1.{len(p)}.2-1 [{len(p) * 173 + 211} kB]")
                out.append(f"Fetched {size} kB in 1s ({size * 2} kB/s)")
                for p, binname in new:
                    out += [f"Selecting previously unselected package {p}.",
                            "(Reading database ... 71362 files and directories currently installed.)",
                            f"Preparing to unpack .../{p}_1.{len(p)}.2-1_amd64.deb ...", f"Unpacking {p} (1.{len(p)}.2-1) ...",
                            f"Setting up {p} (1.{len(p)}.2-1) ..."]
                    self.fs.add_file(f"/usr/bin/{binname}", "\x7fELF\x02\x01\x01", mode=0o755, size=len(p) * 4111 + 90_000)
                out.append("Processing triggers for man-db (2.10.2-1) ...")
            else:
                out.append("0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.")
            return Result(out="\n".join(out) + "\n")
        if sub in ("upgrade", "remove", "purge", "autoremove"):
            return Result(out="Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
                              "Calculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n")
        return Result(out="apt 2.4.11 (amd64)\nUsage: apt [options] command\n")

    def c_gcc(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.fs.exists("/usr/bin/gcc"):
            return self.not_installed("gcc") or Result()
        if not args or args == ["--version"]:
            return Result(out="gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\n") if args else \
                Result(err="gcc: fatal error: no input files\ncompilation terminated.\n", status=1)
        out_name = "a.out"
        if "-o" in args and args.index("-o") + 1 < len(args):
            out_name = args[args.index("-o") + 1]
        sources = [a for a in args if re.search(r"\.(c|cc|cpp|s)$", a)]
        for src in sources:
            if not self.fs.exists(self.resolve(src)):  # type: ignore[attr-defined]
                return Result(err=f"cc1: fatal error: {src}: No such file or directory\ncompilation terminated.\n", status=1)
        self.fs.add_file(self.resolve(out_name), "\x7fELF\x02\x01\x01\x00", mode=0o755,  # type: ignore[attr-defined]
                         owner=self.user, size=16_000 + len(sources) * 777)
        return Result()

    def c_tar(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        flags = args[0].lstrip("-") if args else ""
        files = [a for a in args[1:] if not a.startswith("-")]
        if "f" not in flags or not files:
            return Result(err="tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n"
                              "Try 'tar --help' or 'tar --usage' for more information.\n", status=2)
        archive = files[0]
        path = self.resolve(archive)  # type: ignore[attr-defined]
        if "c" in flags:
            self.fs.add_file(path, "\x1f\x8b\x08\x00", size=4096 * max(1, len(files) - 1))
            return Result(out="".join(f + "\n" for f in files[1:]) if "v" in flags else "")
        if not self.fs.exists(path):
            return Result(err=f"tar: {archive}: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n", status=2)
        stem = re.sub(r"\.(tar\.gz|tgz|tar\.bz2|tar\.xz|tar)$", "", posixpath.basename(path)) or "archivo"
        entries = [f"{stem}/", f"{stem}/run", f"{stem}/config.json", f"{stem}/start.sh"]
        if "x" in flags:
            self.fs.add_dir(posixpath.join(self.cwd, stem))
            self.fs.add_file(posixpath.join(self.cwd, stem, "run"), "\x7fELF\x02\x01\x01", mode=0o755, size=2_104_512)
            self.fs.add_file(posixpath.join(self.cwd, stem, "config.json"), "{}\n")
            self.fs.add_file(posixpath.join(self.cwd, stem, "start.sh"), "#!/bin/sh\n./run &\n", mode=0o755)
        return Result(out="".join(e + "\n" for e in entries) if ("v" in flags or "t" in flags) else "")

    def c_gzip(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        for a in [a for a in args if not a.startswith("-")]:
            p = self.resolve(a)  # type: ignore[attr-defined]
            if not self.fs.exists(p):
                return Result(err=f"gzip: {a}: No such file or directory\n", status=1)
            new = p[:-3] if p.endswith(".gz") else p + ".gz"
            self.fs.move(p, new)
        return Result()

    def c_lsattr(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        files = [a for a in args if not a.startswith("-")] or ["."]
        return Result(out="".join(f"--------------e------- {f}\n" for f in files))

    def c_base64(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        files = [a for a in args if not a.startswith("-")]
        text, err = self._input(files, stdin, "base64")  # type: ignore[attr-defined]
        if "-d" in args or "--decode" in args:
            try:
                return Result(out=base64.b64decode(text.strip() + "===").decode("utf-8", "replace"), err=err)
            except Exception:  # noqa: BLE001
                return Result(err="base64: invalid input\n", status=1)
        enc = base64.b64encode(text.encode("utf-8", "replace")).decode()
        return Result(out="\n".join(enc[i:i + 76] for i in range(0, len(enc), 76)) + "\n", err=err)

    def c_hash(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        algo = {"md5sum": "md5", "sha1sum": "sha1", "sha256sum": "sha256"}[self._current_cmd]  # type: ignore[attr-defined]
        files = [a for a in args if not a.startswith("-")]
        if not files:
            return Result(out=f"{hashlib.new(algo, (stdin or '').encode()).hexdigest()}  -\n")
        out, err = [], ""
        for f in files:
            node = self.fs.get(self.resolve(f))  # type: ignore[attr-defined]
            if node is None or node.is_dir:
                err += f"{self._current_cmd}: {f}: {'Is a directory' if node else 'No such file or directory'}\n"  # type: ignore[attr-defined]
                continue
            out.append(f"{hashlib.new(algo, (node.content + str(node.length)).encode('utf-8', 'replace')).hexdigest()}  {f}")
        return Result(out="".join(l + "\n" for l in out), err=err, status=1 if err else 0)

    def c_tee(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        append = "-a" in args
        err = ""
        for f in [a for a in args if not a.startswith("-")]:
            err += self._write_file(self.resolve(f), stdin or "", append)  # type: ignore[attr-defined]
        return Result(out=stdin or "", err=err)

    def c_ln(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) >= 2:
            src, dst = self.resolve(paths[0]), self.resolve(paths[1])  # type: ignore[attr-defined]
            node = self.fs.get(src)
            if node and not node.is_dir:
                self.fs.add_file(dst, node.content, mode=0o777, size=node.size)
        return Result()

    def c_stat(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result, _perm
        out, err = [], ""
        for f in [a for a in args if not a.startswith("-")]:
            node = self.fs.get(self.resolve(f))  # type: ignore[attr-defined]
            if node is None:
                err += f"stat: cannot statx '{f}': No such file or directory\n"
                continue
            t = dt.datetime.fromtimestamp(node.mtime).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "000000 +0000"
            kind = "directory" if node.is_dir else "regular file" if node.length else "regular empty file"
            uid = 0 if node.owner == "root" else 1000
            out.append(f"  File: {f}\n  Size: {node.length:<15} Blocks: {max(8, -(-node.length // 512))}         IO Block: 4096   {kind}\n"
                       f"Device: 801h/2049d\tInode: {abs(hash(f)) % 2_000_000}     Links: {2 if node.is_dir else 1}\n"
                       f"Access: ({node.mode & 0o7777:04o}/{_perm(node)})  Uid: ({uid:>5}/{node.owner:>8})   Gid: ({uid:>5}/{node.owner:>8})\n"
                       f"Access: {t}\nModify: {t}\nChange: {t}\n Birth: {t}")
        return Result(out="".join(o + "\n" for o in out), err=err, status=1 if err else 0)

    def c_file(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        out = []
        for f in [a for a in args if not a.startswith("-")]:
            node = self.fs.get(self.resolve(f))  # type: ignore[attr-defined]
            if node is None:
                desc = "cannot open `%s' (No such file or directory)" % f
            elif node.is_dir:
                desc = "directory"
            elif node.content.startswith("\x7fELF"):
                desc = ("ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, "
                        "interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=9f1c2d0b7a, for GNU/Linux 3.2.0, stripped")
            elif node.content.startswith("#!"):
                desc = "POSIX shell script, ASCII text executable"
            elif node.content.startswith("\x1f\x8b"):
                desc = "gzip compressed data, from Unix"
            elif not node.length:
                desc = "empty"
            else:
                desc = "ASCII text" if node.content.isascii() else "Unicode text, UTF-8 text"
            out.append(f"{f}: {desc}")
        return Result(out="".join(o + "\n" for o in out))

    def c_du(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result, _human
        human = any("h" in a for a in args if a.startswith("-"))
        out = []
        for t in [a for a in args if not a.startswith("-")] or ["."]:
            root = self.resolve(t)  # type: ignore[attr-defined]
            prefix = "/" if root == "/" else root + "/"
            total = sum(n.length for p, n in self.fs.nodes.items() if p == root or p.startswith(prefix))
            if root in ("/", "/usr"):
                total += 9_400_000_000
            kb = max(4, total // 1024)
            out.append(f"{_human(kb * 1024) if human else kb}\t{t}")
        return Result(out="".join(o + "\n" for o in out))

    def c_mount(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out="/dev/sda1 on / type ext4 (rw,relatime,discard,errors=remount-ro)\n"
                          "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
                          "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n"
                          "tmpfs on /run type tmpfs (rw,nosuid,nodev,size=812044k,mode=755,inode64)\n"
                          "/dev/sda15 on /boot/efi type vfat (rw,relatime,fmask=0077,dmask=0077)\n"
                          "/dev/sdb1 on /mnt type ext4 (rw,relatime,x-systemd.requires=cloud-init.service)\n")

    def c_lsblk(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out="NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\nloop0     7:0    0 63.9M  1 loop /snap/core20/2105\n"
                          "sda       8:0    0   30G  0 disk \n├─sda1    8:1    0 29.9G  0 part /\n├─sda14   8:14   0    4M  0 part \n"
                          "└─sda15   8:15   0  106M  0 part /boot/efi\nsdb       8:16   0   16G  0 disk \n└─sdb1    8:17   0   16G  0 part /mnt\n")

    def c_ulimit(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if "-a" in args:
            return Result(out="real-time non-blocking time  (microseconds, -R) unlimited\ncore file size              (blocks, -c) 0\n"
                              "data seg size               (kbytes, -d) unlimited\nscheduling priority                 (-e) 0\n"
                              "file size                   (blocks, -f) unlimited\npending signals                     (-i) 31706\n"
                              "max locked memory           (kbytes, -l) 1015532\nmax memory size             (kbytes, -m) unlimited\n"
                              "open files                          (-n) 1024\npipe size                (512 bytes, -p) 8\n"
                              "POSIX message queues         (bytes, -q) 819200\nreal-time priority                  (-r) 0\n"
                              "stack size                  (kbytes, -s) 8192\ncpu time                   (seconds, -t) unlimited\n"
                              "max user processes                  (-u) 31706\nvirtual memory              (kbytes, -v) unlimited\n"
                              "file locks                          (-x) unlimited\n")
        if args in ([], ["-f"]):
            return Result(out="unlimited\n")
        if args == ["-n"]:
            return Result(out="1024\n")
        return Result()

    def _unit(self, name: str) -> str:
        name = name.removesuffix(".service")
        return SERVICE_ALIASES.get(name, name)

    def _service_status(self, name: str) -> "Result":
        from .fake_shell import Result
        unit = self._unit(name)
        custom = self.fs.get(f"/etc/systemd/system/{unit}.service")
        if unit not in SERVICES:
            if custom:
                return Result(out=f"○ {unit}.service\n     Loaded: loaded (/etc/systemd/system/{unit}.service; disabled; vendor preset: enabled)\n"
                                  "     Active: inactive (dead)\n", status=3)
            return Result(err=f"Unit {unit}.service could not be found.\n", status=4)
        desc, pid, cmds, mem = SERVICES[unit]
        since = dt.datetime.fromtimestamp(_boot_time() + 40)
        d, h, _m = _uptime_parts()
        lines = [f"● {unit}.service - {desc}",
                 f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; vendor preset: enabled)",
                 f"     Active: active (running) since {since:%a %Y-%m-%d %H:%M:%S} UTC; {d // 7} weeks {d % 7} days ago",
                 f"   Main PID: {pid} ({cmds[0].strip(chr(34)).split()[0].split('/')[-1].rstrip(':')})",
                 f"      Tasks: {len(cmds) + 1} (limit: 9395)", f"     Memory: {mem}", f"        CPU: {h * 3 + 1}min {d % 60}.{pid % 1000:03d}s",
                 f"     CGroup: /system.slice/{unit}.service"]
        for i, c in enumerate(cmds):
            lines.append(f"             {'└─' if i == len(cmds) - 1 else '├─'}{pid + i} {c}")
        return Result(out="\n".join(lines) + "\n")

    def c_systemctl(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        pos = [a for a in args if not a.startswith("-")]
        if not pos:
            return Result(out="  UNIT                      LOAD   ACTIVE SUB     DESCRIPTION\n" + "".join(
                f"  {u + '.service':<25} loaded active running {SERVICES[u][0][:40]}\n" for u in SERVICES)
                + f"\n{len(SERVICES)} loaded units listed.\n")
        verb, units = pos[0], pos[1:]
        if verb == "status":
            return self._service_status(units[0]) if units else Result(out=f"● {self.hostname}\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n")
        if verb in ("list-units", "list-unit-files"):
            return self.c_systemctl([], stdin)
        if verb in ("is-active",):
            return Result(out="active\n" if units and self._unit(units[0]) in SERVICES else "inactive\n")
        if not self.is_root and verb in ("start", "stop", "restart", "enable", "disable", "daemon-reload", "mask", "kill"):
            return Result(err=f"Failed to {verb} {(units or [''])[0]}: Interactive authentication required.\n"
                              "See system logs and 'systemctl status' for details.\n", status=1)
        if verb in ("enable", "disable"):
            out = []
            for u in units:
                unit = self._unit(u)
                if unit not in SERVICES and not self.fs.exists(f"/etc/systemd/system/{unit}.service"):
                    return Result(err=f"Failed to {verb} unit: Unit file {unit}.service does not exist.\n", status=1)
                link = f"/etc/systemd/system/multi-user.target.wants/{unit}.service"
                if verb == "enable" and not self.fs.exists(link):
                    target = f"/etc/systemd/system/{unit}.service" if unit not in SERVICES else f"/lib/systemd/system/{unit}.service"
                    self.fs.add_file(link, f"[Unit]\n# -> {target}\n", mode=0o777)
                    out.append(f"Created symlink {link} → {target}.")
                elif verb == "disable" and self.fs.exists(link):
                    self.fs.remove(link)
                    out.append(f"Removed {link}.")
            return Result(out="".join(o + "\n" for o in out))
        if verb in ("start", "stop", "restart", "reload"):
            for u in units:
                unit = self._unit(u)
                if unit not in SERVICES and not self.fs.exists(f"/etc/systemd/system/{unit}.service"):
                    return Result(err=f"Failed to {verb} {unit}.service: Unit {unit}.service not found.\n", status=5)
        return Result()

    def c_service(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if args[:1] == ["--status-all"]:
            return Result(out="".join(f" [ + ]  {u}\n" for u in sorted(SERVICES)) + " [ - ]  rsync\n [ - ]  ufw\n")
        if len(args) >= 2:
            return self.c_systemctl([args[1], args[0]], stdin)
        return Result(err="Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", status=1)

    def c_iptables(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.is_root:
            return Result(err="iptables v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n", status=4)
        if any(a in ("-L", "--list", "-nL", "-Ln", "-S") for a in args):
            return Result(out="Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination         \n\n"
                              "Chain FORWARD (policy DROP)\ntarget     prot opt source               destination         \n"
                              "DOCKER-USER  all  --  anywhere             anywhere            \n\n"
                              "Chain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination         \n")
        return Result()

    def c_ufw(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.is_root:
            return Result(err="ERROR: You need to be root to run this script\n", status=1)
        sub = args[0] if args else ""
        return Result(out={"status": "Status: inactive\n", "disable": "Firewall stopped and disabled on system startup\n",
                           "enable": "Firewall is active and enabled on system startup\n"}.get(sub, "Rules updated\n"))

    def c_reboot(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        name = self._current_cmd  # type: ignore[attr-defined]
        if not self.is_root:
            return Result(err=f"Failed to set wall message, ignoring: Interactive authentication required.\n"
                              f"Failed to {name} system via logind: Interactive authentication required.\n", status=1)
        if name == "shutdown" and args and not any(a in ("now", "-h", "-r", "-P") for a in args) and args[0].startswith("+"):
            return Result(out=f"Shutdown scheduled for {dt.datetime.now() + dt.timedelta(minutes=1):%a %Y-%m-%d %H:%M:%S} UTC, use 'shutdown -c' to cancel.\n")
        kind = "reboot" if name == "reboot" or "-r" in args else "power-off"
        self.exit_requested = True          # Cowrie hace lo mismo: corta la conexión
        return Result(out=f"\nBroadcast message from root@{self.hostname} on pts/0 ({dt.datetime.now():%a %Y-%m-%d %H:%M:%S} UTC):\n\n"
                          f"The system will {kind} now!\n\n")

    def c_init(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if args[:1] in (["0"], ["6"]):
            self._current_cmd = "reboot" if args[0] == "6" else "poweroff"  # type: ignore[attr-defined]
            return self.c_reboot([], stdin)
        return Result(err="init: required argument missing.\n", status=1)

    def c_help(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out="GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
                          "These shell commands are defined internally.  Type `help' to see this list.\n"
                          "Type `help name' to find out more about the function `name'.\n"
                          "Use `info bash' to find out more about the shell in general.\n"
                          "Use `man -k' or `info' to find out more about commands not in this list.\n\n"
                          "A star (*) next to a name means that the command is disabled.\n\n"
                          " job_spec [&]                            history [-c] [-d offset] [n] or hist>\n"
                          " (( expression ))                        if COMMANDS; then COMMANDS; [ elif C>\n"
                          " . filename [arguments]                  jobs [-lnprs] [jobspec ...] or jobs >\n"
                          " :                                       kill [-s sigspec | -n signum | -sigs>\n")

    def c_type(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        out, err = [], ""
        aliases = {"ls": "ls --color=auto", "grep": "grep --color=auto", "ll": "ls -alF", "la": "ls -A", "l": "ls -CF"}
        for a in [a for a in args if not a.startswith("-")]:
            if a in aliases:
                out.append(f"{a} is aliased to `{aliases[a]}'")
            elif a in SHELL_BUILTINS:
                out.append(f"{a} is a shell builtin")
            else:
                path = self._which(a)
                if path:
                    out.append(f"{a} is {path}")
                else:
                    err += f"{self.bash}: type: {a}: not found\n"  # type: ignore[attr-defined]
        return Result(out="".join(o + "\n" for o in out), err=err, status=1 if err else 0)

    def _which(self, name: str) -> str | None:
        for d in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
            if self.fs.exists(f"{d}/{name}"):
                return f"{d}/{name}"
        return None

    def command_v(self, args: list[str]) -> "Result":
        from .fake_shell import Result
        out = []
        for a in args:
            if a in SHELL_BUILTINS:
                out.append(a)
            elif self._which(a):
                out.append(self._which(a))
        return Result(out="".join(o + "\n" for o in out), status=0 if out else 1)

    def c_groups(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out="root\n" if self.is_root else f"{self.user} sudo\n")

    def c_passwd(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        target = next((a for a in args if not a.startswith("-")), self.user)
        if not self.is_root and target != self.user:
            return Result(err="passwd: You may not view or modify password information for root.\n", status=1)

        def finish(ans: list[str]) -> str:
            new = ans[-2:] if len(ans) >= 2 else ans + [""]
            if not self.is_root:
                return "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
            if new[0] != new[1]:
                return "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n"
            if not new[0]:
                return "No password has been supplied.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n"
            return "passwd: password updated successfully\n"

        prompts = ([] if self.is_root else [("Current password: ", False)]) + [("New password: ", False), ("Retype new password: ", False)]
        pre = "" if self.is_root else f"Changing password for {self.user}.\n"
        if stdin is not None or not self.interactive:          # echo -e "x\nx" | passwd
            lines = (stdin or "").splitlines() + ["", "", ""]
            return Result(out=pre + "".join(p for p, _ in prompts) + finish(lines[:len(prompts)]))
        self.pending = Ask("passwd", prompts, finish)
        return Result(out=pre)

    def c_useradd(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.is_root:
            return Result(err="useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n", status=1)
        name = next((a for a in reversed(args) if not a.startswith("-")), None)
        if not name or args[-2:-1] and args[-2] in ("-s", "-d", "-g", "-G", "-p", "-c", "-u"):
            name = args[-1] if args else None
        if not name or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}\$?", name):
            return Result(err=f"useradd: invalid user name '{name or ''}'\n", status=3)
        return self._create_user(name, home="-m" in args or "--create-home" in args) or Result()

    def _create_user(self, name: str, home: bool) -> "Result | None":
        from .fake_shell import Result
        passwd = self.fs.get("/etc/passwd")
        if passwd and re.search(rf"^{re.escape(name)}:", passwd.content, re.M):
            return Result(err=f"useradd: user '{name}' already exists\n", status=9)
        uid = 1001 + sum(1 for l in (passwd.content.splitlines() if passwd else []) if re.search(r":x:1\d{3}:", l))
        if passwd:
            passwd.content += f"{name}:x:{uid}:{uid}::/home/{name}:/bin/sh\n"
        shadow = self.fs.get("/etc/shadow")
        if shadow:
            shadow.content += f"{name}:!:{(int(time.time()) // 86400)}:0:99999:7:::\n"
        if home:
            self.fs.add_dir(f"/home/{name}", owner=name)
            self.fs.add_file(f"/home/{name}/.bashrc", "# ~/.bashrc\n", owner=name)
        return None

    def c_adduser(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if not self.is_root:
            return Result(err="adduser: Only root may add a user or group to the system.\n", status=1)
        name = next((a for a in args if not a.startswith("-")), None)
        if not name:
            return Result(err="adduser: Only one or two names allowed.\n", status=1)
        err = self._create_user(name, home=True)
        if err:
            return Result(err=f"adduser: The user `{name}' already exists.\n", status=1)
        pre = (f"Adding user `{name}' ...\nAdding new group `{name}' (1002) ...\nAdding new user `{name}' (1002) with group `{name}' ...\n"
               f"Creating home directory `/home/{name}' ...\nCopying files from `/etc/skel' ...\n")
        prompts = [("New password: ", False), ("Retype new password: ", False)]
        info = [("\tFull Name []: ", True), ("\tRoom Number []: ", True), ("\tWork Phone []: ", True),
                ("\tHome Phone []: ", True), ("\tOther []: ", True), ("Is the information correct? [Y/n] ", True)]

        def finish(ans: list[str]) -> str:
            return ""

        def after_password(ans: list[str]) -> str:
            ok = ans[0] == ans[1] and ans[0]
            msg = "passwd: password updated successfully\n" if ok else "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\nTry again? [y/N] \n"
            self.pending = Ask("adduser", info, finish)
            return msg + f"Changing the user information for {name}\nEnter the new value, or press ENTER for the default\n"

        if stdin is not None or not self.interactive:
            return Result(out=pre + "New password: Retype new password: passwd: password updated successfully\n")
        self.pending = Ask("adduser", prompts, after_password)
        return Result(out=pre)

    def c_su(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        target = next((a for a in args if not a.startswith("-") and a != "-"), "root")
        if "-c" in args:
            return Result()                     # su -c '...' : la línea completa ya se registró
        if self.is_root:
            passwd = self.fs.get("/etc/passwd")
            if target != "root" and not (passwd and re.search(rf"^{re.escape(target)}:", passwd.content, re.M)):
                return Result(err=f"su: user {target} does not exist or the user entry does not contain all the required fields\n", status=1)
            if target != "root":
                self._become(target)
            return Result()

        def finish(ans: list[str]) -> str:
            return "su: Authentication failure\n"

        if not self.interactive or stdin is not None:
            return Result(out="Password: ", err="su: Authentication failure\n", status=1)
        self.pending = Ask("su", [("Password: ", False)], finish)
        return Result()

    def c_yes(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        word = " ".join(args) or "y"
        return Result(out=(word + "\n") * 200)

    def c_seq(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        try:
            nums = [int(a) for a in args if re.fullmatch(r"-?\d+", a)]
        except ValueError:
            nums = []
        if len(nums) == 1:
            a, step, b = 1, 1, nums[0]
        elif len(nums) == 2:
            a, step, b = nums[0], 1, nums[1]
        elif len(nums) >= 3:
            a, step, b = nums[0], nums[1] or 1, nums[2]
        else:
            return Result(err="seq: missing operand\n", status=1)
        vals = list(range(a, b + (1 if step > 0 else -1), step))[:5000]
        return Result(out="".join(f"{v}\n" for v in vals))

    def c_top(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        d, h, m = _uptime_parts()
        now = dt.datetime.now()
        rows = [(1204, "deploy", 1215988, 131204, 38412, "S", 0.3, 1.6, "112:40.21", "node"),
                (802, "root", 1803644, 82340, 41020, "S", 0.3, 1.0, "38:12.07", "dockerd"),
                (1311, "root", 1683204, 422600, 18732, "S", 0.3, 5.2, "301:10.88", "bitcoind"),
                (1288, "root", 723008, 8952, 3600, "S", 0.0, 0.1, "9:15.42", "redis-server"),
                (921, "postgres", 218040, 29612, 27100, "S", 0.0, 0.3, "2:31.01", "postgres"),
                (1, "root", 167412, 12936, 8404, "S", 0.0, 0.1, "0:41.73", "systemd"),
                (655, "root", 101560, 38004, 10272, "S", 0.0, 0.5, "21:54.13", "python3"),
                (903, "root", 55228, 1640, 0, "S", 0.0, 0.0, "0:00.02", "nginx"),
                (744, "root", 15432, 9120, 7632, "S", 0.0, 0.1, "0:00.31", "sshd")]
        head = (f"top - {now:%H:%M:%S} up {d} days, {h:>2}:{m:02d},  1 user,  load average: 0.08, 0.12, 0.09\n"
                "Tasks: 187 total,   1 running, 186 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  1.6 us,  0.8 sy,  0.0 ni, 97.4 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n"
                "MiB Mem :   7939.9 total,    597.7 free,   2881.0 used,   4461.1 buff/cache\n"
                "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   5053.5 avail Mem \n\n"
                "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
        body = "".join(f"{p:>7} {u:<9} 20   0 {v:>7} {r:>6} {s:>6} {st} {c:>5.1f} {me:>5.1f} {t:>9} {cmd}\n"
                       for p, u, v, r, s, st, c, me, t, cmd in rows)
        return Result(out=head + body)

    def c_python(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import NeedLLM, Result
        if "-c" in args and args.index("-c") + 1 < len(args):
            code = args[args.index("-c") + 1]
            prints = re.findall(r"print\(\s*(['\"])(.*?)\1\s*\)", code)
            if prints and re.fullmatch(r"(\s*(import \w+;?\s*)?print\(\s*(['\"]).*?\3\s*\)\s*;?\s*)+", code):
                return Result(out="".join(p[1] + "\n" for p in prints))
            if "import" in code and ("socket" in code or "pty" in code or "subprocess" in code):
                return Result()                 # reverse shells: "conectan" pero nada pasa
        raise NeedLLM("python")

    def c_perl(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import NeedLLM, Result
        if "-e" in args and args.index("-e") + 1 < len(args):
            m = re.fullmatch(r"\s*print\s+(['\"])(.*?)\1\s*;?\s*", args[args.index("-e") + 1])
            if m:
                return Result(out=m.group(2).replace("\\n", "\n"))
            if "socket" in args[args.index("-e") + 1].lower():
                return Result()
        raise NeedLLM("perl")

    def c_node(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import NeedLLM, Result
        if "-e" in args or "-p" in args:
            flag = "-e" if "-e" in args else "-p"
            code = args[args.index(flag) + 1] if args.index(flag) + 1 < len(args) else ""
            m = re.fullmatch(r"\s*console\.log\(\s*(['\"])(.*?)\1\s*\)\s*;?\s*", code)
            if m:
                return Result(out=m.group(2) + "\n")
        raise NeedLLM("node")

    def c_env(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out="".join(f"{k}={v}\n" for k, v in self.env.items() if k.isidentifier()))

    def c_printenv(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if args:
            vals = [self.env[a] for a in args if a in self.env]
            return Result(out="".join(v + "\n" for v in vals), status=0 if vals else 1)
        return self.c_env([], stdin)

    def c_dpkg(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if args[:1] in (["-l"], ["--list"]):
            pkgs = [("bash", "5.1-6ubuntu1"), ("coreutils", "8.32-4.1ubuntu1"), ("curl", "7.81.0-1ubuntu1.15"),
                    ("docker.io", "24.0.7-0ubuntu2~22.04.1"), ("nginx", "1.18.0-6ubuntu14.4"), ("nodejs", "18.19.0-1nodesource1"),
                    ("openssh-server", "1:8.9p1-3ubuntu0.10"), ("postgresql-14", "14.10-0ubuntu0.22.04.1"),
                    ("python3", "3.10.6-1~22.04"), ("redis-server", "5:7.2.3-1rl1~jammy1"), ("sudo", "1.9.9-1ubuntu2.4"),
                    ("walinuxagent", "2.2.46-0ubuntu5.1"), ("wget", "1.21.2-2ubuntu1")]
            out = ("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
                   "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name           Version                     Architecture Description\n"
                   "+++-==============-===========================-============-=================================\n")
            out += "".join(f"ii  {n:<14} {v:<27} amd64        {n} package\n" for n, v in pkgs)
            return Result(out=out)
        return Result(err="dpkg: error: need an action option\n", status=2)

    def c_basename(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out=(posixpath.basename(args[0].rstrip("/")) + "\n") if args else "")

    def c_dirname(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        return Result(out=((posixpath.dirname(args[0].rstrip("/")) or ".") + "\n") if args else "")

    def c_readlink(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        paths = [a for a in args if not a.startswith("-")]
        links = {"/proc/self/exe": "/usr/bin/readlink", "/bin/sh": "/usr/bin/dash", "/usr/bin/python3": "/usr/bin/python3.10"}
        out = [links.get(self.resolve(p), self.resolve(p)) for p in paths]  # type: ignore[attr-defined]
        return Result(out="".join(o + "\n" for o in out))

    def c_nl(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        text, err = self._input([a for a in args if not a.startswith("-")], stdin, "nl")  # type: ignore[attr-defined]
        n = 0
        out = []
        for line in text.splitlines():
            if line.strip():
                n += 1
                out.append(f"{n:>6}\t{line}")
            else:
                out.append("")
        return Result(out="".join(o + "\n" for o in out), err=err)

    def c_rev(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        text, err = self._input([a for a in args if not a.startswith("-")], stdin, "rev")  # type: ignore[attr-defined]
        return Result(out="".join(l[::-1] + "\n" for l in text.splitlines()), err=err)

    def c_sed(self, args: list[str], stdin: str | None) -> "Result":
        """sed sencillo: s/a/b/[g] y -i sobre archivos."""
        from .fake_shell import NeedLLM, Result
        inplace = any(a.startswith("-i") for a in args)
        rest = [a for a in args if not a.startswith("-")]
        if not rest:
            raise NeedLLM("sed")
        m = re.fullmatch(r"s(.)(.*?)\1(.*?)\1(g?)", rest[0])
        if not m:
            raise NeedLLM("sed")
        pat, rep, glob = m.group(2), m.group(3), m.group(4)
        try:
            rx = re.compile(pat)
        except re.error:
            rx = re.compile(re.escape(pat))
        rep_py = re.sub(r"\\(\d)", r"\\\1", rep).replace("&", r"\g<0>")
        files = rest[1:]
        if inplace and files:
            for f in files:
                node = self.fs.get(self.resolve(f))  # type: ignore[attr-defined]
                if node is None:
                    return Result(err=f"sed: can't read {f}: No such file or directory\n", status=2)
                if self.can_write(self.resolve(f)):  # type: ignore[attr-defined]
                    node.content = "\n".join(rx.sub(rep_py, l, count=0 if glob else 1) for l in node.content.split("\n"))
            return Result()
        text, err = self._input(files, stdin, "sed")  # type: ignore[attr-defined]
        return Result(out="".join(rx.sub(rep_py, l, count=0 if glob else 1) + "\n" for l in text.splitlines()), err=err)

    # ================================================================== comandos con espera (async)
    async def a_sleep(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        try:
            secs = sum(float(a.rstrip("smh")) * {"s": 1, "m": 60, "h": 3600}.get(a[-1], 1) for a in args)
        except ValueError:
            return Result(err=f"sleep: invalid time interval '{args[0] if args else ''}'\n", status=1)
        await asyncio.sleep(min(secs, 8))
        return Result()

    async def a_ping(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        count = 4
        for i, a in enumerate(args):
            if a == "-c" and i + 1 < len(args) and args[i + 1].isdigit():
                count = max(1, min(int(args[i + 1]), 10))
        host = next((a for a in reversed(args) if not a.startswith("-") and not a.isdigit()), None)
        if not host:
            return Result(err="ping: usage error: Destination address required\n", status=1)
        ip = fake_ip(host)
        times = [round(random.uniform(1.2, 2.4) if ip.startswith(("8.8.", "1.1.")) else random.uniform(18, 140), 2) for _ in range(count)]
        await asyncio.sleep(min(count * 0.4, 3))
        lines = [f"PING {host} ({ip}) 56(84) bytes of data."]
        lines += [f"64 bytes from {ip}: icmp_seq={i} ttl={random.choice((54, 57, 116, 117))} time={t} ms" for i, t in enumerate(times, 1)]
        avg = sum(times) / len(times)
        lines += ["", f"--- {host} ping statistics ---",
                  f"{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1001 + 3}ms",
                  f"rtt min/avg/max/mdev = {min(times):.3f}/{avg:.3f}/{max(times):.3f}/{(max(times) - min(times)) / 4:.3f} ms"]
        return Result(out="\n".join(lines) + "\n")

    async def a_ssh(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        if args in (["-V"], ["-v"]):
            return Result(err=STDERR_VERSIONS["ssh"] + "\n")
        target = next((a for a in args if not a.startswith("-") and ("@" in a or "." in a)), None)
        if not target:
            return Result(err="usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           destination [command]\n", status=255)
        host = target.split("@")[-1]
        await asyncio.sleep(3)
        return Result(err=f"ssh: connect to host {host} port 22: Connection timed out\n", status=255)

    async def a_scp(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        remote = next((a for a in args if ":" in a), None)
        if not remote:
            return Result(err="usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n", status=1)
        await asyncio.sleep(3)
        host = remote.split(":")[0].split("@")[-1]
        return Result(err=f"ssh: connect to host {host} port 22: Connection timed out\nlost connection\n", status=1)

    async def a_nc(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        pos = [a for a in args if not a.startswith("-")]
        if any(a.startswith("-") and "l" in a for a in args):
            await asyncio.sleep(3)               # escuchando… nadie se conecta
            return Result()
        if len(pos) < 2:
            return Result(err="usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n", status=1)
        await asyncio.sleep(2.5)
        return Result(err=f"nc: connect to {pos[0]} port {pos[1]} (tcp) failed: Connection timed out\n", status=1)

    async def a_telnet(self, args: list[str], stdin: str | None) -> "Result":
        from .fake_shell import Result
        pos = [a for a in args if not a.startswith("-")]
        if not pos:
            return Result(out="telnet> ", status=0)
        await asyncio.sleep(3)
        return Result(out=f"Trying {fake_ip(pos[0])}...\n", err="telnet: Unable to connect to remote host: Connection timed out\n", status=1)


# ------------------------------------------------------------------ helpers de tiempo
def _boot_time() -> float:
    from .fake_shell import BOOT_TIME
    return BOOT_TIME


def _uptime_parts() -> tuple[int, int, int]:
    secs = int(time.time() - _boot_time())
    return secs // 86400, (secs % 86400) // 3600, (secs % 3600) // 60


__all__ = ["Ask", "ExtraCommands", "NOT_INSTALLED", "fake_ip", "shlex"]
