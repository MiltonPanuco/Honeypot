#!/usr/bin/env bash
# Prepara la VM Ubuntu para el honeypot. Se ejecuta DENTRO de la VM, desde la carpeta del repo:
#     sudo bash deploy/vm-setup.sh
#
# 1) Mueve el SSH real al puerto 22222 (maneja ssh.socket de Ubuntu 22.10+), validando antes.
# 2) Instala Docker + plugin compose (repositorio oficial de Docker).
# 3) docker compose up -d --build
#
# ⚠️  ANTES de correrlo, confirma que el NSG de Azure ya permite el puerto 22222.
#     Si no, al reiniciar el SSH pierdes acceso a la VM.
set -euo pipefail

REAL_SSH_PORT="${REAL_SSH_PORT:-22222}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_UID=10001

if [[ $EUID -ne 0 ]]; then
  echo "Ejecuta con sudo: sudo bash deploy/vm-setup.sh" >&2
  exit 1
fi

# ------------------------------------------------------------------ 1. SSH real
echo "▶ [1/3] Moviendo el SSH real al puerto ${REAL_SSH_PORT}"
if [[ "${SKIP_CONFIRM:-}" != "1" ]]; then
  read -r -p "¿Ya abriste el puerto ${REAL_SSH_PORT} en el NSG de Azure? (escribe 'si'): " answer
  [[ "$answer" == "si" || "$answer" == "sí" ]] || { echo "Abre el puerto primero (azure-setup.sh ya lo hace)."; exit 1; }
fi

# ¿Algún archivo de configuración ya fija un Port? (un 'Port 22' activo haría que siga escuchando en 22)
if grep -RhsE '^\s*Port\s+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ | grep -vq "Port ${REAL_SSH_PORT}"; then
  echo "Comentando directivas 'Port' existentes…"
  sed -i -E 's/^\s*Port\s+/#&/' /etc/ssh/sshd_config
  for f in /etc/ssh/sshd_config.d/*.conf; do [[ -f "$f" ]] && sed -i -E 's/^\s*Port\s+/#&/' "$f"; done
fi
cat > /etc/ssh/sshd_config.d/00-honeypot-port.conf <<EOF
# El puerto 22 es del honeypot; el SSH real vive aquí.
Port ${REAL_SSH_PORT}
EOF

echo "Validando configuración con sshd -t…"
mkdir -p /run/sshd
if ! sshd -t; then
  echo "❌ sshd -t falló. Revierte /etc/ssh/sshd_config.d/00-honeypot-port.conf. NO se reinició nada." >&2
  rm -f /etc/ssh/sshd_config.d/00-honeypot-port.conf
  exit 1
fi

# Ubuntu 22.10+ usa activación por socket (ssh.socket escucha en 22 e ignora 'Port').
if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && systemctl is-enabled ssh.socket >/dev/null 2>&1; then
  echo "Detectado ssh.socket: se deshabilita y se usa ssh.service"
  systemctl disable --now ssh.socket
  rm -f /etc/systemd/system/ssh.service.d/00-socket.conf
  rm -f /etc/systemd/system/ssh.service.requires/ssh.socket
  systemctl daemon-reload
  systemctl enable ssh.service
fi
systemctl restart ssh

sleep 1
if ss -ltn | grep -q ":${REAL_SSH_PORT} "; then
  echo "✅ SSH real escuchando en ${REAL_SSH_PORT}. (Tu sesión actual sigue viva.)"
else
  echo "❌ El SSH real no está escuchando en ${REAL_SSH_PORT}. NO cierres esta sesión; revisa 'journalctl -u ssh'." >&2
  exit 1
fi
if ss -ltn | grep -qE ':22 '; then
  echo "⚠️  Algo sigue escuchando en el puerto 22:"; ss -ltnp | grep -E ':22 ' || true
  echo "   El honeypot no podrá usar el 22 hasta que lo liberes." >&2
fi

# ------------------------------------------------------------------ 2. Docker
echo "▶ [2/3] Instalando Docker"
if ! command -v docker >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
if [[ -n "${SUDO_USER:-}" ]]; then usermod -aG docker "$SUDO_USER" || true; fi

# ------------------------------------------------------------------ 3. Levantar
echo "▶ [3/3] Levantando el honeypot"
cd "$REPO_DIR"
mkdir -p data caddy/data caddy/config
chown -R root:root caddy && chmod 700 caddy/data caddy/config   # Caddy corre como root, sin capacidades extra
chown -R "${APP_UID}:${APP_UID}" data
if [[ ! -f .env ]]; then
  cp .env.example .env
  # Token de demo aleatorio para que nadie más pueda falsear sesiones de demo.
  sed -i "s/^DEMO_TOKEN=.*/DEMO_TOKEN=$(openssl rand -hex 8)/" .env
  # Ruta secreta del dashboard: la IP sola sólo muestra una página de nginx.
  sed -i "s/^DASHBOARD_TOKEN=.*/DASHBOARD_TOKEN=$(openssl rand -hex 8)/" .env
  # HTTPS gratis con <ip-con-guiones>.sslip.io + Caddy (Let's Encrypt). Requiere el puerto 443 abierto.
  PUB_IP=$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || true)
  if [[ -n "$PUB_IP" ]]; then
    sed -i "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=https/; s/^SITE_ADDRESS=.*/SITE_ADDRESS=${PUB_IP//./-}.sslip.io/; s/^TRUST_PROXY=.*/TRUST_PROXY=true/; s/^WEB_PUBLIC_PORT=.*/WEB_PUBLIC_PORT=127.0.0.1:8080/" .env
  fi
  echo "Se creó .env a partir de .env.example (edítalo para poner tu API key)."
fi
docker compose up -d --build

IP=$(curl -fsS -m 3 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
TOKEN=$(grep -E '^DASHBOARD_TOKEN=' .env | cut -d= -f2 | awk '{print $1}')
SITE=$(grep -E '^SITE_ADDRESS=' .env | cut -d= -f2 | awk '{print $1}')
BASE_URL="http://${IP}"; [[ -n "$SITE" ]] && BASE_URL="https://${SITE}"
cat <<EOF

✅ Listo.
   Dashboard:        ${BASE_URL}/${TOKEN:+${TOKEN}/}   (¡no la publiques!)
   Honeypot SSH:     ${IP}:22   (pruébalo: ssh root@${IP})
   Tu SSH real:      ssh -p ${REAL_SSH_PORT} ${SUDO_USER:-azureuser}@${IP}
   Logs:             docker compose logs -f
EOF
