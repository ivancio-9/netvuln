#!/bin/bash
# Instalador del agente de NetVuln para Linux.
#   Instalar:     curl -fsSL https://TU-NETVULN/agente/instalar.sh | sudo bash -s -- --url https://TU-NETVULN --token nv_...
#   Desinstalar:  curl -fsSL https://TU-NETVULN/agente/instalar.sh | sudo bash -s -- --uninstall
set -euo pipefail
URL=""; TOKEN=""; ACTION=install
while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL=${2:-}; shift 2 ;;
        --token) TOKEN=${2:-}; shift 2 ;;
        --uninstall) ACTION=uninstall; shift ;;
        *) echo "Opción desconocida: $1" >&2; exit 1 ;;
    esac
done
if [ "$(id -u)" != 0 ]; then echo "Ejecuta el instalador como root (sudo)." >&2; exit 1; fi

BIN=/usr/local/sbin/netvuln-agent
CONF=/etc/netvuln-agent.conf

if [ "$ACTION" = uninstall ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now netvuln-agent.timer >/dev/null 2>&1 || true
    fi
    rm -f /etc/systemd/system/netvuln-agent.service /etc/systemd/system/netvuln-agent.timer /etc/cron.d/netvuln-agent
    command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f "$BIN" "$CONF" /var/log/netvuln-agent.log
    echo "Agente de NetVuln desinstalado."
    exit 0
fi

if [ -z "$URL" ] || [ -z "$TOKEN" ]; then
    echo "Faltan --url y --token (cópialos de la ficha del servidor en NetVuln)." >&2
    exit 1
fi
case "$URL" in http://*|https://*) ;; *) echo "La URL debe empezar por http:// o https://" >&2; exit 1 ;; esac
case "$TOKEN" in nv_*) ;; *) echo "El token no es válido." >&2; exit 1 ;; esac
URL=${URL%/}
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || { echo "Hace falta curl o wget." >&2; exit 1; }

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
if command -v curl >/dev/null 2>&1; then curl -fsSL "$URL/agente/netvuln-agent.sh" -o "$TMP"
else wget -q -O "$TMP" "$URL/agente/netvuln-agent.sh"; fi
grep -q 'NETVULN_AGENT' "$TMP" || { echo "No se pudo descargar el agente desde $URL" >&2; exit 1; }
install -m 700 -o root -g root "$TMP" "$BIN"

umask 077
printf 'NETVULN_URL=%s\nNETVULN_TOKEN=%s\n' "$URL" "$TOKEN" > "$CONF"
chmod 600 "$CONF"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    cat > /etc/systemd/system/netvuln-agent.service <<UNIT
[Unit]
Description=Agente de NetVuln (informe de actualizaciones pendientes)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN
Nice=10
IOSchedulingClass=idle
UNIT
    cat > /etc/systemd/system/netvuln-agent.timer <<UNIT
[Unit]
Description=Ejecuta el agente de NetVuln cada noche

[Timer]
OnCalendar=*-*-* 02:00:00
RandomizedDelaySec=3h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --now netvuln-agent.timer >/dev/null
    echo "Programado con systemd (cada noche entre las 2:00 y las 5:00)."
else
    echo "$((RANDOM % 60)) $((2 + RANDOM % 3)) * * * root $BIN >/var/log/netvuln-agent.log 2>&1" > /etc/cron.d/netvuln-agent
    chmod 644 /etc/cron.d/netvuln-agent
    echo "Programado con cron (cada noche de madrugada)."
fi

echo "Enviando el primer informe (puede tardar unos minutos)…"
if "$BIN"; then
    echo "Listo. El servidor ya aparece en NetVuln."
else
    echo "El agente está instalado, pero el primer envío ha fallado. Revisa la URL, el token y que el servidor llegue a NetVuln." >&2
    exit 1
fi
