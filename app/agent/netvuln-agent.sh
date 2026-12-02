#!/bin/bash
# NETVULN_AGENT - Agente de NetVuln para Linux (Ubuntu, Debian, CentOS, RHEL, Rocky, Alma).
#
# Envía a NetVuln las actualizaciones pendientes del servidor y los CVE que corrigen.
# No instala nada, no abre puertos y no acepta órdenes: sólo consulta el gestor de paquetes y envía un informe.
#
# Uso:  netvuln-agent            (lee la URL y el token de /etc/netvuln-agent.conf)
#       netvuln-agent --dry-run  (muestra el informe en pantalla sin enviarlo)
set -u
AGENT_VERSION="1.0"
CONF="/etc/netvuln-agent.conf"
MAX_CHANGELOGS=150
export LC_ALL=C

DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

WORK=$(mktemp -d /tmp/netvuln.XXXXXX) || exit 1
trap 'rm -rf "$WORK"' EXIT
WARNINGS="$WORK/warnings"
: > "$WARNINGS"
warn() { printf '%s\n' "$*" >> "$WARNINGS"; echo "Aviso: $*" >&2; }

json_str() {
    local s=${1//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/ }
    s=${s//$'\r'/}
    s=${s//$'\n'/ }
    s=$(printf '%s' "$s" | tr -d '\000-\037')
    printf '"%s"' "$s"
}

json_list() {  # palabras separadas por espacios -> ["a","b"]
    local out="" x
    for x in $1; do out="$out${out:+,}$(json_str "$x")"; done
    printf '[%s]' "$out"
}

# ------------------------------------------------------------------ configuración
URL=""; TOKEN=""
if [ -r "$CONF" ]; then
    URL=$(sed -n 's/^NETVULN_URL=//p' "$CONF" | head -1)
    TOKEN=$(sed -n 's/^NETVULN_TOKEN=//p' "$CONF" | head -1)
fi
if [ "$DRY_RUN" = 0 ] && { [ -z "$URL" ] || [ -z "$TOKEN" ]; }; then
    echo "Falta la configuración en $CONF (NETVULN_URL y NETVULN_TOKEN)." >&2
    exit 1
fi
if [ "$(id -u)" != 0 ]; then
    warn "El agente no se está ejecutando como root: la lista de actualizaciones puede estar desactualizada"
fi

# ------------------------------------------------------------------ sistema
OS_ID=""; OS_VERSION_ID=""; OS_NAME=""; OS_LIKE=""
if [ -r /etc/os-release ]; then
    OS_ID=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | head -1)
    OS_VERSION_ID=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"' | head -1)
    OS_NAME=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"' | head -1)
    OS_LIKE=$(sed -n 's/^ID_LIKE=//p' /etc/os-release | tr -d '"' | head -1)
elif [ -r /etc/redhat-release ]; then
    OS_NAME=$(head -1 /etc/redhat-release)
    OS_ID=centos
    OS_VERSION_ID=$(grep -oE '[0-9]+(\.[0-9]+)?' /etc/redhat-release | head -1)
fi
KERNEL=$(uname -r)
HOSTNAME_S=$(hostname 2>/dev/null || cat /etc/hostname)
FQDN=$(hostname -f 2>/dev/null || echo "$HOSTNAME_S")

UPDATES="$WORK/updates"   # nombre|fuente|actual|nueva|seguridad(0/1)|cves separados por espacio
: > "$UPDATES"
PM=""; CVE_SOURCE="none"; REBOOT=false; LAST_PATCH=""

# ------------------------------------------------------------------ Debian / Ubuntu
cves_from_changelog() {  # $1=texto del changelog en stdin, $2=versión instalada -> CVE corregidos desde esa versión
    awk -v old="($2)" '/^[^ \t].*\(.*\)/ { if (index($0, old)) exit } { print }' \
        | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' | sort -u | tr '\n' ' '
}

deb_changelog() {  # $1=paquete binario, $2=versión nueva
    local txt
    txt=$(timeout 60 apt-get -qq changelog "$1" 2>/dev/null)
    if [ -z "$txt" ]; then
        # Sin acceso al servidor de changelogs: se descarga el paquete y se lee el changelog que lleva dentro
        local d="$WORK/deb.$$"
        mkdir -p "$d"
        if (cd "$d" && timeout 180 apt-get -qq -o APT::Sandbox::User=root download "$1=$2" >/dev/null 2>&1); then
            txt=$(for f in "$d"/*.deb; do dpkg-deb --fsys-tarfile "$f" 2>/dev/null \
                    | tar -xO --wildcards './usr/share/doc/*/changelog.Debian.gz' 2>/dev/null | gzip -dc 2>/dev/null; done)
        fi
        rm -rf "$d"
    fi
    printf '%s' "$txt"
}

collect_apt() {
    PM=apt
    export DEBIAN_FRONTEND=noninteractive
    local ok=0 _try
    for _try in 1 2 3; do
        if apt-get -qq update >/dev/null 2>&1; then ok=1; break; fi
        sleep 20
    done
    [ "$ok" = 1 ] || warn "No se pudo actualizar la lista de paquetes (apt-get update)"
    local list="$WORK/apt.list"
    apt list --upgradable 2>/dev/null | grep -v '^Listing' > "$list"
    declare -A done_src=()
    declare -A src_cves=()
    local n_changelog=0 line pkg suites newv oldv sec src
    # 1ª pasada: changelog por paquete fuente (sólo actualizaciones de seguridad, y si hay pocas, todas)
    local total
    total=$(wc -l < "$list")
    while IFS= read -r line; do
        pkg=${line%%/*}
        suites=$(printf '%s' "$line" | awk '{print $1}' | cut -d/ -f2)
        newv=$(printf '%s' "$line" | awk '{print $2}')
        oldv=$(printf '%s' "$line" | sed -n 's/.*\[upgradable from: \([^]]*\)\].*/\1/p')
        sec=0
        case "$suites" in *security*) sec=1 ;; esac
        src=$(dpkg-query -W -f='${source:Package}' "$pkg" 2>/dev/null)
        [ -n "$src" ] || src=$pkg
        if [ -z "${done_src[$src]+x}" ] && { [ "$sec" = 1 ] || [ "$total" -le 40 ]; } && [ "$n_changelog" -lt "$MAX_CHANGELOGS" ]; then
            done_src[$src]=1
            n_changelog=$((n_changelog + 1))
            src_cves[$src]=$(deb_changelog "$pkg" "$newv" | cves_from_changelog /dev/stdin "$oldv")
        fi
        printf '%s|%s|%s|%s|%s|%s\n' "$pkg" "$src" "$oldv" "$newv" "$sec" "${src_cves[$src]:-}" >> "$UPDATES"
    done < "$list"
    CVE_SOURCE=changelog
    [ -f /var/run/reboot-required ] && REBOOT=true
    LAST_PATCH=$(grep '^Start-Date' /var/log/apt/history.log 2>/dev/null | tail -1 | sed 's/^Start-Date: //')
}

# ------------------------------------------------------------------ CentOS / RHEL / Rocky / Alma
collect_rpm() {
    if command -v dnf >/dev/null 2>&1; then PM=dnf; else PM=yum; fi
    timeout 600 "$PM" -q -y makecache >/dev/null 2>&1 || warn "No se pudieron consultar los repositorios ($PM makecache)"
    local out="$WORK/check" rc
    timeout 600 "$PM" -q check-update > "$out" 2>/dev/null
    rc=$?
    if [ "$rc" != 0 ] && [ "$rc" != 100 ]; then
        warn "$PM check-update terminó con error $rc (¿repositorios caídos o sistema sin soporte?)"
    fi
    # Avisos de seguridad con CVE (RHEL, Rocky, Alma; CentOS no los publica)
    declare -A cves=() secpkg=()
    local adv="$WORK/adv" line name
    if [ "$PM" = dnf ]; then
        timeout 300 dnf -q updateinfo list --updates --with-cve 2>/dev/null > "$adv"
        timeout 300 dnf -q updateinfo list --updates --security 2>/dev/null >> "$adv"
    else
        timeout 300 yum -q updateinfo list cves 2>/dev/null > "$adv"
        timeout 300 yum -q updateinfo list security 2>/dev/null >> "$adv"
    fi
    while read -r id _type nevra _rest; do
        [ -n "${nevra:-}" ] || continue
        name=$(printf '%s' "$nevra" | sed -E 's/\.[^.]+$//; s/-[^-]+-[^-]+$//')
        secpkg[$name]=1
        case "$id" in CVE-*) cves[$name]="${cves[$name]:-} $id" ;; esac
    done < "$adv"
    if [ -s "$adv" ]; then
        CVE_SOURCE=updateinfo
    elif [ "$PM" = dnf ] && timeout 600 dnf -q changelog --upgrades > "$WORK/chlog" 2>/dev/null && [ -s "$WORK/chlog" ]; then
        # CentOS Stream: sin avisos de seguridad; se leen los CVE del changelog de cada actualización
        CVE_SOURCE=changelog
        local cur=""
        while IFS= read -r line; do
            case "$line" in
                "Changelogs for "*) cur=$(printf '%s' "${line#Changelogs for }" | sed -E 's/\.[^.]+$//; s/-[^-]+-[^-]+$//') ;;
                *CVE-*) [ -n "$cur" ] && for c in $(printf '%s' "$line" | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}'); do
                            cves[$cur]="${cves[$cur]:-} $c"; secpkg[$cur]=1; done ;;
            esac
        done < "$WORK/chlog"
    else
        warn "Este sistema no publica avisos de seguridad (normal en CentOS): se listan las actualizaciones sin sus CVE"
    fi
    # check-update puede partir en dos líneas los nombres largos: se juntan los campos de 3 en 3
    awk '/^(Obsoleting|Security:)/{exit} NF {for (i = 1; i <= NF; i++) t[n++] = $i}
         END {for (i = 0; i + 2 < n; i += 3) print t[i], t[i+1], t[i+2]}' "$out" |
    while read -r na newv _repo; do
        name=${na%.*}
        local cur
        cur=$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}\n' "$name" 2>/dev/null | tail -1 | sed 's/^(none)://')
        local c sec=0
        c=$(printf '%s\n' ${cves[$name]:-} | grep . | sort -u | tr '\n' ' ')
        [ -n "${secpkg[$name]+x}" ] && sec=1
        printf '%s|%s|%s|%s|%s|%s\n' "$name" "$name" "$cur" "$newv" "$sec" "$c" >> "$UPDATES"
    done
    if command -v needs-restarting >/dev/null 2>&1; then
        needs-restarting -r >/dev/null 2>&1
        [ $? = 1 ] && REBOOT=true
    fi
    LAST_PATCH=$(rpm -qa --last 2>/dev/null | head -1 | sed -E 's/^[^ ]+ +//')
}

if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
    collect_apt
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    collect_rpm
else
    warn "Gestor de paquetes no soportado"
fi

# ------------------------------------------------------------------ informe JSON
REPORT="$WORK/report.json"
{
    printf '{"agent_version":%s,"hostname":%s,"fqdn":%s,' "$(json_str "$AGENT_VERSION")" "$(json_str "$HOSTNAME_S")" "$(json_str "$FQDN")"
    printf '"os":{"family":"linux","id":%s,"version_id":%s,"name":%s,"like":%s,"kernel":%s},' \
        "$(json_str "$OS_ID")" "$(json_str "$OS_VERSION_ID")" "$(json_str "$OS_NAME")" "$(json_str "$OS_LIKE")" "$(json_str "$KERNEL")"
    printf '"reboot_required":%s,"last_patch":%s,"package_manager":%s,"cve_source":%s,"updates":[' \
        "$REBOOT" "$(json_str "$LAST_PATCH")" "$(json_str "$PM")" "$(json_str "$CVE_SOURCE")"
    first=1
    while IFS='|' read -r name src cur newv sec cves; do
        [ -n "$name" ] || continue
        [ "$first" = 1 ] || printf ','
        first=0
        printf '{"name":%s,"source":%s,"current":%s,"new":%s,"security":%s,"cves":%s}' \
            "$(json_str "$name")" "$(json_str "$src")" "$(json_str "$cur")" "$(json_str "$newv")" \
            "$([ "$sec" = 1 ] && echo true || echo false)" "$(json_list "$cves")"
    done < "$UPDATES"
    printf '],"warnings":['
    first=1
    while IFS= read -r w; do
        [ "$first" = 1 ] || printf ','
        first=0
        json_str "$w"
    done < "$WARNINGS"
    printf ']}\n'
} > "$REPORT"

if [ "$DRY_RUN" = 1 ]; then
    cat "$REPORT"
    exit 0
fi

# ------------------------------------------------------------------ envío
HDR="$WORK/headers"
printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$TOKEN" > "$HDR"
URL=${URL%/}
if command -v curl >/dev/null 2>&1; then
    RESP=$(curl -sS --max-time 120 --retry 3 --retry-delay 30 -H @"$HDR" --data-binary @"$REPORT" \
        -w '\n%{http_code}' "$URL/api/agente/informe") || { echo "No se pudo contactar con $URL" >&2; exit 2; }
    CODE=$(printf '%s' "$RESP" | tail -1)
    BODY=$(printf '%s' "$RESP" | sed '$d')
else
    BODY=$(wget -q -O - --timeout=120 --header="Authorization: Bearer $TOKEN" --header="Content-Type: application/json" \
        --post-file="$REPORT" "$URL/api/agente/informe") && CODE=200 || CODE=000
fi
echo "$(date '+%F %T') NetVuln respondió $CODE: $BODY"
[ "$CODE" = 200 ] || exit 3
