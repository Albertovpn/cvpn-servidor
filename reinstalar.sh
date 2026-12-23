#!/usr/bin/env bash
# ConnectionVPN - reinstala TODO lo de una VPS desde cero (servidor de tiempo, JSON de
# servidores, firma de la app, publicación del Gen, bloqueos y, en la principal, Caddy
# con Cloudflare). Lo normal es lanzarlo desde el PC con:  cvpn-vps.ps1 reinstalar ...
#
#   bash reinstalar.sh principal    # VPS 102 (Caddy + Cloudflare + subdominio del tiempo)
#   bash reinstalar.sh respaldo     # VPS 149 (solo el servidor, HTTP en el 48817)
#
# Necesita en esta misma carpeta: server.js, package.json, cvpn-gen y la carpeta
# respaldo/ que crea "cvpn-vps.ps1 respaldar" (secretos.env, datos y cf-origin/).
# NO toca los puertos del VPN (80, 8888, 90, 8088, 8880, 3x-ui...).
set -e
cd "$(dirname "$0")"

# ---- Datos fijos -----------------------------------------------------------------
# Las VPS se encuentran por SUBDOMINIO (nube GRIS en Cloudflare), no por IP: con una
# VPS nueva basta con apuntar su subdominio a la IP nueva.
DOMINIO_TIEMPO="fgst6qrtdw7y098712576221w67twedrwfgsw21672drtwscsgyuwfsdvd.albervpn.uk"     # principal (gris)
DOMINIO_RESPALDO="gdgwdydghgvxvxywdghsvygsvshbxygsvsxhgygdd.albervpn.uk"                    # respaldo (gris)
DOMINIO_CONFIG="q9lnoj7ecgu351b4s62fkzvxtrihawmpd0y8.albervpn.uk"                           # JSON (naranja) -> principal
PUERTO="48817"
WELCOME_MS="1200000"      # 20 min de regalo
REWARD_MS="7200000"       # 2 h por anuncio
MAX_MS="172800000"        # tope 48 h
DESTINO="/opt/connectionvpn-tiempo"
# -------------------------------------------------------------------------------

ROL="$1"
case "$ROL" in
  principal) PEER_URL="http://$DOMINIO_RESPALDO:$PUERTO" ;;
  respaldo)  PEER_URL="http://$DOMINIO_TIEMPO:$PUERTO" ;;
  *) echo "Uso: bash reinstalar.sh principal|respaldo"; exit 1 ;;
esac

[ -f respaldo/secretos.env ] || { echo "FALTA respaldo/secretos.env (haz antes: cvpn-vps.ps1 respaldar)"; exit 1; }
# shellcheck disable=SC1091
. respaldo/secretos.env
[ -n "$SYNC_SECRET" ] || { echo "secretos.env incompleto (falta SYNC_SECRET)"; exit 1; }

echo ">> [1/6] Node.js"
if ! command -v node >/dev/null 2>&1; then
  # NodeSource falla en algunas ARM (la 149): si falla, el nodejs de Ubuntu sirve igual.
  { curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y nodejs; } \
    || { apt-get update && apt-get install -y nodejs; }
fi
node --version

echo ">> [2/6] Archivos del servidor en $DESTINO"
mkdir -p "$DESTINO"
cp server.js package.json "$DESTINO"/
# cp+chmod y no "install": algunos paneles VPN sustituyen /usr/bin/install por su propio programa.
cp cvpn-gen /usr/local/bin/cvpn-gen && chmod 700 /usr/local/bin/cvpn-gen
for f in store.json config.json config.prev.json bloqueos.json; do
  # Sólo si no hay ya uno (no se pisa lo que tenga una VPS que sigue viva).
  if [ -f "respaldo/$ROL/$f" ] && [ ! -f "$DESTINO/$f" ]; then cp "respaldo/$ROL/$f" "$DESTINO/$f"; echo "   restaurado $f"; fi
done
# Sin datos locales no pasa nada: en ~30 s llegan solos desde la otra VPS (sincronización).
# La autocomprobación no escribe archivos; las rutas en /tmp son por si acaso.
STORE_FILE=/tmp/cvpn-st.json CONFIG_FILE=/tmp/cvpn-c.json BLOQUEOS_FILE=/tmp/cvpn-b.json node "$DESTINO/server.js" --selftest

echo ">> [3/6] Servicio systemd (cvpn-tiempo)"
cat > /etc/systemd/system/cvpn-tiempo.service <<EOF
[Unit]
Description=ConnectionVPN servidor de tiempo
After=network.target

[Service]
WorkingDirectory=$DESTINO
ExecStart=/usr/bin/node $DESTINO/server.js
Restart=always
RestartSec=3
Environment=PORT=$PUERTO
Environment=PEER_URL=$PEER_URL
Environment=WELCOME_MS=$WELCOME_MS
Environment=REWARD_MS=$REWARD_MS
Environment=MAX_MS=$MAX_MS
Environment=STORE_FILE=$DESTINO/store.json

[Install]
WantedBy=multi-user.target
EOF
D=/etc/systemd/system/cvpn-tiempo.service.d
mkdir -p "$D" && chmod 700 "$D"
printf '[Service]\nEnvironment=SYNC_SECRET=%s\n' "$SYNC_SECRET" > "$D/sync.conf"
# APP_KEY retirado: el fallback de firma sin token quedó CERRADO (toda petición exige el
# token de Key Attestation). Se borra cualquier appkey.conf legacy para no reabrir el hueco.
rm -f "$D/appkey.conf"
printf '[Service]\nEnvironment=PUBLISH_KEYS=%s\n' "${PUBLISH_KEYS:-}" > "$D/publish.conf"
chmod 600 "$D"/*.conf
systemctl daemon-reload
systemctl enable cvpn-tiempo >/dev/null 2>&1
systemctl restart cvpn-tiempo

echo ">> [4/6] Firewall"
if command -v ufw >/dev/null 2>&1; then
  ufw allow "$PUERTO"/tcp || true                     # sincronización entre VPS y respaldo HTTP
  [ "$ROL" = principal ] && { ufw allow 443/tcp || true; }
fi

if [ "$ROL" = principal ]; then
  echo ">> [5/6] Caddy (443) con certificado de Cloudflare"
  if ! command -v caddy >/dev/null 2>&1; then
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update && apt-get install -y caddy
  fi
  [ -f respaldo/cf-origin/origin.pem ] && [ -f respaldo/cf-origin/origin.key ] \
    || { echo "FALTA respaldo/cf-origin/origin.pem y origin.key"; exit 1; }
  mkdir -p /etc/caddy/cf-origin
  cp respaldo/cf-origin/origin.pem respaldo/cf-origin/origin.key /etc/caddy/cf-origin/
  chown -R root:caddy /etc/caddy/cf-origin
  chmod 750 /etc/caddy/cf-origin && chmod 640 /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
  sed -i 's/\r$//' /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
  IPS=$( (curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6) | tr -s '\n ' ' ')
  [ "$(echo $IPS | wc -w)" -ge 10 ] || { echo "No se pudo bajar la lista de IPs de Cloudflare"; exit 1; }
  BAK="/etc/caddy/Caddyfile.bak-$(date +%Y%m%d-%H%M%S)"
  [ -f /etc/caddy/Caddyfile ] && cp /etc/caddy/Caddyfile "$BAK"
  cat > /etc/caddy/Caddyfile <<EOF
{
    # Plano HTTP en el 81 para NO chocar con el VPN (python2 en el 80).
    http_port 81
    # El certificado comodín de Cloudflare NO debe sustituir al Let's Encrypt del
    # subdominio del tiempo (nube gris): sin esto la app vería un certificado inválido.
    auto_https ignore_loaded_certs
}

# Servidor de tiempo + SSV de AdMob (nube GRIS en Cloudflare, Let's Encrypt propio).
# Al ser gris (directo), NO debe servir las rutas del JSON/registro: ésas sólo deben
# entrar por Cloudflare (bloque de abajo). Si no, se saltaría Cloudflare por este dominio.
$DOMINIO_TIEMPO {
    @json path /config /upload /reto /registro
    handle @json {
        respond 404
    }
    handle {
        reverse_proxy 127.0.0.1:$PUERTO
    }
}

# BEGIN cvpn-config
# JSON de servidores (nube NARANJA): sólo conexiones de Cloudflare, sólo /config y /upload.
$DOMINIO_CONFIG {
    tls /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
    @nocf not remote_ip $IPS
    abort @nocf
    @api path /config /upload /reto /registro
    handle @api {
        reverse_proxy 127.0.0.1:$PUERTO
    }
    handle {
        respond 404
    }
}
# END cvpn-config
EOF
  if ! caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/tmp/cv.log 2>&1; then
    tail -5 /tmp/cv.log; [ -f "$BAK" ] && cp "$BAK" /etc/caddy/Caddyfile
    echo "Caddyfile NO válido: se dejó el anterior"; exit 1
  fi
  systemctl enable caddy >/dev/null 2>&1 || true
  systemctl restart caddy
else
  echo ">> [5/6] Caddy: no hace falta en el respaldo"
fi

echo ">> [6/6] Comprobación"
sleep 3
systemctl is-active cvpn-tiempo
curl -s "127.0.0.1:$PUERTO/salud"; echo
echo "   claves del Gen autorizadas:"; cvpn-gen lista
if [ "$ROL" = principal ]; then
  systemctl is-active caddy
  for h in "$DOMINIO_TIEMPO" "$DOMINIO_CONFIG"; do
    echo -n "   $h -> "
    echo | openssl s_client -connect 127.0.0.1:443 -servername "$h" 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null | cut -c1-70 \
      || echo "(certificado aún no listo; Let's Encrypt puede tardar unos segundos)"
  done
fi
echo ">> LISTO ($ROL)."
