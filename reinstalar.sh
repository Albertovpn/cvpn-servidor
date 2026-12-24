#!/usr/bin/env bash
# ConnectionVPN - instala TODO lo de la app en UNA sola VPS: servidor de tiempo, anuncios
# (SSV de AdMob), JSON de servidores, publicación del Gen y Caddy en el 443.
#
#   bash reinstalar.sh           # instala (se puede repetir: no pisa los datos)
#   bash reinstalar.sh saldos    # solo devuelve los saldos (de GitHub y de respaldo/datos)
#   bash reinstalar.sh copia     # solo activa la copia de saldos cada hora en GitHub
#
# Lo lanzan instalar-vps-nueva.sh (curl) o, desde el PC, "cvpn-vps.ps1 reinstalar <IP>".
# Necesita al lado: server.js, copia-saldos.js, package.json, cvpn-gen y respaldo/ (secretos.env, cf-origin/ y,
# si viene del PC, datos/). No borra nada ni toca los puertos del VPN.
set -e
cd "$(dirname "$0")"

DOMINIO_TIEMPO="fgst6qrtdw7y098712576221w67twedrwfgsw21672drtwscsgyuwfsdvd.albervpn.uk"     # nube GRIS
DOMINIO_CONFIG="q9lnoj7ecgu351b4s62fkzvxtrihawmpd0y8.albervpn.uk"                           # nube NARANJA
PUERTO="48817"
VPN_443="127.0.0.1:4443"  # lo que llegue al 443 y no sea de la app se pasa aquí (stunnel del VPN)
WELCOME_MS="1200000"      # 20 min de regalo
REWARD_MS="7200000"       # 2 h por anuncio
MAX_MS="172800000"        # tope 48 h
DESTINO="/opt/connectionvpn-tiempo"
NODE="/opt/node20/bin/node"

[ -f respaldo/secretos.env ] || { echo "FALTA respaldo/secretos.env"; exit 1; }
# shellcheck disable=SC1091
. respaldo/secretos.env
[ -n "$SYNC_SECRET" ] || { echo "secretos.env incompleto (falta SYNC_SECRET)"; exit 1; }

# Devuelve saldos, registros, bloqueos y JSON por /sync del propio servidor: se queda con el
# contador MAYOR y la versión más nueva, así que repetirlo no quita ni duplica tiempo.
fusionar() {
  SYNC_SECRET="$SYNC_SECRET" PUERTO="$PUERTO" "$NODE" - "$1" <<'EOF'
const fs = require('fs'), http = require('http'), b = {};
for (const k of ['store', 'registros', 'bloqueos', 'config'])
  try { b[k] = JSON.parse(fs.readFileSync(`${process.argv[2]}/${k}.json`, 'utf8')); } catch (e) {}
if (!b.store) { console.error('   store.json dañado: no se restauran los saldos'); process.exit(1); }
const req = http.request({ host: '127.0.0.1', port: process.env.PUERTO, method: 'POST',
  path: '/sync?secret=' + encodeURIComponent(process.env.SYNC_SECRET) }, (r) => {
  let d = ''; r.on('data', (c) => d += c); r.on('end', () => {
    let s = {}; try { s = JSON.parse(d).store || {}; } catch (e) {}
    const ids = Object.keys(b.store), ok = ids.filter((i) => s[i] && s[i].ganado >= (b.store[i].ganado || 0)).length;
    console.log(`   saldos restaurados: ${ok} de ${ids.length}`);
    process.exit(r.statusCode === 200 && ok === ids.length ? 0 : 1);
  });
});
req.on('error', (e) => { console.error('   ' + e.message); process.exit(1); });
req.end(JSON.stringify(b));
EOF
}
RESTAURADO=no
restaurar_datos() {
  if [ -n "$GH_TOKEN_SALDOS" ]; then
    echo "   copia de GitHub:"
    if GH_TOKEN_SALDOS="$GH_TOKEN_SALDOS" SYNC_SECRET="$SYNC_SECRET" "$NODE" copia-saldos.js bajar respaldo/github \
      && fusionar respaldo/github; then RESTAURADO=si; fi
  fi
  if [ -f respaldo/datos/store.json ]; then
    echo "   copia del PC:"
    if fusionar respaldo/datos; then RESTAURADO=si; fi
  fi
  if [ $RESTAURADO = no ]; then echo "   OJO: NO SE HAN RESTAURADO SALDOS (mira los mensajes de arriba)"; fi
}

# Copia cada hora. El token solo sirve para el repositorio de los saldos.
activar_copia() {
  [ -n "$GH_TOKEN_SALDOS" ] || { echo "   sin GH_TOKEN_SALDOS: no hay copia automática"; return 0; }
  cp copia-saldos.js "$DESTINO"/
  (umask 077; printf 'GH_TOKEN_SALDOS=%s\nSYNC_SECRET=%s\n' "$GH_TOKEN_SALDOS" "$SYNC_SECRET" > /etc/cvpn-copia.env)
  cat > /etc/systemd/system/cvpn-copia.service <<EOF
[Unit]
Description=ConnectionVPN copia de saldos en GitHub
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/cvpn-copia.env
ExecStart=$NODE $DESTINO/copia-saldos.js subir
EOF
  cat > /etc/systemd/system/cvpn-copia.timer <<EOF
[Unit]
Description=ConnectionVPN copia de saldos cada hora

[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now cvpn-copia.timer >/dev/null 2>&1
  systemctl start cvpn-copia.service || true
  journalctl -u cvpn-copia -n 3 --no-pager -o cat
}

case "$1" in
  saldos) restaurar_datos; [ $RESTAURADO = si ]; exit $? ;;
  copia)  activar_copia; exit $? ;;
esac

case "$(uname -m)" in
  x86_64)  A_NODE=x64;   A_CADDY=amd64 ;;
  aarch64) A_NODE=arm64; A_CADDY=arm64 ;;
  *) echo "Procesador no soportado: $(uname -m)"; exit 1 ;;
esac

echo ">> [1/6] Node.js 20 en /opt/node20"
if [ ! -x "$NODE" ]; then
  command -v xz >/dev/null 2>&1 || { apt-get update && apt-get install -y xz-utils; }
  T=$(mktemp -d); U=https://nodejs.org/dist/latest-v20.x
  curl -fsSL "$U/SHASUMS256.txt" -o "$T/sumas"
  F=$(awk '{print $2}' "$T/sumas" | grep -E "linux-$A_NODE\.tar\.xz$")
  curl -fsSL "$U/$F" -o "$T/$F"
  (cd "$T" && grep " $F\$" sumas | sha256sum -c -)
  mkdir -p /opt/node20 && tar xJf "$T/$F" -C /opt/node20 --strip-components=1
fi
"$NODE" --version
# cvpn-gen usa "node": solo se enlaza si el sistema no tiene ninguno.
command -v node >/dev/null 2>&1 || ln -s "$NODE" /usr/local/bin/node

echo ">> [2/6] Archivos del servidor en $DESTINO"
mkdir -p "$DESTINO"
"$NODE" -e '' && cp server.js package.json "$DESTINO"/
# cp+chmod y no "install": algunos paneles VPN sustituyen /usr/bin/install por su propio programa.
cp cvpn-gen /usr/local/bin/cvpn-gen && chmod 700 /usr/local/bin/cvpn-gen
# La autocomprobación no escribe archivos; las rutas en /tmp son por si acaso.
STORE_FILE=/tmp/cvpn-st.json CONFIG_FILE=/tmp/cvpn-c.json BLOQUEOS_FILE=/tmp/cvpn-b.json "$NODE" "$DESTINO/server.js" --selftest

echo ">> [3/6] Servicio systemd (cvpn-tiempo)"
cat > /etc/systemd/system/cvpn-tiempo.service <<EOF
[Unit]
Description=ConnectionVPN servidor de tiempo
After=network.target

[Service]
WorkingDirectory=$DESTINO
ExecStart=$NODE $DESTINO/server.js
Restart=always
RestartSec=3
Environment=PORT=$PUERTO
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
printf '[Service]\nEnvironment=PUBLISH_KEYS=%s\n' "${PUBLISH_KEYS:-}" > "$D/publish.conf"
# Una sola VPS, y la clave vieja del APK (APP_KEY) cerrada aunque quede un .conf antiguo.
printf '[Service]\nEnvironment=PEER_URL=\nEnvironment=APP_KEY=\n' > "$D/zz-una-vps.conf"
chmod 600 "$D"/*.conf
systemctl daemon-reload
systemctl enable cvpn-tiempo >/dev/null 2>&1
systemctl restart cvpn-tiempo
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -fs "127.0.0.1:$PUERTO/salud" >/dev/null && break; sleep 1; done
curl -fs "127.0.0.1:$PUERTO/salud"; echo
restaurar_datos
# Sin saldos restaurados no se activa: subiría un servidor casi vacío encima de la copia buena.
if [ $RESTAURADO = si ]; then activar_copia; else echo "   Copia automática SIN activar (luego: bash reinstalar.sh copia)"; fi

echo ">> [4/6] Cortafuegos (443 y $PUERTO)"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 443/tcp; ufw allow "$PUERTO"/tcp
elif iptables -S INPUT 2>/dev/null | grep -qE 'REJECT|DROP'; then      # p. ej. Oracle Cloud
  for p in 443 "$PUERTO"; do
    iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$p" -j ACCEPT
  done
  if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save; fi
fi
echo "   Si tu proveedor tiene cortafuegos propio (Oracle, AWS...), abre ahí el 443 TCP."

echo ">> [5/6] Caddy en el 443"
# El 443 lo comparte: los dominios de la app van al servidor y el resto a $VPN_443.
OTRO=$(ss -ltnpH 'sport = :443' | grep -v '"caddy"' || true)
if [ -n "$OTRO" ]; then
  echo "$OTRO"
  echo "EL 443 ESTÁ OCUPADO por otro programa (arriba). El servidor de tiempo ya quedó instalado."
  echo "Para compartirlo: en la configuración de ese programa (p. ej. /etc/stunnel/*.conf) cambia"
  echo "   accept = 443   por   accept = $VPN_443"
  echo "reinícialo y vuelve a lanzar este script. Tus usuarios seguirán usando el 443."
  exit 1
fi
if ! caddy list-modules 2>/dev/null | grep -qx layer4; then
  curl -fsSL "https://caddyserver.com/api/download?os=linux&arch=$A_CADDY&p=github.com%2Fmholt%2Fcaddy-l4" -o /usr/bin/caddy.nuevo
  chmod 755 /usr/bin/caddy.nuevo
  /usr/bin/caddy.nuevo list-modules | grep -qx layer4 || { echo "El Caddy descargado no trae layer4"; exit 1; }
  mv /usr/bin/caddy.nuevo /usr/bin/caddy
fi
caddy version
id caddy >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
[ -f respaldo/cf-origin/origin.pem ] && [ -f respaldo/cf-origin/origin.key ] \
  || { echo "FALTA respaldo/cf-origin/origin.pem y origin.key"; exit 1; }
mkdir -p /etc/caddy/cf-origin
cp respaldo/cf-origin/origin.pem respaldo/cf-origin/origin.key /etc/caddy/cf-origin/
sed -i 's/\r$//' /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
chown -R root:caddy /etc/caddy/cf-origin
chmod 750 /etc/caddy/cf-origin && chmod 640 /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
IPS=$( (curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6) | tr -s '\n ' ' ')
[ "$(echo $IPS | wc -w)" -ge 10 ] || { echo "No se pudo bajar la lista de IPs de Cloudflare"; exit 1; }
cat > /etc/caddy/Caddyfile.nuevo <<EOF
{
    https_port 443
    # Sin puerto HTTP: el 80 es del VPN. ignore_loaded_certs: el certificado comodín de
    # Cloudflare no debe sustituir al Let's Encrypt del dominio del tiempo (nube gris).
    auto_https disable_redirects ignore_loaded_certs
    servers {
        protocols h1 h2
        listener_wrappers {
            layer4 {
                @vpn not tls sni $DOMINIO_TIEMPO $DOMINIO_CONFIG
                route @vpn {
                    proxy $VPN_443
                }
            }
            tls
        }
    }
}

# Tiempo + SSV de AdMob (nube GRIS). Las rutas del JSON solo entran por Cloudflare (abajo).
$DOMINIO_TIEMPO {
    @json path /config /upload /reto /registro
    handle @json {
        respond 404
    }
    handle {
        reverse_proxy 127.0.0.1:$PUERTO
    }
}

# JSON de servidores (nube NARANJA): solo conexiones de Cloudflare. El abort va DENTRO de
# un handle: suelto, Caddy lo ordena después de los handle y nunca actúa.
$DOMINIO_CONFIG {
    tls /etc/caddy/cf-origin/origin.pem /etc/caddy/cf-origin/origin.key
    @nocf not remote_ip $IPS
    handle @nocf {
        abort
    }
    @api path /config /upload /reto /registro
    handle @api {
        reverse_proxy 127.0.0.1:$PUERTO
    }
    handle {
        respond 404
    }
}
EOF
caddy validate --config /etc/caddy/Caddyfile.nuevo --adapter caddyfile >/tmp/cv.log 2>&1 \
  || { tail -5 /tmp/cv.log; echo "Caddyfile NO válido: se deja el que había"; exit 1; }
if [ -f /etc/caddy/Caddyfile ]; then cp /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak-$(date +%Y%m%d-%H%M%S)"; fi
cp /etc/caddy/Caddyfile.nuevo /etc/caddy/Caddyfile
cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy (443: ConnectionVPN + reparto a stunnel)
After=network-online.target
Wants=network-online.target

[Service]
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
ExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable caddy >/dev/null 2>&1
systemctl restart caddy

echo ">> [6/6] Comprobación"
sleep 5
systemctl is-active cvpn-tiempo caddy
echo "   claves del Gen autorizadas:"; cvpn-gen lista
if curl -fsS --max-time 20 --resolve "$DOMINIO_TIEMPO:443:127.0.0.1" "https://$DOMINIO_TIEMPO/salud"; then
  echo; echo "   HTTPS del tiempo: OK"
else
  echo "   HTTPS del tiempo: aún no. Comprueba que el dominio fgst6... apunta a esta VPS y espera 1-2 min."
fi
echo ">> LISTO. Falta: publicar UNA vez desde el Gen (la clave del JSON no se guarda en el respaldo)."
