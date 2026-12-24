#!/usr/bin/env bash
# ConnectionVPN - instala en UNA línea todo lo de la app en una VPS (Ubuntu/Debian, como root):
#
#   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash
#
# Si el repositorio es privado hace falta un token que lo lea: usa la línea del README, que
# lo pide y lo pasa en CVPN_TOKEN.
# Antes: en Cloudflare apunta los dos dominios a la IP nueva (ver README).
# Pide la CLAVE DE RESPALDO: descifra secretos.enc (secretos + certificado de Cloudflare).
# Los saldos vuelven solos de la última copia del repositorio privado.
# No borra nada.
set -e
[ "$(id -u)" = 0 ] || { echo "Ejecútalo como root"; exit 1; }
baja() {
  if [ -n "$CVPN_TOKEN" ]; then
    curl -fsSL -H "Authorization: Bearer $CVPN_TOKEN" -H "Accept: application/vnd.github.raw+json" \
      "https://api.github.com/repos/Albertovpn/cvpn-servidor/contents/$1" -o "$1"
  else
    curl -fsSL "https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/$1" -o "$1"
  fi
}
DIR=/root/cvpn-instalar

command -v curl >/dev/null && command -v openssl >/dev/null && command -v tar >/dev/null \
  || { apt-get update && apt-get install -y curl openssl tar; }

umask 077   # los secretos descifrados solo los lee root
mkdir -p "$DIR/respaldo" && chmod 700 "$DIR" && cd "$DIR"
echo ">> Descargando archivos del repositorio"
for f in server.js copia-saldos.js package.json cvpn-gen reinstalar.sh secretos.enc; do baja "$f"; done

if [ -z "$CVPN_CLAVE" ]; then
  # stdin es el script (curl | bash): la clave se lee del terminal.
  read -rsp "Clave de respaldo: " CVPN_CLAVE </dev/tty; echo
fi
export CVPN_CLAVE
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -a -pass env:CVPN_CLAVE -in secretos.enc | tar xz --no-same-permissions -C respaldo \
  || { echo "Clave de respaldo incorrecta (o secretos.enc dañado)."; exit 1; }
unset CVPN_CLAVE CVPN_TOKEN

sed -i 's/\r$//' reinstalar.sh cvpn-gen respaldo/secretos.env
umask 022   # lo normal para instalar (Caddy y el servicio tienen que leer sus archivos)
bash reinstalar.sh </dev/null
echo "   Los secretos descifrados quedan en $DIR/respaldo (no se borran solos)."
