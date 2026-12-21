#!/usr/bin/env bash
# ConnectionVPN - instalación en UNA línea en una VPS nueva (Ubuntu/Debian, como root):
#
#   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash -s principal
#   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash -s respaldo
#
# Antes: en Cloudflare apunta el subdominio de esa VPS a su IP nueva (ver README).
# Te pedirá la CLAVE DE RESPALDO: descifra secretos.enc (secretos + certificado de
# Cloudflare). Los datos (JSON, saldos, bloqueos) llegan solos desde la otra VPS.
# No borra nada.
set -e
ROL="$1"
[ "$ROL" = principal ] || [ "$ROL" = respaldo ] || { echo "Uso: ... | bash -s principal|respaldo"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Ejecútalo como root"; exit 1; }
REPO="https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main"
DIR=/root/cvpn-instalar

command -v curl >/dev/null && command -v openssl >/dev/null && command -v tar >/dev/null \
  || { apt-get update && apt-get install -y curl openssl tar; }

umask 077   # los secretos descifrados solo los lee root
mkdir -p "$DIR/respaldo" && chmod 700 "$DIR" && cd "$DIR"
echo ">> Descargando archivos del repositorio"
for f in server.js package.json cvpn-gen reinstalar.sh secretos.enc; do
  curl -fsSL "$REPO/$f" -o "$f"
done

if [ -z "$CVPN_CLAVE" ]; then
  # stdin es el script (curl | bash): la clave se lee del terminal.
  read -rsp "Clave de respaldo: " CVPN_CLAVE </dev/tty; echo
fi
export CVPN_CLAVE
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -a -pass env:CVPN_CLAVE -in secretos.enc | tar xz --no-same-permissions -C respaldo \
  || { echo "Clave de respaldo incorrecta (o secretos.enc dañado)."; exit 1; }
unset CVPN_CLAVE

sed -i 's/\r$//' reinstalar.sh cvpn-gen respaldo/secretos.env
umask 022   # lo normal para instalar (Caddy y el servicio tienen que leer sus archivos)
bash reinstalar.sh "$ROL"
echo "   Los secretos descifrados quedan en $DIR/respaldo (no se borran solos)."
