# Servidor de ConnectionVPN (una sola VPS)

Lleva el saldo de tiempo de cada móvil, confirma los anuncios de AdMob y entrega el JSON de
servidores. Todo corre en **una VPS**.

## Si pierdes la VPS
1. En Cloudflare apunta a la IP nueva: `fgst6…` y `gdgwd…` (nube **gris**) y `q9lno…` (nube **naranja**).
2. En la VPS nueva (Ubuntu/Debian), como root:
   ```
   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash
   ```
   Pide la **clave de respaldo** y devuelve también los saldos de la última copia.
   Si este repositorio está **privado**, usa esta otra línea, que pide además un token de
   GitHub con permiso de lectura (*Contents: Read*) sobre `cvpn-servidor`:
   ```
   read -rsp "Token: " CVPN_TOKEN; export CVPN_TOKEN; curl -fsSL -H "Authorization: Bearer $CVPN_TOKEN" -H "Accept: application/vnd.github.raw+json" https://api.github.com/repos/Albertovpn/cvpn-servidor/contents/instalar-vps-nueva.sh | bash
   ```
3. Publica **una vez** desde el Gen (la clave del JSON no se guarda en el respaldo a propósito).

La app no hay que actualizarla: usa los dominios, no la IP. También se puede instalar todo
desde el PC: `.\cvpn-vps.ps1 reinstalar <IP nueva>`.

## Copia de los saldos
La VPS la sube cada hora, cifrada y solo si algo cambió, al repositorio privado `cvpn-saldos.`
(acaba en punto). Ver la última: `journalctl -u cvpn-copia -n 5`. Usa un token de GitHub que
**caduca**: al renovarlo, cámbialo en `/etc/cvpn-copia.env` y haz `respaldar` y `subir`.

**No incluye el VPN** (cuentas SSH, x-ui, stunnel…): eso va aparte.

## El puerto 443
Lo atiende Caddy: los dos dominios de la app van al servidor y **todo lo demás** pasa a
`127.0.0.1:4443`, donde debe escuchar el stunnel del VPN (`accept = 127.0.0.1:4443`). Los
usuarios siguen usando el 443. Si al instalar el 443 está ocupado, el script avisa y se para ahí.

## Desde el PC (PowerShell)
| Qué | Comando |
|---|---|
| Guardar copia de saldos, JSON y secretos en `respaldo\` (solo lee) | `.\cvpn-vps.ps1 respaldar` |
| Subir código y `secretos.enc` a GitHub | `.\cvpn-vps.ps1 subir` |
| Devolver los saldos a una VPS ya instalada | `.\cvpn-vps.ps1 restaurar <IP>` |
| Instalar todo desde el PC | `.\cvpn-vps.ps1 reinstalar <IP>` |

`respaldo\` tiene SECRETOS: no la compartas, pero guarda otra copia fuera del PC. Cada
`respaldar` deja además una copia con fecha en `respaldo\historial\`.

## Datos útiles
- Regalo de bienvenida 20 min, 2 h por anuncio, tope 48 h (se cambian arriba en `reinstalar.sh`).
- AdMob → bloque recompensado → *Server-side verification*: apunta al dominio `fgst6…`, ruta `/ssv`.
- Autorizar un Gen en la VPS: `cvpn-gen autorizar <clave>` · `cvpn-gen lista` · `cvpn-gen quitar <n>`.
- Comprobar: `curl http://127.0.0.1:48817/salud`
