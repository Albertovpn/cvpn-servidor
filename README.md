# Servidor de tiempo de ConnectionVPN (Fase 1)

## VPS nueva (o reinstalar la misma): solo 2 pasos
1. En Cloudflare apunta el subdominio a la IP de la VPS (nube **gris**). Si es la
   principal, apunta también el subdominio del JSON (`q9lno…`, nube **naranja**).
2. En la VPS, como root:
   ```
   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash -s principal
   curl -fsSL https://raw.githubusercontent.com/Albertovpn/cvpn-servidor/main/instalar-vps-nueva.sh | bash -s respaldo
   ```
   Pide la **clave de respaldo** (descifra `secretos.enc`). El JSON, los saldos y los
   bloqueos llegan solos desde la otra VPS. No borra nada ni toca los puertos del VPN.

## Respaldo y reinstalación desde el PC
Desde PowerShell, en esta carpeta:

| Qué | Comando |
|---|---|
| Guardar copia (datos, JSON, secretos, certificado de Cloudflare) en `respaldo\` | `.\cvpn-vps.ps1 respaldar` |
| Reinstalar la principal (102) desde cero | `.\cvpn-vps.ps1 reinstalar principal` |
| Reinstalar el respaldo (149) desde cero | `.\cvpn-vps.ps1 reinstalar respaldo` |
| Reinstalar en una VPS con otra IP | `.\cvpn-vps.ps1 reinstalar principal 1.2.3.4` |
| Subir el código (y `secretos.enc`) al repo de GitHub | `.\cvpn-vps.ps1 subir` |

- `respaldar` solo LEE de las VPS. Hazlo de vez en cuando y guarda la carpeta `respaldo\` también fuera del PC: tiene SECRETOS, no la compartas.
- `reinstalar` no borra nada: instala Node, el servidor, `cvpn-gen`, el servicio, y en la principal Caddy con el certificado de Cloudflare; restaura los datos solo si la VPS no tiene ya los suyos. No toca los puertos del VPN.
- Todo va por subdominio (VPS entre sí, app y Gen): si cambia una IP, solo se cambia en Cloudflare.
- Los scripts antiguos (`instalar-vps1.sh`, `instalar-vps2.sh`, `https-principal.sh`) quedan de referencia; el bueno es `reinstalar.sh`.
- Autorizar el Gen en el servidor: `cvpn-gen autorizar <clave>` · `cvpn-gen lista` · `cvpn-gen quitar <n>`.

Lleva el saldo de tiempo en el servidor, no en el teléfono. La recompensa de un
anuncio solo suma tiempo cuando la **confirma Google** (callback server-side de
AdMob, verificado con firma). Funciona en **dos VPS** que se sincronizan, por si
una falla.

## Qué hace
- `POST /saldo`  `{ "device_id": "..." }` → `{ "saldo_ms": 1234 }`
- `POST /consumir`  `{ "device_id":"...", "ms": 60000 }` → saldo tras descontar
- `GET  /ssv?...`  → lo llama **AdMob**; verifica la firma y suma la recompensa
- `GET  /salud`  → comprobación rápida
- `POST /sync`  → interno entre las dos VPS (protegido por `SYNC_SECRET`)

Identidad **por dispositivo** (`device_id`): sin login. Nuevo dispositivo = 20 min
de regalo. Recompensa = 2 h. Tope = 48 h. (Se cambian con variables de entorno.)

## Instalar en las DOS VPS
1. Sube esta carpeta (`server.js`, `package.json`, `instalar.sh`) a cada VPS.
2. Edita `instalar.sh` en cada una:
   - `PEER_URL`: en la VPS 1 apunta a la VPS 2, y al revés.
   - `SYNC_SECRET`: **el mismo** texto largo en las dos.
3. En cada VPS: `sudo bash instalar.sh`
4. Comprueba: `curl http://localhost:48817/salud`

El servicio arranca solo al reiniciar el VPS (systemd) y se reinicia si se cae.

## Alta disponibilidad
Cada VPS guarda, por dispositivo, dos contadores que **solo suben** (tiempo ganado
y gastado) y los ids de recompensa aplicados. Sincronizar es tomar el mayor de cada
contador y la unión de ids: nunca se pierde tiempo ni se duplica una recompensa,
aunque una VPS esté caída un rato y vuelva.

## AdMob: verificación server-side (paso clave)
En la consola de AdMob → tu bloque **recompensado** → *Server-side verification* →
pon la URL del callback. Úsala con un dominio con **failover de DNS** a las dos VPS,
o apúntala a una (si esa cae, AdMob reintenta un tiempo). La app manda el
`device_id` en `custom_data`, y este servidor solo suma si la firma de Google es
válida y el `transaction_id` no se había usado.

## Siguiente (lo hago en la app)
Cuando tengas las dos VPS corriendo, dime sus IPs/dominios y:
- la app pedirá el saldo a la VPS 1 y, si no responde, a la VPS 2;
- el recompensado dejará de sumar en el teléfono (lo hará el servidor);
- `TimeManager` local pasa a ser solo copia para mostrar el contador.
