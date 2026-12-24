'use strict';
/**
 * Copia de los saldos en el repositorio PRIVADO de GitHub (la lanza cvpn-copia.timer cada hora).
 *
 *   node copia-saldos.js subir           # cifra y sube saldos.enc, solo si algo cambió
 *   node copia-saldos.js bajar <carpeta> # descarga y descifra la última copia
 *
 * Entorno: GH_TOKEN_SALDOS (token solo de ese repositorio) y SYNC_SECRET (cifra la copia).
 * El JSON de servidores no va: vuelve al publicar desde el Gen. GitHub guarda las copias anteriores.
 * ponytail: un commit por copia con todo dentro; con decenas de MB convendría otro almacén.
 */
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const URL_COPIA = 'https://api.github.com/repos/Albertovpn/cvpn-saldos./contents/saldos.enc'; // el repo acaba en punto
const DATOS = process.env.DATOS || '/opt/connectionvpn-tiempo';
const ESTADO = process.env.ESTADO || '/var/lib/cvpn-copia/ultimo';
const PARTES = ['store', 'registros', 'bloqueos'];
const { GH_TOKEN_SALDOS: TOKEN, SYNC_SECRET: SECRETO } = process.env;

const llave = (sal) => crypto.scryptSync(SECRETO, sal, 32);
function cifrar(texto) {
  const sal = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', llave(sal), iv);
  const d = Buffer.concat([c.update(texto, 'utf8'), c.final()]);
  return Buffer.concat([sal, iv, c.getAuthTag(), d]);
}
function descifrar(b) {
  const d = crypto.createDecipheriv('aes-256-gcm', llave(b.subarray(0, 16)), b.subarray(16, 28));
  d.setAuthTag(b.subarray(28, 44));
  return Buffer.concat([d.update(b.subarray(44)), d.final()]).toString('utf8');
}
async function github(metodo, tipo, cuerpo) {
  const r = await fetch(URL_COPIA, { method: metodo, body: cuerpo && JSON.stringify(cuerpo), signal: AbortSignal.timeout(30000),
    headers: { Authorization: 'Bearer ' + TOKEN, Accept: `application/vnd.github${tipo}+json`, 'User-Agent': 'cvpn-copia' } });
  if (r.status === 404 && metodo === 'GET') return null;
  if (!r.ok) throw new Error(`GitHub respondió ${r.status}` + (r.status === 401 ? ' (¿token caducado?)' : ''));
  return r;
}

async function subir() {
  const datos = {};
  for (const p of PARTES) {
    const f = path.join(DATOS, p + '.json');
    datos[p] = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : {};
  }
  const n = Object.keys(datos.store).length;
  if (!n) return console.log('Sin saldos todavía: no se sube nada.');   // nunca pisar una copia buena con una vacía
  const texto = JSON.stringify(datos);
  const huella = crypto.createHash('sha256').update(SECRETO + texto).digest('hex');
  if (fs.existsSync(ESTADO) && fs.readFileSync(ESTADO, 'utf8') === huella) return console.log('Sin cambios.');
  const actual = await github('GET', '');
  await github('PUT', '', { message: `Copia de ${n} dispositivos`, content: cifrar(texto).toString('base64'),
    sha: actual ? (await actual.json()).sha : undefined });
  fs.mkdirSync(path.dirname(ESTADO), { recursive: true });
  fs.writeFileSync(ESTADO, huella);
  console.log(`Copia subida: ${n} dispositivos.`);
}

async function bajar(carpeta) {
  const r = await github('GET', '.raw');
  if (!r) throw new Error('no hay ninguna copia en GitHub (o el token no la ve)');
  const datos = JSON.parse(descifrar(Buffer.from(await r.arrayBuffer())));
  fs.mkdirSync(carpeta, { recursive: true, mode: 0o700 });
  for (const p of PARTES) fs.writeFileSync(path.join(carpeta, p + '.json'), JSON.stringify(datos[p]), { mode: 0o600 });
  console.log(`Copia descargada: ${Object.keys(datos.store).length} dispositivos.`);
}

const [accion, carpeta] = process.argv.slice(2);
if (!TOKEN || !SECRETO) { console.error('Faltan GH_TOKEN_SALDOS / SYNC_SECRET'); process.exit(1); }
(accion === 'subir' ? subir() : accion === 'bajar' && carpeta ? bajar(carpeta) : Promise.reject(new Error('Uso: subir | bajar <carpeta>')))
  .catch((e) => { console.error('Copia de saldos: ' + e.message); process.exit(1); });
