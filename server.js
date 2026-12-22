'use strict';
/*
 * Servidor de saldo de tiempo de ConnectionVPN.
 *
 * Identidad por dispositivo (device_id). El tiempo NO lo decide el telefono: lo
 * decide este servidor. La recompensa de un anuncio solo suma tiempo cuando la
 * CONFIRMA Google (callback server-side de AdMob verificado con firma), nunca
 * porque la app lo diga.
 *
 * Alta disponibilidad con DOS VPS: cada dispositivo se guarda con dos contadores
 * que solo crecen -- ganado_ms (suma de recompensas verificadas) y gastado_ms
 * (suma de tiempo consumido) -- mas el conjunto de ids de recompensa ya aplicados.
 * El saldo = clamp(BIENVENIDA + ganado - gastado). Como los dos contadores solo
 * suben, sincronizar dos servidores es tomar el MAYOR de cada uno y la union de
 * ids: converge solo, nunca pierde tiempo comprado ni duplica una recompensa.
 *
 * Sin framework ni base de datos: http nativo + un store.json. Suficiente para el
 * volumen de una VPN; cuando crezca, se cambia el store por SQLite/Postgres.
 * ponytail: store en un JSON con un lock de proceso y escritura completa cada vez
 * (O(n) por guardado); upgrade a SQLite cuando haya muchos miles de dispositivos.
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---- Configuracion por variables de entorno -------------------------------
const PORT = parseInt(process.env.PORT || '48817', 10);
const STORE_FILE = process.env.STORE_FILE || path.join(__dirname, 'store.json');
const PEER_URL = (process.env.PEER_URL || '').replace(/\/+$/, ''); // la OTRA VPS
const SYNC_SECRET = process.env.SYNC_SECRET || '';                 // comun a las 2 VPS
const SYNC_EVERY_MS = parseInt(process.env.SYNC_EVERY_MS || '30000', 10);

const WELCOME_MS = parseInt(process.env.WELCOME_MS || String(20 * 60 * 1000), 10);
const REWARD_MS = parseInt(process.env.REWARD_MS || String(120 * 60 * 1000), 10);
const MAX_MS = parseInt(process.env.MAX_MS || String(48 * 60 * 60 * 1000), 10);

const ADMOB_KEYS_URL = 'https://www.gstatic.com/admob/reward/verifier-keys.json';

// ---- JSON de servidores (/config) -------------------------------------------
// APP_KEY: clave HMAC (hex) que la app deriva de ConfigKey; sin ella /config no
// entrega nada (fail-closed). CONFIG_FILE: { ver, data } con el JSON cifrado
// tal cual lo genera el Gen. BLOQUEOS_FILE: dispositivos bloqueados.
let APP_KEY = Buffer.from(process.env.APP_KEY || '', 'hex');
const CONFIG_FILE = process.env.CONFIG_FILE || path.join(path.dirname(STORE_FILE), 'config.json');
const BLOQUEOS_FILE = process.env.BLOQUEOS_FILE || path.join(path.dirname(STORE_FILE), 'bloqueos.json');
const VENTANA_MS = 5 * 60 * 1000;   // margen de reloj aceptado (+-5 min)
// Límites (ver README de la conversación): un uso normal hace <= 12 peticiones/hora.
const LIM_DISP_HORA = parseInt(process.env.LIM_DISP_HORA || '30', 10);
const LIM_DISP_DIA = parseInt(process.env.LIM_DISP_DIA || '300', 10);
const LIM_IP_HORA = parseInt(process.env.LIM_IP_HORA || '1000', 10);  // IP compartida (CGNAT / VPN)
// El tiempo se reporta cada 60 s mientras el túnel está conectado (+ arranque y onResume):
// un uso normal hace <= ~70 peticiones/hora, así que el límite va holgado por encima.
const LIM_TIEMPO_HORA = parseInt(process.env.LIM_TIEMPO_HORA || '240', 10);
const LIM_FIRMA_MALA = 20;                       // firmas malas por IP en 10 min -> IP fuera 1 h

// Claves públicas del Gen (base64 SPKI, separadas por comas): sólo un JSON firmado por
// el Keystore de ese móvil se acepta en /upload. Sin claves, /upload no acepta nada.
let PUBLISH_KEYS = (process.env.PUBLISH_KEYS || '').split(',').map((s) => s.trim()).filter(Boolean)
  .map((b64) => { try { return crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' }); } catch (e) { return null; } })
  .filter(Boolean);
// Alfabeto del cifrado AESPRO del Gen: si el contenido tiene otra cosa, NO es el JSON cifrado.
const ALFABETO_CIFRADO = /^[@#$_&\-+()\/*"!:;?]+$/;

let config = { ver: 0, data: '' };
try { config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')); } catch (e) {}
// id -> { hasta: ms (0 = para siempre, -1 = desbloqueado), motivo, ts }
let bloqueos = {};
try { bloqueos = JSON.parse(fs.readFileSync(BLOQUEOS_FILE, 'utf8')); } catch (e) {}

// ---- Clave del JSON: NO va en el APK -------------------------------------------
// La genera/elige el Gen y la sube firmada junto con el JSON (/upload). El servidor
// sólo la entrega a una app que demuestra con Key Attestation (certificado del chip
// firmado por Google) que es la app original en un móvil real sin modificar, y la
// entrega cifrada con la clave de ESE chip. clave.json y registros.json no se
// sincronizan con la otra VPS (sólo la principal atiende /registro).
const CLAVE_FILE = process.env.CLAVE_FILE || path.join(path.dirname(STORE_FILE), 'clave.json');
const REGISTROS_FILE = process.env.REGISTROS_FILE || path.join(path.dirname(STORE_FILE), 'registros.json');
const APP_PAQUETE = process.env.APP_PAQUETE || 'com.connection.vpn';
// SHA-256 del certificado de firma de la app (añadir aquí el de Google Play cuando se publique).
const APP_FIRMAS = (process.env.APP_FIRMAS || '7fd73ed6fd54a5eeaa98bb9c9302dc294d20a40e6d8b25e5f9dd18cf1e4e9286')
  .toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
// Bootloader bloqueado y arranque verificado (EXIGIR_ARRANQUE=0 lo desactiva).
const EXIGIR_ARRANQUE = process.env.EXIGIR_ARRANQUE !== '0';
// Raíces de Key Attestation de Google (SPKI), sacadas de android.googleapis.com/attestation/root:
// la RSA (la misma clave en todas sus versiones) y la ECDSA "Key Attestation CA1".
const RAICES = new Set([
  'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdSSxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggjnar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGqC4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQoVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+OJtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/EgsTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRiigHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+MRPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9EaDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5UmAGMCAwEAAQ==',
  'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEI9ojcU7fPlsFCjxy6IRqzgeOoK0b+YsV9FPQywiyw8EQRTkJ9u3qwfnI4DGoSLlBqClTXJfgfCcZvs60FikNMHnu4fkRzObfgDkU2KNXezT9/RQ+XvNslxPHrHCowhGr',
]);
let clave = { k: '', v: 0 };          // k = clave del JSON, v = versión (cambia al rotarla)
try { clave = JSON.parse(fs.readFileSync(CLAVE_FILE, 'utf8')); } catch (e) {}
let registros = {};                    // id -> { t: token HMAC del dispositivo (hex), ts }
try { registros = JSON.parse(fs.readFileSync(REGISTROS_FILE, 'utf8')); } catch (e) {}
const retos = new Map();               // reto (hex) -> caduca
let revocados = null;                  // Set de números de serie revocados por Google (null = sin lista aún)

// modo 0o600 para los archivos con secretos (clave y tokens).
function guardarAtomico(file, obj, modo) {
  try { fs.writeFileSync(file + '.tmp', JSON.stringify(obj), modo ? { mode: modo } : undefined); fs.renameSync(file + '.tmp', file); }
  catch (e) { console.error('No se pudo guardar', file, e.message); }
}

function bloqueado(id, ahora) {
  const b = bloqueos[id];
  return !!b && b.hasta !== -1 && (b.hasta === 0 || b.hasta > ahora);
}

// Contadores en memoria (se pierden al reiniciar, a propósito: son temporales).
// ponytail: mapas en memoria de un solo proceso; con varias instancias haría falta Redis.
const cont = new Map();      // clave -> { n, hasta }
function contar(clave, periodoMs, ahora) {
  let c = cont.get(clave);
  if (!c || c.hasta <= ahora) { c = { n: 0, hasta: ahora + periodoMs }; cont.set(clave, c); }
  return ++c.n;
}
const nonces = new Map();    // nonce -> caduca
const ipsFuera = new Map();  // ip -> hasta
const visto = {};            // id -> { ultima, peticiones, firmasMalas, ips:Set } (para /admin)
function anotar(id, campo, ip) {
  const v = visto[id] || (visto[id] = { ultima: 0, peticiones: 0, firmasMalas: 0, ips: new Set() });
  v[campo]++; v.ultima = Date.now(); if (ip && v.ips.size < 200) v.ips.add(ip);
}
setInterval(() => {
  const ahora = Date.now();
  for (const [k, c] of cont) if (c.hasta <= ahora) cont.delete(k);
  for (const [k, t] of nonces) if (t <= ahora) nonces.delete(k);
  for (const [k, t] of ipsFuera) if (t <= ahora) ipsFuera.delete(k);
  for (const [k, t] of retos) if (t <= ahora) retos.delete(k);
}, 10 * 60 * 1000).unref();

function firmaEsperada(accion, id, ts, nonce, k = APP_KEY) {
  return crypto.createHmac('sha256', k).update(accion + '\n' + id + '\n' + ts + '\n' + nonce).digest();
}

// ---- Key Attestation (lectura DER mínima, sin dependencias) --------------------
function tlv(b, p) {
  const t0 = b[p++];
  let num = t0 & 0x1f;
  if (num === 0x1f) { num = 0; let c; do { c = b[p++]; num = num * 128 + (c & 0x7f); } while (c & 0x80); }
  let len = b[p++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p++]; }
  return { cls: t0 >> 6, num, start: p, end: p + len };
}
function hijos(b, t) {
  const out = [];
  for (let p = t.start; p < t.end;) { const h = tlv(b, p); out.push(h); p = h.end; }
  return out;
}
function entero(b, t) { let v = 0; for (let i = t.start; i < t.end; i++) v = v * 256 + b[i]; return v; }
// Campo [num] EXPLICIT de una AuthorizationList: devuelve su valor interior.
function campo(b, lista, num) {
  const t = hijos(b, lista).find((h) => h.cls === 2 && h.num === num);
  return t ? hijos(b, t)[0] : null;
}
// Extensión KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17) del certificado de la clave.
const OID_ATESTACION = Buffer.from('060a2b06010401d679020111', 'hex');
function leerAtestacion(der) {
  try {
    const i = der.indexOf(OID_ATESTACION);
    if (i < 0) return null;
    let t = tlv(der, i + OID_ATESTACION.length);
    if (t.cls === 0 && t.num === 1) t = tlv(der, t.end);          // BOOLEAN "critical"
    const c = hijos(der, tlv(der, t.start));                       // KeyDescription
    const sw = c[6], hw = c[7];
    const a = { nivel: entero(der, c[1]), reto: der.subarray(c[4].start, c[4].end), paquetes: [], firmas: [] };
    const app = campo(der, sw, 709) || campo(der, hw, 709);        // attestationApplicationId
    if (app) {
      const [pk, dg] = hijos(der, tlv(der, app.start));
      a.paquetes = hijos(der, pk).map((p) => { const n = hijos(der, p)[0]; return der.subarray(n.start, n.end).toString('utf8'); });
      a.firmas = hijos(der, dg).map((d) => der.subarray(d.start, d.end).toString('hex'));
    }
    const rot = campo(der, hw, 704);                               // rootOfTrust
    if (rot) { const r = hijos(der, rot); a.bloqueado = der[r[1].start] !== 0; a.arranque = entero(der, r[2]); }
    return a;
  } catch (e) { return null; }
}
/** Comprueba la cadena del chip. Devuelve { ok, pub } o { motivo }. */
function verificarCadena(cadena, reto) {
  if (!crypto.X509Certificate) return { motivo: 'Node sin X509 (actualiza Node)' };
  if (!Array.isArray(cadena) || cadena.length < 2 || cadena.length > 10) return { motivo: 'cadena' };
  let certs;
  try {
    certs = cadena.map((c) => new crypto.X509Certificate(Buffer.from(String(c), 'base64')));
    for (let i = 0; i < certs.length - 1; i++) {
      if (!certs[i].checkIssued(certs[i + 1]) || !certs[i].verify(certs[i + 1].publicKey)) return { motivo: 'firma de la cadena' };
    }
    const raiz = certs[certs.length - 1].publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    if (!RAICES.has(raiz)) return { motivo: 'la raíz no es de Google' };
  } catch (e) { return { motivo: 'cadena ilegible' }; }
  if (revocados && certs.some((c) => revocados.has(c.serialNumber.toLowerCase().replace(/^0+/, '')))) return { motivo: 'certificado revocado' };
  const a = leerAtestacion(certs[0].raw);
  if (!a) return { motivo: 'sin atestación' };
  if (a.nivel < 1) return { motivo: 'atestación por software (sin chip)' };
  if (!a.reto.equals(Buffer.from(reto, 'hex'))) return { motivo: 'reto distinto' };
  if (!a.paquetes.includes(APP_PAQUETE) || !a.firmas.some((f) => APP_FIRMAS.includes(f))) return { motivo: 'no es la app original' };
  if (EXIGIR_ARRANQUE && !(a.bloqueado && a.arranque === 0)) return { motivo: 'bootloader abierto o arranque no verificado' };
  if (certs[0].publicKey.asymmetricKeyType !== 'rsa') return { motivo: 'la clave no es RSA' };
  return { ok: true, pub: certs[0].publicKey };
}
// ponytail: si Google no responde, se sigue con la última lista (o sin lista al arrancar).
function cargarRevocados() {
  https.get('https://android.googleapis.com/attestation/status', (r) => {
    let d = ''; r.on('data', (c) => { d += c; });
    r.on('end', () => { try { revocados = new Set(Object.keys(JSON.parse(d).entries || {})); } catch (e) {} });
  }).on('error', () => {});
}

function decidirReto(ip, ahora) {
  if (contar('reto:' + ip, 3600 * 1000, ahora) > 60) return [429, { error: 'espera' }];
  const reto = crypto.randomBytes(32).toString('hex');
  retos.set(reto, ahora + VENTANA_MS);
  return [200, { reto }];
}

/** b = { id, reto, cadena:[base64 DER] }. Devuelve la clave y un token, cifrados para ese chip. */
function decidirRegistro(b, ip, ahora) {
  if ((ipsFuera.get(ip) || 0) > ahora) return [429, { error: 'espera' }];
  if (!clave.k) return [503, { error: 'sin clave' }];
  if (!b || !idValido(b.id) || typeof b.reto !== 'string') return [400, { error: 'peticion' }];
  if (contar('reg:' + ip, 3600 * 1000, ahora) > 30) return [429, { error: 'espera' }];
  const caduca = retos.get(b.reto);
  if (!caduca || caduca < ahora) return [401, { error: 'reto' }];
  retos.delete(b.reto);                                   // un reto sólo sirve una vez
  if (bloqueado(b.id, ahora)) return [403, { error: 'bloqueado' }];
  const v = verificarCadena(b.cadena, b.reto);
  if (!v.ok) {
    anotar(b.id, 'firmasMalas', ip);
    console.log('Registro rechazado', b.id, ip, v.motivo);
    return [401, { error: 'atestacion' }];
  }
  // ponytail: quien registre el id de otro con un móvil válido le cambia el token (el otro
  // se vuelve a registrar solo); para evitarlo, el id tendría que salir del propio chip.
  const t = crypto.randomBytes(32).toString('hex');
  registros[b.id] = { t, ts: ahora };
  guardarAtomico(REGISTROS_FILE, registros, 0o600);
  const sobre = crypto.publicEncrypt({ key: v.pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' },
    Buffer.from(JSON.stringify({ p: clave.k, t, v: clave.v }), 'utf8'));
  return [200, { sobre: sobre.toString('base64') }];
}

/**
 * Autenticación compartida de las peticiones firmadas por el dispositivo (/config,
 * /consumir, /saldo). Comprueba formato, reloj, firma HMAC con el token de Key
 * Attestation (o APP_KEY mientras queden apps viejas), repetición de nonce, bloqueo
 * y límites por id/IP. Devuelve { ok:true, id } o { code, cuerpo } con el rechazo.
 *
 * La "accion" entra en la firma, así una firma de /config no sirve para /consumir
 * ni al revés. limHora es el tope de peticiones/hora por dispositivo para esa acción.
 * limIp es el tope por IP (0 = sin tope): se deja en 0 para el tiempo, porque miles de
 * usuarios móviles comparten una misma IP de operador (CGNAT) y ahí el tope por IP
 * castigaría a usuarios legítimos; la firma por dispositivo y limHora ya los protegen.
 */
function autenticar(accion, h, ip, ahora, limHora, limIp) {
  if ((ipsFuera.get(ip) || 0) > ahora) return { code: 429, cuerpo: { error: 'espera' } };
  const id = h['x-id'], ts = parseInt(h['x-ts'], 10), nonce = h['x-nonce'] || '', sig = h['x-sig'] || '';
  if (!idValido(id) || !/^[0-9a-f]{16,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) {
    return { code: 400, cuerpo: { error: 'peticion' } };
  }
  // Reloj del móvil mal: se devuelve la hora del servidor para que la app corrija y reintente.
  if (!(Math.abs(ahora - ts) <= VENTANA_MS)) return { code: 401, cuerpo: { error: 'hora', now: ahora } };
  // Firma con el token que recibió el dispositivo al registrarse (Key Attestation).
  // APP_KEY es la firma vieja (clave dentro del APK): sólo mientras quede alguna app antigua.
  const reg = registros[id];
  const k = reg ? Buffer.from(reg.t, 'hex') : APP_KEY;
  if (!k.length) return { code: 401, cuerpo: { error: 'registro', now: ahora } };
  if (!crypto.timingSafeEqual(firmaEsperada(accion, id, ts, nonce, k), Buffer.from(sig, 'hex'))) {
    anotar(id, 'firmasMalas', ip);
    if (contar('fm:' + ip, 10 * 60 * 1000, ahora) > LIM_FIRMA_MALA) ipsFuera.set(ip, ahora + 3600 * 1000);
    // Sin registro, la app debe registrarse (p. ej. VPS reinstalada o token perdido).
    return { code: 401, cuerpo: { error: reg ? 'firma' : 'registro', now: ahora } };
  }
  if (nonces.has(nonce)) return { code: 401, cuerpo: { error: 'repetida', now: ahora } };
  nonces.set(nonce, ahora + 2 * VENTANA_MS);
  if (bloqueado(id, ahora)) return { code: 403, cuerpo: { error: 'bloqueado' } };
  if (contar('h:' + accion + ':' + id, 3600 * 1000, ahora) > limHora
      || (limIp > 0 && contar('ip:' + ip, 3600 * 1000, ahora) > limIp)) {
    return { code: 429, cuerpo: { error: 'espera' } };
  }
  return { ok: true, id };
}

/**
 * Decide qué responder a una petición de /config. Devuelve [codigo, cuerpo].
 * Separado del servidor HTTP para poder probarlo en --selftest.
 */
function decidirConfig(h, ip, ahora) {
  if (!config.data) return [503, { error: 'sin config' }];
  const a = autenticar('config', h, ip, ahora, LIM_DISP_HORA, LIM_IP_HORA);
  if (!a.ok) return [a.code, a.cuerpo];
  // Límite diario propio de /config (el horario y el de IP ya los miró autenticar).
  if (contar('d:' + a.id, 24 * 3600 * 1000, ahora) > LIM_DISP_DIA) return [429, { error: 'espera' }];
  anotar(a.id, 'peticiones', ip);
  return [200, config.data];
}

/**
 * Publicación desde el Gen. b = { data, ts, sig, clave? } con sig = ECDSA-SHA256 (DER, base64)
 * de "upload\n" + ts + "\n" + sha256hex(data) [+ "\n" + sha256hex(clave)]. La clave del JSON
 * viaja con el JSON cifrado con ella, así nunca quedan desparejados. Devuelve [codigo, cuerpo].
 */
function decidirUpload(b, ip, ahora) {
  if ((ipsFuera.get(ip) || 0) > ahora) return [429, { error: 'espera' }];
  if (!PUBLISH_KEYS.length) return [503, { error: 'sin claves de publicacion' }];
  if (!b || typeof b.data !== 'string' || typeof b.sig !== 'string') return [400, { error: 'peticion' }];
  const conClave = typeof b.clave === 'string';
  if (conClave && !/^[\x21-\x7e]{8,64}$/.test(b.clave)) return [400, { error: 'clave: 8 a 64 caracteres sin espacios' }];
  const ts = parseInt(b.ts, 10);
  if (!(Math.abs(ahora - ts) <= VENTANA_MS)) return [401, { error: 'hora', now: ahora }];
  const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  const hash = sha(b.data);
  const msg = Buffer.from('upload\n' + ts + '\n' + hash + (conClave ? '\n' + sha(b.clave) : ''), 'utf8');
  let sig;
  try { sig = Buffer.from(b.sig, 'base64'); } catch (e) { return [400, { error: 'peticion' }]; }
  const ok = PUBLISH_KEYS.some((k) => { try { return crypto.verify('sha256', msg, k, sig); } catch (e) { return false; } });
  if (!ok) {
    if (contar('fm:' + ip, 10 * 60 * 1000, ahora) > LIM_FIRMA_MALA) ipsFuera.set(ip, ahora + 3600 * 1000);
    return [401, { error: 'firma' }];
  }
  // Repetir una publicación vieja (capturada) no puede volver a una versión anterior.
  if (ts <= (config.pub_ts || 0)) return [409, { error: 'repetida' }];
  const data = b.data.trim();
  if (data.length < 100 || data.length % 2 !== 0 || !ALFABETO_CIFRADO.test(data)) {
    return [422, { error: 'no parece el JSON cifrado del Gen' }];
  }
  if (config.data) guardarAtomico(CONFIG_FILE.replace(/\.json$/, '') + '.prev.json', config);
  config = { ver: ahora, data, pub_ts: ts };
  guardarAtomico(CONFIG_FILE, config);
  // Clave nueva: las apps ven otra versión (X-Kv) y se vuelven a registrar para recibirla.
  if (conClave && b.clave !== clave.k) { clave = { k: b.clave, v: ahora }; guardarAtomico(CLAVE_FILE, clave, 0o600); }
  return [200, { ok: true, ver: config.ver, bytes: data.length, clave_v: clave.v }];
}

// ---- Almacen (device_id -> registro) --------------------------------------
let store = {};
try { store = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8')); } catch (e) { store = {}; }
let saveTimer = null;
function saveSoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      const tmp = STORE_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(store));
      fs.renameSync(tmp, STORE_FILE); // escritura atomica: nunca un JSON a medias
    } catch (e) { console.error('No se pudo guardar el store:', e.message); }
  }, 500);
}

function registro(id) {
  if (!store[id]) store[id] = { ganado: 0, gastado: 0, recompensas: {}, ts: Date.now() };
  return store[id];
}
function clamp(ms) { return ms < 0 ? 0 : (ms > MAX_MS ? MAX_MS : ms); }
function saldoDe(r) { return clamp(WELCOME_MS + r.ganado - r.gastado); }

// Sesiones de conexión en curso (device_id -> lastTick en ms, RELOJ DEL SERVIDOR).
// Transitorio a propósito: NO se guarda en disco ni se sincroniza entre VPS. Así el
// tiempo lo mide el servidor por su propio reloj (no el cliente): reportar "0 consumido"
// o no reportar deja de servir para conseguir tiempo infinito. Con afinidad de sesión en
// Cloudflare los latidos de un móvil caen siempre en la misma VPS; un failover solo cuesta
// ~un latido de margen (el otro nodo no tiene lastTick y el primer latido allí no cobra).
const sesiones = new Map();
const LATIDO_MS = 60 * 1000;        // cada cuánto late el cliente mientras está conectado
const GRACIA_MS = 3 * LATIDO_MS;    // tope cobrado por latido: ni regala tiempo ni cobra de más tras un hueco
// Cobra el tiempo transcurrido (reloj del servidor) desde el último latido, topado a la
// gracia. ponytail: un cliente modificado que late MUY despacio podría infrapagar hasta la
// gracia por latido; el blindaje fuerte (credenciales de conexión efímeras) es la Fase 2.
function cobrarSesion(r, id, ahora) {
  const last = sesiones.get(id);
  if (last != null) {
    const delta = Math.min(Math.max(0, ahora - last), GRACIA_MS);
    if (delta > 0) { r.gastado += delta; r.ts = ahora; }
  }
}

// device_id valido: solo letras/numeros/.-_ y longitud razonable (anti-basura).
function idValido(id) { return typeof id === 'string' && /^[A-Za-z0-9._-]{4,128}$/.test(id); }

// ---- Verificacion de la recompensa de AdMob (server-side) -----------------
let admobKeys = {};          // key_id -> pem
let admobKeysAt = 0;
function cargarKeysAdmob() {
  return new Promise((resolve) => {
    https.get(ADMOB_KEYS_URL, (res) => {
      let data = '';
      res.on('data', (c) => data += c);
      res.on('end', () => {
        try {
          const j = JSON.parse(data);
          const m = {};
          for (const k of j.keys) m[String(k.keyId)] = k.pem;
          admobKeys = m; admobKeysAt = Date.now();
        } catch (e) { console.error('Keys AdMob invalidas:', e.message); }
        resolve();
      });
    }).on('error', (e) => { console.error('No se pudieron bajar las keys AdMob:', e.message); resolve(); });
  });
}

// AdMob manda un GET cuyo contenido firmado es TODA la query hasta, sin incluir,
// "&signature=". La firma (ECDSA, DER) y el key_id son los dos ultimos parametros.
async function verificarSsv(rawQuery) {
  const i = rawQuery.indexOf('&signature=');
  if (i === -1) return false;
  const contenido = rawQuery.substring(0, i);
  const params = new URLSearchParams(rawQuery);
  const sigB64u = params.get('signature');
  const keyId = params.get('key_id');
  if (!sigB64u || !keyId) return false;
  if (!admobKeys[keyId] || Date.now() - admobKeysAt > 24 * 3600 * 1000) await cargarKeysAdmob();
  const pem = admobKeys[keyId];
  if (!pem) return false;
  try {
    const sig = Buffer.from(sigB64u.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    const datos = Buffer.from(contenido, 'utf8');
    // AdMob firma con ECDSA y manda la firma en formato "raw" (IEEE P1363); se
    // prueba también DER por robustez ante cambios.
    const tryVerify = (enc) => {
      try {
        return crypto.verify('sha256', datos, { key: pem, dsaEncoding: enc }, sig);
      } catch (e) { return false; }
    };
    return tryVerify('ieee-p1363') || tryVerify('der');
  } catch (e) { return false; }
}

// ---- Utilidades HTTP ------------------------------------------------------
function enviarJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
// max: las rutas públicas aceptan poco; /sync y /admin (con secreto) llevan el store y el JSON.
function leerCuerpo(req, max = 10000) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', (c) => { d += c; if (d.length > max) { req.destroy(); resolve(null); } });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch (e) { resolve(null); } });
    req.on('error', () => resolve(null));
  });
}

// ---- Rutas ----------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const ruta = u.pathname;

  // Callback de recompensa de AdMob. Lo llama Google, no la app.
  if (ruta === '/ssv' && req.method === 'GET') {
    const rawQuery = req.url.split('?')[1] || '';
    const ok = await verificarSsv(rawQuery);
    if (!ok) return enviarJson(res, 403, { error: 'firma invalida' });
    const id = u.searchParams.get('custom_data');       // lo pone la app
    const tx = u.searchParams.get('transaction_id') || '';
    // Sólo se acredita si viene un dispositivo válido y una recompensa nueva. El
    // boton "Verificar URL" de AdMob manda una prueba SIN custom_data: entonces no
    // se suma nada, pero igual se responde 200 para que la verificacion pase.
    if (idValido(id) && tx) {
      const r = registro(id);
      if (!r.recompensas[tx]) {                         // dedupe: una vez por recompensa
        r.recompensas[tx] = Date.now();
        r.ganado += REWARD_MS;
        r.ts = Date.now();
        saveSoon();
      }
    }
    return enviarJson(res, 200, { ok: true });          // AdMob solo mira el 200
  }

  // La app pide su saldo. Firmado con el token del dispositivo (igual que /config):
  // así nadie consulta ni toca el saldo de otro, y NO se crea entrada en el store para
  // un id desconocido (antes cualquiera podía inflar el fichero con ids al azar).
  if (ruta === '/saldo' && req.method === 'POST') {
    const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '?';
    const a = autenticar('saldo', req.headers, ip, Date.now(), LIM_TIEMPO_HORA, 0);
    if (!a.ok) return enviarJson(res, a.code, a.cuerpo);
    const r = store[a.id];                 // lectura pura: sin crear registro
    return enviarJson(res, 200, { saldo_ms: r ? saldoDe(r) : WELCOME_MS });
  }

  // La app informa del tiempo consumido (se acumula en "gastado"). Firmado con el
  // token del dispositivo: sólo el dueño puede gastar su propio tiempo (antes un
  // tercero podía poner a cero el saldo de cualquiera) y sólo un dispositivo
  // autenticado crea entrada en el store.
  if (ruta === '/consumir' && req.method === 'POST') {
    const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '?';
    const a = autenticar('consumir', req.headers, ip, Date.now(), LIM_TIEMPO_HORA, 0);
    if (!a.ok) return enviarJson(res, a.code, a.cuerpo);
    const b = await leerCuerpo(req);
    const ms = Math.max(0, Math.min(parseInt((b && b.ms) || 0, 10) || 0, MAX_MS));
    const r = registro(a.id);
    r.gastado += ms;
    r.ts = Date.now();
    saveSoon();
    return enviarJson(res, 200, { saldo_ms: saldoDe(r) });
  }

  // Sesión de conexión medida por el SERVIDOR (no por el cliente): /sesion/abrir al
  // conectar, /sesion/latir cada LATIDO_MS mientras conectado, /sesion/cerrar al
  // desconectar. El servidor descuenta por SU reloj, así reportar "0 consumido" o no
  // reportar ya no da tiempo infinito. Firmado con el token del dispositivo (acción
  // "sesion"); convive con /consumir para apps antiguas. Devuelve el saldo autoritativo.
  if ((ruta === '/sesion/abrir' || ruta === '/sesion/latir' || ruta === '/sesion/cerrar')
      && req.method === 'POST') {
    const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '?';
    const a = autenticar('sesion', req.headers, ip, Date.now(), LIM_TIEMPO_HORA, 0);
    if (!a.ok) return enviarJson(res, a.code, a.cuerpo);
    const ahora = Date.now();
    const r = registro(a.id);
    const latirOcerrar = (ruta !== '/sesion/abrir');
    if (latirOcerrar) cobrarSesion(r, a.id, ahora);   // cobra lo transcurrido desde el último latido
    const saldo = saldoDe(r);
    if (ruta === '/sesion/cerrar' || saldo <= 0) {
      sesiones.delete(a.id);                          // al cerrar o sin saldo: no hay sesión viva
    } else {
      sesiones.set(a.id, ahora);                      // abrir/latir: (re)arranca el reloj de sesión
    }
    if (latirOcerrar) saveSoon();                     // abrir no cambia el store
    return enviarJson(res, 200, { saldo_ms: saldo, cortar: saldo <= 0, intervalo_ms: LATIDO_MS });
  }

  // Sincronizacion entre las dos VPS (protegida por SYNC_SECRET).
  if (ruta === '/sync' && req.method === 'POST') {
    if (!SYNC_SECRET || u.searchParams.get('secret') !== SYNC_SECRET) {
      return enviarJson(res, 403, { error: 'no' });
    }
    const b = await leerCuerpo(req, 20 * 1024 * 1024);
    if (b) fusionarTodo(b);
    // El JSON (cientos de KB) sólo viaja si la otra VPS tiene una versión más vieja.
    // Los registros (tokens por dispositivo) se replican para que el failover a la VPS
    // de respaldo también pueda autenticar el tiempo; sólo la principal atiende /registro.
    // ponytail: se envían enteros en cada sync (igual que el store); con muchos miles de
    // usuarios conviene pasar a sync por diferencias / SQLite (upgrade ya anotado arriba).
    const resp = { store, bloqueos, registros, config_ver: config.ver };
    if (b && (b.config_ver || 0) < config.ver) resp.config = config;
    return enviarJson(res, 200, resp);
  }

  // Las rutas del JSON y del registro llegan SIEMPRE por Cloudflare -> Caddy -> 127.0.0.1.
  // Si alguien pega directo al puerto 48817 (saltándose Cloudflare), no vienen de localhost:
  // se rechazan. Así no se puede falsificar CF-Connecting-IP para esquivar límites ni baneos,
  // y el puerto abierto sólo expone las rutas del tiempo (como ya hacía el diseño original).
  const porCaddy = /^(::ffff:)?127\.0\.0\.1$|^::1$/.test(req.socket.remoteAddress || '');
  const RUTAS_JSON = { '/config': 1, '/reto': 1, '/registro': 1, '/upload': 1 };
  if (RUTAS_JSON[ruta]) {
    if (!porCaddy) return enviarJson(res, 404, { error: 'ruta' });   // como si no existiera
    const ip = req.headers['cf-connecting-ip'] || '?';               // fiable: viene de Caddy

    if (ruta === '/config' && req.method === 'GET') {
      const [code, cuerpo] = decidirConfig(req.headers, ip, Date.now());
      if (code !== 200) return enviarJson(res, code, cuerpo);
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Ver': String(config.ver), 'X-Kv': String(clave.v), 'Content-Length': Buffer.byteLength(cuerpo) });
      return res.end(cuerpo);
    }
    // Key Attestation: reto de un solo uso y registro del dispositivo (devuelve la clave).
    if (ruta === '/reto' && req.method === 'GET') {
      return enviarJson(res, ...decidirReto(ip, Date.now()));
    }
    if (ruta === '/registro' && req.method === 'POST') {
      return enviarJson(res, ...decidirRegistro(await leerCuerpo(req, 30000), ip, Date.now()));
    }
    // Publicación del JSON desde el Gen (firmada con su clave del Keystore).
    if (ruta === '/upload' && req.method === 'POST') {
      const [code, cuerpo] = decidirUpload(await leerCuerpo(req, 20 * 1024 * 1024), ip, Date.now());
      if (code === 200) console.log('JSON publicado desde el Gen:', cuerpo.bytes, 'bytes, ver', cuerpo.ver);
      return enviarJson(res, code, cuerpo);
    }
  }

  // Administración: SOLO desde el propio VPS (curl a 127.0.0.1, sin pasar por Caddy).
  if (ruta === '/admin' && req.method === 'POST') {
    const local = /^(::ffff:)?127\.0\.0\.1$|^::1$/.test(req.socket.remoteAddress || '');
    if (!local || req.headers['x-forwarded-for'] || !SYNC_SECRET || u.searchParams.get('secret') !== SYNC_SECRET) {
      return enviarJson(res, 403, { error: 'no' });
    }
    const b = await leerCuerpo(req, 20 * 1024 * 1024);
    const ahora = Date.now();
    if (b && b.accion === 'bloquear' && idValido(b.id)) {
      const horas = parseFloat(b.horas || 0);
      bloqueos[b.id] = { hasta: horas > 0 ? ahora + horas * 3600 * 1000 : 0, motivo: String(b.motivo || '').slice(0, 200), ts: ahora };
      guardarAtomico(BLOQUEOS_FILE, bloqueos);
      return enviarJson(res, 200, { ok: true, bloqueo: bloqueos[b.id] });
    }
    if (b && b.accion === 'desbloquear' && idValido(b.id)) {
      bloqueos[b.id] = { hasta: -1, motivo: 'desbloqueado', ts: ahora };
      guardarAtomico(BLOQUEOS_FILE, bloqueos);
      return enviarJson(res, 200, { ok: true });
    }
    if (b && b.accion === 'publicar' && typeof b.data === 'string' && b.data.length > 0) {
      config = { ver: ahora, data: b.data };
      guardarAtomico(CONFIG_FILE, config);
      return enviarJson(res, 200, { ok: true, ver: config.ver });
    }
    // Por defecto: lista de dispositivos vistos (para decidir a quién bloquear).
    const lista = Object.keys(visto).map((id) => ({ id, ...visto[id], ips: visto[id].ips.size,
      bloqueado: bloqueado(id, ahora) })).sort((a, z) => z.firmasMalas - a.firmasMalas || z.peticiones - a.peticiones);
    return enviarJson(res, 200, { config_ver: config.ver, dispositivos: lista.slice(0, 200), bloqueos });
  }

  if (ruta === '/salud') return enviarJson(res, 200, { ok: true, dispositivos: Object.keys(store).length });
  enviarJson(res, 404, { error: 'ruta' });
});

// Fusion de dos almacenes: contadores monotonos -> MAYOR; recompensas -> union.
function fusionar(otro) {
  for (const id in otro) {
    const a = registro(id), b = otro[id];
    a.ganado = Math.max(a.ganado, b.ganado || 0);
    a.gastado = Math.max(a.gastado, b.gastado || 0);
    if (b.recompensas) for (const tx in b.recompensas) if (!a.recompensas[tx]) a.recompensas[tx] = b.recompensas[tx];
  }
  saveSoon();
}

// Fusión completa con la otra VPS: tiempo (arriba), JSON (gana la versión más nueva)
// y bloqueos (gana el cambio más reciente, así un desbloqueo también se propaga).
function fusionarTodo(b) {
  if (b.store) fusionar(b.store);
  if (b.config && typeof b.config.data === 'string' && (b.config.ver || 0) > config.ver) {
    config = { ver: b.config.ver, data: b.config.data, pub_ts: b.config.pub_ts || 0 };
    guardarAtomico(CONFIG_FILE, config);
  }
  if (b.bloqueos) {
    let cambio = false;
    for (const id in b.bloqueos) {
      const o = b.bloqueos[id];
      if (o && idValido(id) && (!bloqueos[id] || (o.ts || 0) > (bloqueos[id].ts || 0))) { bloqueos[id] = o; cambio = true; }
    }
    if (cambio) guardarAtomico(BLOQUEOS_FILE, bloqueos);
  }
  if (b.registros) {
    let cambio = false;
    for (const id in b.registros) {
      const o = b.registros[id];
      if (o && idValido(id) && o.t && (!registros[id] || (o.ts || 0) > (registros[id].ts || 0))) { registros[id] = o; cambio = true; }
    }
    if (cambio) guardarAtomico(REGISTROS_FILE, registros, 0o600);
  }
}

// Cada SYNC_EVERY_MS: manda nuestro store a la otra VPS y fusiona el suyo.
function sincronizarConPeer() {
  if (!PEER_URL || !SYNC_SECRET) return;
  try {
    const url = new URL(PEER_URL + '/sync?secret=' + encodeURIComponent(SYNC_SECRET));
    // Sólo la versión: si la otra VPS tiene un JSON más nuevo nos lo devuelve, y si el
    // nuestro es más nuevo, ella lo pide en su propio ciclo.
    const body = JSON.stringify({ store, bloqueos, registros, config_ver: config.ver });
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, { method: 'POST', timeout: 8000,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, (res) => {
      let d = ''; res.on('data', (c) => d += c);
      res.on('end', () => { try { fusionarTodo(JSON.parse(d)); } catch (e) {} });
    });
    req.on('error', () => {}); req.on('timeout', () => req.destroy());
    req.write(body); req.end();
  } catch (e) {}
}

// ---- Autocomprobacion (node server.js --selftest) -------------------------
if (process.argv.includes('--selftest')) {
  // La fusion por maximo debe converger sin perder ni duplicar.
  store = {};
  const A = { d: { ganado: REWARD_MS, gastado: 1000, recompensas: { t1: 1 } } };
  const B = { d: { ganado: 0, gastado: 5000, recompensas: { t1: 1, t2: 2 } } };
  fusionar(A); fusionar(B);
  const r = store.d;
  const okGanado = r.ganado === REWARD_MS;      // max(REWARD,0)
  const okGastado = r.gastado === 5000;         // max(1000,5000)
  const okDedupe = Object.keys(r.recompensas).length === 2; // t1 no se duplica
  const okSaldo = saldoDe(r) === clamp(WELCOME_MS + REWARD_MS - 5000);
  // /config: firma, reloj, repetición, bloqueo y límite.
  APP_KEY = Buffer.alloc(32, 7); config = { ver: 1, data: 'CIFRADO' }; bloqueos = {};
  const T = 1_800_000_000_000, ID = 'abcd1234';
  let n = 0;
  const pide = (o = {}) => {
    const ts = o.ts || T, nonce = o.nonce || (n++).toString(16).padStart(16, '0'), id = o.id || ID;
    const sig = o.sig || firmaEsperada('config', id, ts, nonce).toString('hex');
    return decidirConfig({ 'x-id': id, 'x-ts': String(ts), 'x-nonce': nonce, 'x-sig': sig }, o.ip || '1.1.1.1', T)[0];
  };
  const c = {
    ok: pide() === 200,
    firmaMala: pide({ sig: '0'.repeat(64) }) === 401,
    relojMal: pide({ ts: T - 10 * 60 * 1000 }) === 401,
    repetida: (pide({ nonce: 'ffffffffffffffff' }), pide({ nonce: 'ffffffffffffffff' }) === 401),
  };
  let ultimo = 0;
  for (let i = 0; i < LIM_DISP_HORA; i++) ultimo = pide({ id: 'limite01' });
  c.dentroLimite = ultimo === 200;
  c.pasaLimite = pide({ id: 'limite01' }) === 429;
  bloqueos.bloq0001 = { hasta: 0, ts: 1 };
  c.bloqueado = pide({ id: 'bloq0001' }) === 403;
  bloqueos.bloq0001 = { hasta: -1, ts: 2 };
  c.desbloqueado = pide({ id: 'bloq0001' }) === 200;
  // /upload: firma ECDSA del Gen, repetición y contenido no cifrado.
  const par = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  PUBLISH_KEYS = [par.publicKey];
  const guardar = guardarAtomico;
  guardarAtomico = () => {};                       // el selftest no escribe archivos
  const sube = (data, ts, clave = par.privateKey) => {
    const h = crypto.createHash('sha256').update(data, 'utf8').digest('hex');
    const sig = crypto.sign('sha256', Buffer.from('upload\n' + ts + '\n' + h), clave).toString('base64');
    return decidirUpload({ data, ts, sig }, '2.2.2.2', T)[0];
  };
  const cifrado = '@#'.repeat(80);
  c.subeOk = sube(cifrado, T) === 200 && config.data === cifrado;
  c.subeRepetida = sube(cifrado, T) === 409;
  c.subeOtraClave = sube(cifrado, T + 1, crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey) === 401;
  c.subeEnClaro = sube('{"Servers":[' + ' '.repeat(200) + ']}', T + 2) === 422;
  // Publicar con clave nueva: la firma cubre también la clave.
  const subeClave = (k, ts, firmarCon = k) => {
    const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
    const sig = crypto.sign('sha256', Buffer.from('upload\n' + ts + '\n' + sha(cifrado) + '\n' + sha(firmarCon)), par.privateKey).toString('base64');
    return decidirUpload({ data: cifrado, ts, sig, clave: k }, '2.2.2.2', T)[0];
  };
  c.subeClaveCambiada = subeClave('otra-clave-123', T + 4, 'clave-falsa-99') === 401 && clave.k !== 'otra-clave-123';
  c.subeConClave = subeClave('clave-de-prueba', T + 5) === 200 && clave.k === 'clave-de-prueba' && clave.v === T;
  // Registro (la cadena real del chip se prueba con el móvil; aquí se simula) y firma con token.
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  verificarCadena = (cad) => (cad === 'buena' ? { ok: true, pub: rsa.publicKey } : { motivo: 'prueba' });
  const reto1 = decidirReto('3.3.3.3', T)[1].reto;
  const rg = decidirRegistro({ id: 'disp0001', reto: reto1, cadena: 'buena' }, '3.3.3.3', T);
  let sob = {};
  try {
    sob = JSON.parse(crypto.privateDecrypt({ key: rsa.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' },
      Buffer.from(rg[1].sobre, 'base64')).toString('utf8'));
  } catch (e) {}
  c.registroOk = rg[0] === 200 && sob.p === 'clave-de-prueba' && sob.v === T && /^[0-9a-f]{64}$/.test(sob.t || '');
  c.retoUnaVez = decidirRegistro({ id: 'disp0001', reto: reto1, cadena: 'buena' }, '3.3.3.3', T)[0] === 401;
  c.cadenaMala = decidirRegistro({ id: 'disp0002', reto: decidirReto('3.3.3.3', T)[1].reto, cadena: 'mala' }, '3.3.3.3', T)[0] === 401;
  const conToken = (id, k) => {
    const nonce = (n++).toString(16).padStart(16, '0');
    return decidirConfig({ 'x-id': id, 'x-ts': String(T), 'x-nonce': nonce, 'x-sig': firmaEsperada('config', id, T, nonce, k).toString('hex') }, '4.4.4.4', T);
  };
  c.configConToken = conToken('disp0001', Buffer.from(sob.t || '00', 'hex'))[0] === 200;
  c.registradoSinToken = conToken('disp0001', APP_KEY)[0] === 401;
  const appKeyVieja = APP_KEY; APP_KEY = Buffer.alloc(0);
  const r2 = conToken('nuevo001', Buffer.alloc(32, 1));
  c.pideRegistro = r2[0] === 401 && r2[1].error === 'registro';
  APP_KEY = appKeyVieja;
  // /consumir y /saldo: misma firma por dispositivo que /config.
  const tok = Buffer.from(sob.t || '00', 'hex');
  const hdr = (accion, id, k) => {
    const nn = (n++).toString(16).padStart(16, '0');
    return { 'x-id': id, 'x-ts': String(T), 'x-nonce': nn, 'x-sig': firmaEsperada(accion, id, T, nn, k).toString('hex') };
  };
  c.consumirOk = autenticar('consumir', hdr('consumir', 'disp0001', tok), '5.5.5.5', T, LIM_TIEMPO_HORA, 0).ok === true;
  c.consumirSinFirma = autenticar('consumir', { 'x-id': 'disp0001' }, '5.5.5.5', T, LIM_TIEMPO_HORA, 0).code === 400;
  // Una firma de /config NO vale para /consumir (la acción entra en la firma).
  c.accionNoReutilizable = autenticar('consumir', hdr('config', 'disp0001', tok), '5.5.5.5', T, LIM_TIEMPO_HORA, 0).code === 401;
  // Un id ajeno sin su token no puede gastar tiempo (antes era sabotaje libre).
  {
    const old = APP_KEY; APP_KEY = Buffer.alloc(0);
    const r = autenticar('consumir', hdr('consumir', 'ajeno001', Buffer.alloc(32, 9)), '5.5.5.5', T, LIM_TIEMPO_HORA, 0);
    APP_KEY = old;
    c.consumirAjenoFalla = r.code === 401 && r.cuerpo.error === 'registro';
  }
  // Los registros (tokens) se fusionan quedándose con el más reciente (failover).
  registros = {};
  fusionarTodo({ registros: { dispA001: { t: 'aa', ts: 5 }, dispB001: { t: 'bb', ts: 1 } } });
  registros.dispB001 = { t: 'local', ts: 10 };          // el local es más nuevo
  fusionarTodo({ registros: { dispB001: { t: 'bb', ts: 1 } } }); // el viejo no pisa
  c.regSync = registros.dispA001 && registros.dispA001.t === 'aa' && registros.dispB001.t === 'local';
  guardarAtomico = guardar;
  // Sesión medida por el servidor: cobra por SU reloj, con tope de gracia por latido.
  store = {}; sesiones.clear();
  const sr = registro('sesion01');
  sesiones.set('sesion01', T);
  cobrarSesion(sr, 'sesion01', T + 30_000); sesiones.set('sesion01', T + 30_000);   // latido normal de 30 s
  c.sesionCobra30 = sr.gastado === 30_000;
  cobrarSesion(sr, 'sesion01', T + 30_000 + 10 * 60_000);                           // hueco de 10 min -> tope gracia
  c.sesionTopeGracia = sr.gastado === 30_000 + GRACIA_MS;
  const sr2 = registro('sesion02');
  cobrarSesion(sr2, 'sesion02', T);                                                 // sin apertura previa: no cobra
  c.sesionSinApertura = sr2.gastado === 0;
  const todo = okGanado && okGastado && okDedupe && okSaldo && Object.values(c).every(Boolean);
  if (todo) { console.log('selftest OK'); process.exit(0); }
  console.error('selftest FALLO', { r, okGanado, okGastado, okDedupe, okSaldo, c }); process.exit(1);
}

cargarKeysAdmob();
cargarRevocados();
setInterval(cargarRevocados, 6 * 3600 * 1000).unref();
if (PEER_URL && SYNC_SECRET) setInterval(sincronizarConPeer, SYNC_EVERY_MS);
// APP_KEY es la clave que iba dentro del APK: cualquiera que la saque de un APK viejo
// se salta la atestación en /config y /consumir. Es sólo un puente para apps antiguas;
// en cuanto todos migren, vaciar APP_KEY en el entorno de las dos VPS la cierra.
if (APP_KEY.length) console.warn('AVISO: APP_KEY está puesta (compatibilidad con apps viejas). Vacíala cuando todos migren.');
server.listen(PORT, () => console.log('ConnectionVPN tiempo escuchando en :' + PORT + (PEER_URL ? ' (peer ' + PEER_URL + ')' : '')));
