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

function guardarAtomico(file, obj) {
  try { fs.writeFileSync(file + '.tmp', JSON.stringify(obj)); fs.renameSync(file + '.tmp', file); }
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
}, 10 * 60 * 1000).unref();

function firmaEsperada(accion, id, ts, nonce) {
  return crypto.createHmac('sha256', APP_KEY).update(accion + '\n' + id + '\n' + ts + '\n' + nonce).digest();
}

/**
 * Decide qué responder a una petición de /config. Devuelve [codigo, cuerpo].
 * Separado del servidor HTTP para poder probarlo en --selftest.
 */
function decidirConfig(h, ip, ahora) {
  if ((ipsFuera.get(ip) || 0) > ahora) return [429, { error: 'espera' }];
  if (!APP_KEY.length || !config.data) return [503, { error: 'sin config' }];
  const id = h['x-id'], ts = parseInt(h['x-ts'], 10), nonce = h['x-nonce'] || '', sig = h['x-sig'] || '';
  if (!idValido(id) || !/^[0-9a-f]{16,64}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) {
    return [400, { error: 'peticion' }];
  }
  // Reloj del móvil mal: se devuelve la hora del servidor para que la app corrija y reintente.
  if (!(Math.abs(ahora - ts) <= VENTANA_MS)) return [401, { error: 'hora', now: ahora }];
  if (!crypto.timingSafeEqual(firmaEsperada('config', id, ts, nonce), Buffer.from(sig, 'hex'))) {
    anotar(id, 'firmasMalas', ip);
    if (contar('fm:' + ip, 10 * 60 * 1000, ahora) > LIM_FIRMA_MALA) ipsFuera.set(ip, ahora + 3600 * 1000);
    return [401, { error: 'firma', now: ahora }];
  }
  if (nonces.has(nonce)) return [401, { error: 'repetida', now: ahora }];
  nonces.set(nonce, ahora + 2 * VENTANA_MS);
  if (bloqueado(id, ahora)) return [403, { error: 'bloqueado' }];
  if (contar('h:' + id, 3600 * 1000, ahora) > LIM_DISP_HORA
      || contar('d:' + id, 24 * 3600 * 1000, ahora) > LIM_DISP_DIA
      || contar('ip:' + ip, 3600 * 1000, ahora) > LIM_IP_HORA) {
    return [429, { error: 'espera' }];
  }
  anotar(id, 'peticiones', ip);
  return [200, config.data];
}

/**
 * Publicación desde el Gen. b = { data, ts, sig } con sig = ECDSA-SHA256 (DER, base64)
 * de "upload\n" + ts + "\n" + sha256hex(data). Devuelve [codigo, cuerpo].
 */
function decidirUpload(b, ip, ahora) {
  if ((ipsFuera.get(ip) || 0) > ahora) return [429, { error: 'espera' }];
  if (!PUBLISH_KEYS.length) return [503, { error: 'sin claves de publicacion' }];
  if (!b || typeof b.data !== 'string' || typeof b.sig !== 'string') return [400, { error: 'peticion' }];
  const ts = parseInt(b.ts, 10);
  if (!(Math.abs(ahora - ts) <= VENTANA_MS)) return [401, { error: 'hora', now: ahora }];
  const hash = crypto.createHash('sha256').update(b.data, 'utf8').digest('hex');
  const msg = Buffer.from('upload\n' + ts + '\n' + hash, 'utf8');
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
  return [200, { ok: true, ver: config.ver, bytes: data.length }];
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

  // La app pide su saldo.
  if (ruta === '/saldo' && req.method === 'POST') {
    const b = await leerCuerpo(req);
    if (!b || !idValido(b.device_id)) return enviarJson(res, 400, { error: 'device_id invalido' });
    const r = registro(b.device_id);
    return enviarJson(res, 200, { saldo_ms: saldoDe(r) });
  }

  // La app informa del tiempo consumido (se acumula en "gastado").
  if (ruta === '/consumir' && req.method === 'POST') {
    const b = await leerCuerpo(req);
    if (!b || !idValido(b.device_id)) return enviarJson(res, 400, { error: 'device_id invalido' });
    const ms = Math.max(0, Math.min(parseInt(b.ms || 0, 10) || 0, MAX_MS));
    const r = registro(b.device_id);
    r.gastado += ms;
    r.ts = Date.now();
    saveSoon();
    return enviarJson(res, 200, { saldo_ms: saldoDe(r) });
  }

  // Sincronizacion entre las dos VPS (protegida por SYNC_SECRET).
  if (ruta === '/sync' && req.method === 'POST') {
    if (!SYNC_SECRET || u.searchParams.get('secret') !== SYNC_SECRET) {
      return enviarJson(res, 403, { error: 'no' });
    }
    const b = await leerCuerpo(req, 20 * 1024 * 1024);
    if (b) fusionarTodo(b);
    // El JSON (cientos de KB) sólo viaja si la otra VPS tiene una versión más vieja.
    const resp = { store, bloqueos, config_ver: config.ver };
    if (b && (b.config_ver || 0) < config.ver) resp.config = config;
    return enviarJson(res, 200, resp);
  }

  // JSON de servidores, sólo a la app con petición firmada.
  if (ruta === '/config' && req.method === 'GET') {
    // Caddy sólo deja pasar conexiones de Cloudflare, así que CF-Connecting-IP es fiable aquí.
    const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '?';
    const [code, cuerpo] = decidirConfig(req.headers, ip, Date.now());
    if (code !== 200) return enviarJson(res, code, cuerpo);
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
      'X-Ver': String(config.ver), 'Content-Length': Buffer.byteLength(cuerpo) });
    return res.end(cuerpo);
  }

  // Publicación del JSON desde el Gen (firmada con su clave del Keystore).
  if (ruta === '/upload' && req.method === 'POST') {
    const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '?';
    const b = await leerCuerpo(req, 20 * 1024 * 1024);
    const [code, cuerpo] = decidirUpload(b, ip, Date.now());
    if (code === 200) console.log('JSON publicado desde el Gen:', cuerpo.bytes, 'bytes, ver', cuerpo.ver);
    return enviarJson(res, code, cuerpo);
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
}

// Cada SYNC_EVERY_MS: manda nuestro store a la otra VPS y fusiona el suyo.
function sincronizarConPeer() {
  if (!PEER_URL || !SYNC_SECRET) return;
  try {
    const url = new URL(PEER_URL + '/sync?secret=' + encodeURIComponent(SYNC_SECRET));
    // Sólo la versión: si la otra VPS tiene un JSON más nuevo nos lo devuelve, y si el
    // nuestro es más nuevo, ella lo pide en su propio ciclo.
    const body = JSON.stringify({ store, bloqueos, config_ver: config.ver });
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
  guardarAtomico = guardar;
  const todo = okGanado && okGastado && okDedupe && okSaldo && Object.values(c).every(Boolean);
  if (todo) { console.log('selftest OK'); process.exit(0); }
  console.error('selftest FALLO', { r, okGanado, okGastado, okDedupe, okSaldo, c }); process.exit(1);
}

cargarKeysAdmob();
if (PEER_URL && SYNC_SECRET) setInterval(sincronizarConPeer, SYNC_EVERY_MS);
server.listen(PORT, () => console.log('ConnectionVPN tiempo escuchando en :' + PORT + (PEER_URL ? ' (peer ' + PEER_URL + ')' : '')));
