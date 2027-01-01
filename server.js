// Redline Dusk server: the game, accounts, saved progress, player list and host-run race queues. No dependencies.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PAGE = path.join(__dirname, 'public', 'index.html');
const DB_FILE = path.join(DATA_DIR, 'users.json');
const SITE = (process.env.SITE_ORIGIN || '').replace(/\/+$/, ''); // your Netlify address
const SYNC = /^redline-(garage|ctl|hq|opts|stats|best-\d)$/;

/* ---------- storage ---------- */
fs.mkdirSync(DATA_DIR, { recursive: true });
let users = new Map();
try { users = new Map(Object.entries(JSON.parse(fs.readFileSync(DB_FILE, 'utf8')))); }
catch (e) { if (e.code !== 'ENOENT') throw e; } // never start over on top of a damaged file
let writeTimer = null;
function persist() {
  clearTimeout(writeTimer); writeTimer = null;
  fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(Object.fromEntries(users)));
  fs.renameSync(DB_FILE + '.tmp', DB_FILE);
}
const persistSoon = () => { writeTimer ||= setTimeout(persist, 500); };
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { persist(); process.exit(0); });

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const token = () => crypto.randomBytes(32).toString('hex');
const scrypt = (pass, salt) => new Promise((ok, no) => crypto.scrypt(pass, salt, 64, (e, k) => (e ? no(e) : ok(k))));
const DAY = 86400000;
function findSession(t) {
  if (typeof t !== 'string') return null;
  const h = sha(t);
  for (const [key, u] of users) if (u.sessions.some(s => s.h === h && s.exp > Date.now())) return [key, u];
  return null;
}
function cleanData(d) {
  const out = {};
  if (d && typeof d === 'object') for (const [k, v] of Object.entries(d)) if (SYNC.test(k) && typeof v === 'string' && v.length <= 4000) out[k] = v;
  return out;
}

/* ---------- captcha: digits drawn as strokes, so the answer is not in the markup as text ---------- */
const captchas = new Map();
const SEG = [[0,0,1,0],[1,0,1,1],[1,1,1,2],[0,2,1,2],[0,1,0,2],[0,0,0,1],[0,1,1,1]];
const DIGITS = ['012345','12','01643','01623','5612','05623','056234','012','0123456','012356'];
function captcha() {
  if (captchas.size > 5000) captchas.clear();
  const id = token().slice(0, 24);
  let answer = '', d = '';
  const j = n => (Math.random() - 0.5) * n, f = n => n.toFixed(1);
  for (let i = 0; i < 5; i++) {
    const n = crypto.randomInt(10); answer += n;
    const x = 18 + i * 42 + j(8), y = 14 + j(8), tilt = j(0.5);
    for (const s of DIGITS[n]) {
      const [a, b, c, e] = SEG[s];
      d += `M${f(x + a * 20 + (1 - b) * 10 * tilt + j(3))} ${f(y + b * 18 + j(3))}L${f(x + c * 20 + (1 - e) * 10 * tilt + j(3))} ${f(y + e * 18 + j(3))}`;
    }
  }
  for (let i = 0; i < 6; i++) d += `M${f(Math.random() * 230)} ${f(Math.random() * 64)}l${f(j(70))} ${f(j(30))}`;
  captchas.set(id, { answer, exp: Date.now() + 300000 });
  return { id, svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 230 64"><path d="${d}" stroke="#2a1b12" stroke-width="3" fill="none" stroke-linecap="round"/></svg>` };
}
function checkCaptcha(id, answer) {
  const c = captchas.get(id); captchas.delete(id); // one try each
  return !!c && c.exp > Date.now() && c.answer === String(answer);
}

/* ---------- http ---------- */
const hits = new Map();
function limited(ip, key, max) {
  const k = key + ip, now = Date.now();
  let h = hits.get(k);
  if (!h || h.until < now) hits.set(k, h = { n: 0, until: now + 60000 });
  return ++h.n > max;
}
const fail = (status, error) => Object.assign(new Error(error), { status });
function grant(u, remember) {
  const session = token();
  u.sessions = u.sessions.filter(s => s.exp > Date.now()).slice(-9);
  u.sessions.push({ h: sha(session), exp: Date.now() + (remember ? 90 : 1) * DAY });
  return session;
}
function rememberDevice(u) {
  const device = token();
  u.devices = u.devices.slice(-9); u.devices.push(sha(device));
  return device;
}
const routes = {
  ping: () => ({ redline: 1 }),
  captcha: (b, ip) => { if (limited(ip, 'cap', 60)) throw fail(429, 'Slow down a little'); return captcha(); },
  async register(b, ip) {
    if (limited(ip, 'reg', 5)) throw fail(429, 'Too many tries. Wait a minute.');
    if (!checkCaptcha(b.captchaId, b.captcha)) throw fail(400, 'Wrong captcha');
    const name = String(b.user || ''), pass = String(b.pass || '');
    if (!/^[A-Za-z0-9_]{5,20}$/.test(name)) throw fail(400, 'Username must be 5 to 20 letters, numbers or _');
    // only the owner can claim the admin name
    if (name.toLowerCase() === 'armen' && pass !== process.env.ADMIN_PASSWORD) throw fail(409, 'That username is taken');
    if (pass.length < 8 || pass.length > 72) throw fail(400, 'Password: 8 to 72 characters');
    const key = name.toLowerCase(), salt = crypto.randomBytes(16).toString('hex');
    const hash = (await scrypt(pass, salt)).toString('hex');
    if (users.has(key)) throw fail(409, 'That username is taken');
    const u = { name, salt, hash, sessions: [], devices: [], data: cleanData(b.data), t: Date.now() };
    users.set(key, u);
    const session = grant(u, b.remember), device = b.remember ? rememberDevice(u) : undefined;
    persist();
    return { session, device, user: u.name, data: u.data, t: u.t };
  },
  async login(b, ip) {
    if (limited(ip, 'log', 10)) throw fail(429, 'Too many tries. Wait a minute.');
    const key = String(b.user || '').toLowerCase(), pass = String(b.pass || '').slice(0, 72), u = users.get(key);
    const known = u && typeof b.device === 'string' && u.devices.includes(sha(b.device));
    if (!known && !checkCaptcha(b.captchaId, b.captcha)) throw fail(400, 'Please solve the captcha');
    if (limited(key, 'user', 20)) throw fail(429, 'Too many tries on this account. Wait a minute.');
    const hash = await scrypt(pass, u ? u.salt : 'no-such-user'); // same work either way
    if (!u || !crypto.timingSafeEqual(hash, Buffer.from(u.hash, 'hex'))) throw fail(400, 'Wrong username or password');
    u.devices = u.devices.filter(h => !known || h !== sha(b.device));
    const session = grant(u, b.remember), device = b.remember ? rememberDevice(u) : undefined;
    persistSoon();
    return { session, device, user: u.name, data: u.data, t: u.t };
  },
  resume(b) {
    const found = findSession(b.session);
    if (!found) throw fail(401, 'Please log in again');
    const u = found[1];
    return { user: u.name, data: u.data, t: u.t };
  },
  save(b) {
    const found = findSession(b.session);
    if (!found) throw fail(401, 'Please log in again');
    const u = found[1];
    Object.assign(u.data, cleanData(b.data));
    u.t = Number.isFinite(b.t) ? b.t : Date.now();
    persistSoon();
    return { ok: true };
  },
  logout(b) {
    const found = findSession(b.session);
    if (found) { found[1].sessions = found[1].sessions.filter(s => s.h !== sha(b.session)); persistSoon(); }
    return { ok: true };
  },
};
const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  if (SITE && req.headers.origin === SITE) {
    res.setHeader('Access-Control-Allow-Origin', SITE);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  }
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  if (url === '/config.js') { res.writeHead(200, { 'Content-Type': 'text/javascript' }); return res.end(''); }
  if (url === '/' || url === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' });
    return fs.createReadStream(PAGE).pipe(res);
  }
  const route = url.startsWith('/api/') && Object.hasOwn(routes, url.slice(5)) && routes[url.slice(5)];
  if (!route) { res.writeHead(404); return res.end('Not found'); }
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',').pop().trim();
  const reply = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
  let raw = '';
  req.on('data', d => { raw += d; if (raw.length > 40000) req.destroy(); });
  req.on('end', async () => {
    try {
      // JSON content type only, so other websites cannot post here without permission
      if (req.method === 'POST' && !String(req.headers['content-type']).startsWith('application/json')) throw fail(415, 'JSON only');
      reply(200, await route((raw && JSON.parse(raw)) || {}, ip));
    } catch (e) { reply(e.status || 400, { error: e.status ? e.message : 'Bad request' }); }
  });
});

/* ---------- live players and race queues ---------- */
const clients = new Set(), lobbies = new Map();
let nextLobby = 1, nextUid = 0;
function frame(opcode, data) {
  const n = data.length;
  const head = n < 126 ? Buffer.from([0x80 | opcode, n]) : Buffer.from([0x80 | opcode, 126, n >> 8, n & 255]);
  return n < 65536 ? Buffer.concat([head, data]) : null;
}
function send(c, msg) {
  if (!c.socket.writable || c.socket.writableLength > 131072) return;
  const f = frame(1, Buffer.from(JSON.stringify(msg)));
  if (f) c.socket.write(f);
}
const int = (v, max) => (Number.isInteger(v) && v >= 0 && v < max ? v : 0);
const named = () => [...clients].filter(c => c.name);
let presenceTimer = null;
function presence() {
  presenceTimer ||= setTimeout(() => {
    presenceTimer = null;
    const msg = {
      t: 'presence',
      users: named().slice(0, 200).map(c => ({ id: c.uid ||= ++nextUid, name: c.name, account: c.account, status: c.room ? 'racing' : c.lobby ? 'in queue' : 'menu' })),
      lobbies: [...lobbies.values()].slice(0, 50).map(l => ({ id: l.id, host: l.members[0].name, map: l.map, n: l.members.length, size: l.size })),
    };
    for (const c of named()) send(c, msg);
  }, 200);
}
function cleanName(raw, self) {
  const base = String(raw || '').replace(/[^\p{L}\p{N} _-]/gu, '').trim().slice(0, 16) || 'Racer';
  const taken = n => users.has(n.toLowerCase()) || named().some(c => c !== self && c.name.toLowerCase() === n.toLowerCase());
  let name = base, i = 2;
  while (taken(name)) name = base.slice(0, 12) + ' ' + i++;
  return name;
}
function tellLobby(l) {
  l.members.forEach((c, i) => send(c, { t: 'lobby', id: l.id, members: l.members.map(m => m.name), map: l.map, size: l.size, host: i === 0 }));
}
const hostOf = room => room.slots.findIndex(Boolean);
function startRace(l) {
  lobbies.delete(l.id);
  const room = { slots: Array.from({ length: l.size }, (_, i) => l.members[i] || null), finished: 0, done: new Set() };
  const list = room.slots.map(c => c && { name: c.name, car: c.car, color: c.color, style: c.style });
  room.slots.forEach((c, i) => {
    if (!c) return;
    c.lobby = null; c.room = room; c.slot = i;
    send(c, { t: 'start', map: l.map, you: i, host: 0, players: list });
  });
}
function quit(c) {
  const l = c.lobby, room = c.room;
  c.lobby = c.room = null;
  if (l) {
    l.members = l.members.filter(m => m !== c); // the next player becomes host
    send(c, { t: 'lobby', id: null });
    if (l.members.length) tellLobby(l); else lobbies.delete(l.id);
  }
  if (room) {
    room.slots[c.slot] = null;
    for (const o of room.slots) if (o) send(o, { t: 'left', i: c.slot, host: hostOf(room) });
  }
  presence();
}
// a player may speak for their own car; the race host also speaks for the bots
const controls = (c, i) => c.room && Number.isInteger(i) && i >= 0 && i < c.room.slots.length && (i === c.slot || (c.slot === hostOf(c.room) && !c.room.slots[i]));
function look(c, m) { c.car = int(m.car, 100); c.color = int(m.color, 100); c.style = int(m.style, 2048); if (!isAdmin(c)) c.style &= 1023; }
const isAdmin = c => c.account && String(c.name).toLowerCase() === 'armen';
function onMessage(c, m) {
  if (m.t === 'hello') {
    if (c.lobby || c.room) return;
    const found = findSession(m.session);
    c.account = !!found;
    c.name = found ? found[1].name : cleanName(m.name, c);
    // an account owner keeps the name: rename any guest using it
    if (found) for (const o of named()) if (o !== c && !o.account && o.name.toLowerCase() === c.name.toLowerCase()) o.name = cleanName(o.name, o);
    presence();
  } else if (!c.name) {
    return;
  } else if (m.t === 'create' && !c.lobby && !c.room) {
    const l = { id: nextLobby++, map: int(m.map, 10), members: [c], size: 10 };
    look(c, m); c.lobby = l; lobbies.set(l.id, l); tellLobby(l); presence();
  } else if (m.t === 'join' && !c.lobby && !c.room) {
    const l = lobbies.get(m.id);
    if (!l || l.members.length >= l.size) return;
    look(c, m); c.lobby = l; l.members.push(c);
    tellLobby(l);
    if (l.members.length === l.size) startRace(l);
    presence();
  } else if (m.t === 'car' && c.lobby) {
    look(c, m);
  } else if (m.t === 'map' && c.lobby && c.lobby.members[0] === c) {
    c.lobby.map = int(m.map, 10); tellLobby(c.lobby); presence();
  } else if (m.t === 'size' && c.lobby && c.lobby.members[0] === c) {
    const l = c.lobby;
    if (Number.isInteger(m.n) && m.n >= Math.max(2, l.members.length) && m.n <= 10) l.size = m.n;
    tellLobby(l); if (l.members.length === l.size) startRace(l);
    presence();
  } else if (m.t === 'invite' && c.lobby && Date.now() - (c.invited || 0) > 2000) {
    const to = named().find(o => o.uid === m.to && !o.lobby && !o.room);
    if (to) { c.invited = Date.now(); send(to, { t: 'invite', from: c.name, id: c.lobby.id }); }
  } else if (m.t === 'admin' && isAdmin(c)) {
    if (typeof m.say === 'string' && m.say.trim()) for (const o of named()) send(o, { t: 'say', text: m.say.slice(0, 80) });
    const o = named().find(x => x.uid === m.kick && x !== c);
    if (o) { quit(o); clients.delete(o); o.socket.destroy(); presence(); }
  } else if (m.t === 'begin' && c.lobby && c.lobby.members[0] === c) {
    startRace(c.lobby); presence();
  } else if (m.t === 'quit') {
    quit(c);
  } else if (m.t === 's' && controls(c, m.i) && Array.isArray(m.d) && m.d.length === 11 && m.d.every(Number.isFinite)) {
    for (const o of c.room.slots) if (o && o !== c) send(o, { t: 's', i: m.i, d: m.d });
  } else if (m.t === 'fin' && controls(c, m.i) && !c.room.done.has(m.i) && Number.isFinite(m.time)) {
    c.room.done.add(m.i);
    const place = ++c.room.finished;
    for (const o of c.room.slots) if (o) send(o, { t: 'place', i: m.i, place, time: m.time });
  }
}
server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  let originHost = null;
  try { originHost = req.headers.origin && new URL(req.headers.origin).host; } catch { return socket.destroy(); }
  if (req.url !== '/ws' || !key || (originHost && originHost !== req.headers.host && req.headers.origin !== SITE) || clients.size >= 500) return socket.destroy();
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  socket.setNoDelay(true);
  const c = { socket, buf: Buffer.alloc(0), count: 0, seen: Date.now() };
  clients.add(c);
  const drop = () => { if (clients.delete(c)) quit(c); socket.destroy(); };
  socket.on('error', drop); socket.on('close', drop); socket.on('end', drop);
  socket.on('data', chunk => {
    c.buf = Buffer.concat([c.buf, chunk]);
    if (c.buf.length > 16384) return drop();
    while (c.buf.length >= 6) {
      const opcode = c.buf[0] & 15;
      let len = c.buf[1] & 127, off = 2;
      if (!(c.buf[1] & 128) || len === 127) return drop();
      if (len === 126) { len = c.buf.readUInt16BE(2); off = 4; }
      if (len > 2048) return drop();
      if (c.buf.length < off + 4 + len) return;
      const mask = c.buf.subarray(off, off + 4), data = Buffer.from(c.buf.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      c.buf = c.buf.subarray(off + 4 + len);
      c.seen = Date.now();
      if (opcode === 8 || ++c.count > 2500) return drop();
      if (opcode === 9 && len < 126) socket.write(frame(10, data));
      if (opcode !== 1) continue;
      try { const m = JSON.parse(data); if (m) onMessage(c, m); } catch { return drop(); }
    }
  });
});
setInterval(() => {
  for (const c of clients) {
    c.count = 0;
    if (Date.now() - c.seen > 60000) c.socket.destroy();
    else if (c.socket.writable) c.socket.write(frame(9, Buffer.alloc(0)));
  }
  for (const [k, h] of hits) if (h.until < Date.now()) hits.delete(k);
}, 5000);
server.listen(PORT, () => console.log('Redline Dusk running on http://localhost:' + PORT));
