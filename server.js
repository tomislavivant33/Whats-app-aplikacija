const WebSocket = require('ws');
const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;

// Sve se čuva ISKLJUČIVO u memoriji servera: kad se server ugasi (ili restarta), nestaju
// svi računi, grupe i poruke. Vremena se mogu promijeniti varijablama okoline (npr. za testiranje).

// Nakon koliko minuta bez osobe na chatu se brišu njezini privatni razgovori
// (a kad nitko nije online, i javna povijest; kad nijedan član grupe nije online, i povijest grupe).
const FORGET_MINUTES = Number(process.env.FORGET_MINUTES) || 15;
const FORGET_MS = FORGET_MINUTES * 60 * 1000;
const SWEEP_MS = Number(process.env.SWEEP_MS) || 10000;

// Račun koji nitko ne koristi (nije prijavljen) ovoliko minuta briše se u cijelosti;
// ime se oslobađa, a osoba izlazi iz svih grupa. Grupa bez članova nestaje.
const ACCOUNT_MINUTES = Number(process.env.ACCOUNT_MINUTES) || 30;
const ACCOUNT_MS = ACCOUNT_MINUTES * 60 * 1000;

const HISTORY_LIMIT = 100;
const MAX_USERS = 300;
const MAX_GROUPS = 100;
const MAX_GROUP_MEMBERS = 50;
const MAX_NAME = 30;
const MAX_GROUP_NAME = 40;
const MIN_PASSWORD = 4;
const MAX_PASSWORD = 64;

// Zaštita od pogađanja šifri: najviše MAX_FAILS neuspjelih pokušaja po IP adresi u prozoru,
// a pojedini račun ili grupa se privremeno zaključava nakon MAX_TARGET_FAILS pogrešnih šifri zaredom.
const MAX_FAILS = 8;
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const MAX_TARGET_FAILS = 10;
const TARGET_LOCK_MS = 5 * 60 * 1000;

const COLORS = ['#e11d48', '#2563eb', '#16a34a', '#d97706', '#7c3aed', '#0891b2', '#db2777', '#65a30d'];

/* ---------- Datoteke aplikacije (PWA) ---------- */

// Server uz WebSocket poslužuje i stranicu aplikacije. Samo ovaj popis datoteka je dostupan.
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json'],
  '/sw.js': ['sw.js', 'application/javascript; charset=utf-8'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/icon-512.png': ['icon-512.png', 'image/png'],
  '/icon-maskable-512.png': ['icon-maskable-512.png', 'image/png'],
};

const httpServer = http.createServer((req, res) => {
  const urlPath = String(req.url || '/').split('?')[0];
  const entry = STATIC[urlPath];
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD' });
    return res.end();
  }
  if (!entry) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Nije pronađeno');
  }
  fs.readFile(path.join(__dirname, entry[0]), (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Nije pronađeno');
    }
    res.writeHead(200, {
      'Content-Type': entry[1],
      'Cache-Control': urlPath === '/sw.js' ? 'no-cache' : 'public, max-age=300',
    });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
});

const wss = new WebSocket.Server({ server: httpServer, maxPayload: 16 * 1024 });
httpServer.listen(PORT);

// Jedan zajednički prostor: svi računi vide jedni druge i mogu razgovarati privatno.
const users = new Map();     // userId -> račun
const groups = new Map();    // groupId -> grupa (samo grupe traže šifru za ulazak)
const dmHistory = new Map(); // "idA|idB" -> poruke
const attempts = new Map();  // ip -> { count, resetAt }
const general = { history: [], emptySince: null, wiped: false }; // javni chat "Svi zajedno"
let idCounter = 1;
let shuttingDown = false;
const nextId = () => idCounter++;
const dmKey = (a, b) => [a, b].sort().join('|');

/* ---------- Šifre (scrypt, sa solju; nikad se ne čuvaju u čitljivom obliku) ---------- */

const scrypt = (pw, salt) =>
  new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, 32, { N: 16384, r: 8, p: 1 }, (err, key) =>
      err ? reject(err) : resolve(key)
    )
  );

async function makeHash(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt);
  return salt.toString('hex') + ':' + key.toString('hex');
}

async function checkHash(pw, stored) {
  const [saltHex, keyHex] = stored.split(':');
  const key = await scrypt(pw, Buffer.from(saltHex, 'hex'));
  const expected = Buffer.from(keyHex, 'hex');
  return key.length === expected.length && crypto.timingSafeEqual(key, expected);
}

/* ---------- Slanje ---------- */

function send(ws, msg) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
}

function fail(ws, code, text) {
  send(ws, { type: 'error', code, text });
}

const isOnline = (u) => u.sockets.size > 0;

function sendToUser(userId, msg) {
  const u = users.get(userId);
  if (u) u.sockets.forEach((s) => send(s, msg));
}

function broadcast(msg) {
  users.forEach((u) => u.sockets.forEach((s) => send(s, msg)));
}

function sendToMembers(group, msg) {
  group.members.forEach((id) => sendToUser(id, msg));
}

function userList() {
  return [...users.values()].map((u) => ({
    id: u.id,
    name: u.name,
    color: u.color,
    online: isOnline(u),
  }));
}

function broadcastUsers() {
  broadcast({ type: 'users', users: userList() });
}

// Popis grupa je prilagođen osobi: svi vide naziv i broj članova, a tko je član vidi i tko su članovi.
function groupsFor(user) {
  return [...groups.values()].map((g) => {
    const member = g.members.has(user.id);
    let online = 0;
    g.members.forEach((id) => {
      const m = users.get(id);
      if (m && isOnline(m)) online++;
    });
    const info = { id: g.id, name: g.name, count: g.members.size, online, member };
    if (member) info.members = [...g.members];
    return info;
  });
}

function sendGroups(user) {
  const msg = { type: 'groups', groups: groupsFor(user) };
  user.sockets.forEach((s) => send(s, msg));
}

function broadcastGroups() {
  users.forEach(sendGroups);
}

function findByName(name) {
  const wanted = name.toLowerCase();
  for (const u of users.values()) {
    if (u.name.toLowerCase() === wanted) return u;
  }
  return null;
}

function groupByName(name) {
  const wanted = name.toLowerCase();
  for (const g of groups.values()) {
    if (g.name.toLowerCase() === wanted) return g;
  }
  return null;
}

/* ---------- Ograničenja ---------- */

function clientIp(req) {
  // Iza Renderovog proxyja uzimamo ZADNJI unos: dodaje ga proxy (pravi klijent),
  // dok prve unose može lažirati sam napadač kako bi zaobišao ograničenje pokušaja.
  const parts = String(req.headers['x-forwarded-for'] || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length) return parts[parts.length - 1];
  return req.socket.remoteAddress || 'unknown';
}

function blockedFor(ip) {
  const a = attempts.get(ip);
  if (!a) return 0;
  if (Date.now() > a.resetAt) {
    attempts.delete(ip);
    return 0;
  }
  return a.count >= MAX_FAILS ? a.resetAt - Date.now() : 0;
}

function registerFail(ip) {
  const now = Date.now();
  let a = attempts.get(ip);
  if (!a || now > a.resetAt) {
    a = { count: 0, resetAt: now + FAIL_WINDOW_MS };
    attempts.set(ip, a);
  }
  a.count++;
}

function tooFast(ws) {
  const now = Date.now();
  ws.hits = (ws.hits || []).filter((t) => now - t < 5000);
  if (ws.hits.length >= 10) return true;
  ws.hits.push(now);
  return false;
}

const lockedMinutes = (target) =>
  target.lockedUntil && target.lockedUntil > Date.now()
    ? Math.ceil((target.lockedUntil - Date.now()) / 60000)
    : 0;

// Pogrešna šifra računa ili grupe: broji se po meti (račun/grupa) i po IP adresi
function wrongPassword(target, ip) {
  registerFail(ip);
  target.fails = (target.fails || 0) + 1;
  if (target.fails >= MAX_TARGET_FAILS) {
    target.fails = 0;
    target.lockedUntil = Date.now() + TARGET_LOCK_MS;
  }
}

/* ---------- Prijava (ili registracija novog imena) ---------- */

async function handleLogin(ws, msg) {
  if (ws.userId || ws.busy) return;
  ws.busy = true;
  try {
    await doLogin(ws, msg);
  } catch (e) {
    fail(ws, 'server_error', 'Greška na serveru. Pokušaj ponovno.');
  } finally {
    ws.busy = false;
  }
}

async function doLogin(ws, msg) {
  const wait = blockedFor(ws.ip);
  if (wait > 0) {
    return fail(
      ws,
      'rate_limited',
      `Previše pokušaja. Pokušaj ponovno za ${Math.ceil(wait / 60000)} min.`
    );
  }

  const userPw = String(msg.userPassword || '');
  const wanted = String(msg.name || '').trim().slice(0, MAX_NAME);

  if (!wanted) return fail(ws, 'bad_input', 'Upiši ime.');
  if (userPw.length < MIN_PASSWORD || userPw.length > MAX_PASSWORD) {
    return fail(
      ws,
      'weak_user',
      `Tvoja šifra mora imati od ${MIN_PASSWORD} do ${MAX_PASSWORD} znakova.`
    );
  }

  // Hash nove šifre računa se uvijek unaprijed (prije dodirivanja stanja),
  // pa je stvaranje računa u nastavku jedan atomaran korak.
  const newHash = await makeHash(userPw);

  let user = findByName(wanted);

  if (user) {
    // postojeći račun: treba ispravna osobna šifra
    const mins = lockedMinutes(user);
    if (mins > 0) {
      return fail(ws, 'locked', `Račun je privremeno zaključen zbog previše pogrešnih šifri. Pokušaj za ${mins} min.`);
    }
    const ok = await checkHash(userPw, user.passHash);
    if (users.get(user.id) !== user) {
      return fail(ws, 'bad_user_password', 'Račun više ne postoji. Pokušaj ponovno.');
    }
    if (!ok) {
      wrongPassword(user, ws.ip);
      return fail(
        ws,
        'bad_user_password',
        'Pogrešna šifra za to ime. Ako si novi/a, odaberi drugo ime.'
      );
    }
    user.fails = 0;
    user.lockedUntil = 0;
  } else {
    // novo ime: ovdje se pravi račun s odabranom šifrom
    if (users.size >= MAX_USERS) {
      return fail(ws, 'server_full', 'Server je trenutno pun. Pokušaj kasnije.');
    }
    const id = 'u' + nextId() + '_' + Math.random().toString(36).slice(2, 8);
    user = {
      id,
      name: wanted,
      color: COLORS[users.size % COLORS.length],
      passHash: newHash,
      sockets: new Set(),
      leftAt: null,
      wiped: false,
      fails: 0,
      lockedUntil: 0,
    };
    users.set(id, user);
  }

  // veza je mogla pući dok se šifra provjeravala
  if (ws.readyState !== WebSocket.OPEN) return;

  const wasOnline = isOnline(user);
  user.sockets.add(ws);
  user.leftAt = null;
  user.wiped = false;
  general.emptySince = null;
  general.wiped = false;
  ws.userId = user.id;

  send(ws, {
    type: 'welcome',
    you: { id: user.id, name: user.name, color: user.color },
    forgetMinutes: FORGET_MINUTES,
    accountMinutes: ACCOUNT_MINUTES,
  });

  const dms = {};
  dmHistory.forEach((list, k) => {
    const [a, b] = k.split('|');
    if (a === user.id) dms[b] = list;
    else if (b === user.id) dms[a] = list;
  });
  const myGroups = {};
  groups.forEach((g) => {
    if (g.members.has(user.id)) {
      myGroups[g.id] = g.history;
      g.emptySince = null;
      g.wiped = false;
    }
  });
  send(ws, { type: 'history', general: general.history, dms, groups: myGroups });
  send(ws, { type: 'groups', groups: groupsFor(user) });

  broadcastUsers();
  broadcastGroups();
  if (!wasOnline) {
    broadcast({ type: 'system', text: `${user.name} se pridružio/la chatu`, ts: Date.now() });
  }
}

/* ---------- Promjena šifre ---------- */

async function handleChangePassword(ws, msg) {
  const user = users.get(ws.userId);
  if (!user || ws.busy) return;
  ws.busy = true;
  const reply = (ok, text) => send(ws, { type: 'pw_result', ok, text });
  try {
    const wait = blockedFor(ws.ip);
    if (wait > 0) {
      return reply(false, `Previše pokušaja. Pokušaj ponovno za ${Math.ceil(wait / 60000)} min.`);
    }
    const mins = lockedMinutes(user);
    if (mins > 0) {
      return reply(false, `Račun je privremeno zaključen. Pokušaj za ${mins} min.`);
    }

    const oldPw = String(msg.oldPassword || '');
    const newPw = String(msg.newPassword || '');
    if (newPw.length < MIN_PASSWORD || newPw.length > MAX_PASSWORD) {
      return reply(false, `Nova šifra mora imati od ${MIN_PASSWORD} do ${MAX_PASSWORD} znakova.`);
    }

    if (!(await checkHash(oldPw, user.passHash))) {
      wrongPassword(user, ws.ip);
      return reply(false, 'Stara šifra nije točna.');
    }
    user.fails = 0;
    user.lockedUntil = 0;

    user.passHash = await makeHash(newPw);

    // svi ostali uređaji/prozori ovog računa se odjavljuju (možda ih ne koristi ti)
    [...user.sockets].forEach((s) => {
      if (s !== ws) {
        send(s, { type: 'kicked', text: 'Šifra je promijenjena. Prijavi se ponovno novom šifrom.' });
        s.close();
      }
    });

    reply(true, 'Šifra je promijenjena.');
  } catch (e) {
    reply(false, 'Greška na serveru. Pokušaj ponovno.');
  } finally {
    ws.busy = false;
  }
}

/* ---------- Grupe (jedine traže šifru za ulazak) ---------- */

async function handleGroupCreate(ws, msg) {
  const user = users.get(ws.userId);
  if (!user || ws.busy) return;
  ws.busy = true;
  const reply = (ok, text, groupId) =>
    send(ws, { type: 'group_result', action: 'create', ok, text, groupId });
  try {
    const name = String(msg.name || '').trim().slice(0, MAX_GROUP_NAME);
    const pw = String(msg.password || '');
    if (!name) return reply(false, 'Upiši naziv grupe.');
    if (pw.length < MIN_PASSWORD || pw.length > MAX_PASSWORD) {
      return reply(false, `Šifra grupe mora imati od ${MIN_PASSWORD} do ${MAX_PASSWORD} znakova.`);
    }

    const hash = await makeHash(pw);
    if (users.get(user.id) !== user) return;
    if (groupByName(name)) return reply(false, 'Grupa s tim nazivom već postoji.');
    if (groups.size >= MAX_GROUPS) return reply(false, 'Server ima previše grupa. Pokušaj kasnije.');

    const g = {
      id: 'g' + nextId() + '_' + Math.random().toString(36).slice(2, 8),
      name,
      passHash: hash,
      members: new Set([user.id]),
      history: [],
      fails: 0,
      lockedUntil: 0,
      emptySince: null,
      wiped: false,
    };
    groups.set(g.id, g);

    broadcastGroups();
    sendToUser(user.id, { type: 'group_history', groupId: g.id, history: [] });
    reply(true, 'Grupa je napravljena.', g.id);
  } catch (e) {
    reply(false, 'Greška na serveru. Pokušaj ponovno.');
  } finally {
    ws.busy = false;
  }
}

async function handleGroupJoin(ws, msg) {
  const user = users.get(ws.userId);
  if (!user || ws.busy) return;
  ws.busy = true;
  const groupId = String(msg.groupId || '');
  const reply = (ok, text) => send(ws, { type: 'group_result', action: 'join', ok, text, groupId });
  try {
    const g = groups.get(groupId);
    if (!g) return reply(false, 'Ta grupa više ne postoji.');
    if (g.members.has(user.id)) return reply(true, 'Već si u toj grupi.');

    const wait = blockedFor(ws.ip);
    if (wait > 0) {
      return reply(false, `Previše pokušaja. Pokušaj ponovno za ${Math.ceil(wait / 60000)} min.`);
    }
    const mins = lockedMinutes(g);
    if (mins > 0) {
      return reply(false, `Grupa je privremeno zaključena zbog previše pogrešnih šifri. Pokušaj za ${mins} min.`);
    }
    if (g.members.size >= MAX_GROUP_MEMBERS) return reply(false, 'Grupa je puna.');

    const pw = String(msg.password || '');
    if (pw.length < MIN_PASSWORD || pw.length > MAX_PASSWORD) {
      wrongPassword(g, ws.ip);
      return reply(false, 'Pogrešna šifra grupe.');
    }

    const ok = await checkHash(pw, g.passHash);
    if (groups.get(groupId) !== g || users.get(user.id) !== user) {
      return reply(false, 'Ta grupa više ne postoji.');
    }
    if (!ok) {
      wrongPassword(g, ws.ip);
      return reply(false, 'Pogrešna šifra grupe.');
    }
    g.fails = 0;
    g.lockedUntil = 0;

    g.members.add(user.id);
    g.emptySince = null;
    g.wiped = false;

    broadcastGroups();
    sendToUser(user.id, { type: 'group_history', groupId: g.id, history: g.history });
    sendToMembers(g, {
      type: 'group_system',
      groupId: g.id,
      text: `${user.name} se pridružio/la grupi.`,
      ts: Date.now(),
    });
    reply(true, 'Ušao/la si u grupu.');
  } catch (e) {
    reply(false, 'Greška na serveru. Pokušaj ponovno.');
  } finally {
    ws.busy = false;
  }
}

function handleGroupLeave(ws, msg) {
  const user = users.get(ws.userId);
  if (!user) return;
  const groupId = String(msg.groupId || '');
  const g = groups.get(groupId);
  if (!g || !g.members.has(user.id)) {
    return send(ws, { type: 'group_result', action: 'leave', ok: false, text: 'Nisi član te grupe.', groupId });
  }
  g.members.delete(user.id);
  if (g.members.size === 0) {
    groups.delete(g.id); // grupa bez članova nestaje
  } else {
    sendToMembers(g, {
      type: 'group_system',
      groupId: g.id,
      text: `${user.name} je izašao/la iz grupe.`,
      ts: Date.now(),
    });
  }
  broadcastGroups();
  sendToUser(user.id, { type: 'group_result', action: 'leave', ok: true, groupId });
}

/* ---------- Poruke ---------- */

function cleanText(msg) {
  return String(msg.text || '').trim().slice(0, 2000);
}

function handleChat(ws, msg) {
  const user = users.get(ws.userId);
  if (!user) return;
  const text = cleanText(msg);
  if (!text) return;

  const m = {
    type: 'chat',
    mid: nextId(),
    from: user.id,
    name: user.name,
    color: user.color,
    text,
    ts: Date.now(),
  };
  general.history.push(m);
  if (general.history.length > HISTORY_LIMIT) general.history.shift();
  broadcast(m);
}

function handleDm(ws, msg) {
  const user = users.get(ws.userId);
  if (!user) return;
  const text = cleanText(msg);
  const to = String(msg.to || '');
  if (!text || to === user.id || !users.has(to)) return;

  const m = { type: 'dm', mid: nextId(), from: user.id, to, text, ts: Date.now() };
  const key = dmKey(user.id, to);
  const list = dmHistory.get(key) || [];
  list.push(m);
  if (list.length > HISTORY_LIMIT) list.shift();
  dmHistory.set(key, list);

  sendToUser(user.id, m);
  sendToUser(to, m);
}

function handleGroupChat(ws, msg) {
  const user = users.get(ws.userId);
  if (!user) return;
  const g = groups.get(String(msg.groupId || ''));
  if (!g || !g.members.has(user.id)) return; // bez šifre i članstva nema pisanja
  const text = cleanText(msg);
  if (!text) return;

  const m = {
    type: 'group_msg',
    groupId: g.id,
    mid: nextId(),
    from: user.id,
    name: user.name,
    color: user.color,
    text,
    ts: Date.now(),
  };
  g.history.push(m);
  if (g.history.length > HISTORY_LIMIT) g.history.shift();
  sendToMembers(g, m);
}

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.userId = null;
  ws.busy = false;
  ws.ip = clientIp(req);

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch (e) {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'login') return handleLogin(ws, msg);
    if (!ws.userId) return;

    switch (msg.type) {
      case 'change_password': return handleChangePassword(ws, msg);
      case 'group_create': return handleGroupCreate(ws, msg);
      case 'group_join': return handleGroupJoin(ws, msg);
      case 'group_leave': return handleGroupLeave(ws, msg);
      case 'chat':
      case 'dm':
      case 'group_chat':
        if (tooFast(ws)) return;
        if (msg.type === 'chat') return handleChat(ws, msg);
        if (msg.type === 'dm') return handleDm(ws, msg);
        return handleGroupChat(ws, msg);
      default:
    }
  });

  ws.on('close', () => {
    if (shuttingDown) return;
    const user = users.get(ws.userId);
    if (!user) return;
    user.sockets.delete(ws);
    if (user.sockets.size === 0) {
      user.leftAt = Date.now(); // od ovog trenutka teče vrijeme do brisanja razgovora i računa
      broadcastUsers();
      broadcastGroups();
      broadcast({ type: 'system', text: `${user.name} je napustio/la chat`, ts: Date.now() });
    }
  });
});

/* ---------- Zaboravljanje ---------- */

function wipeUserChats(id) {
  [...dmHistory.keys()].forEach((k) => {
    const [a, b] = k.split('|');
    if (a === id || b === id) dmHistory.delete(k);
  });
}

function sweep() {
  const now = Date.now();

  // 1) račun koji nitko ne koristi ACCOUNT_MINUTES briše se u cijelosti (ime je opet slobodno);
  //    osoba izlazi iz svih grupa, a grupa bez članova nestaje
  const expired = [];
  users.forEach((u) => {
    if (!isOnline(u) && u.leftAt && now - u.leftAt >= ACCOUNT_MS) expired.push(u);
  });
  if (expired.length) {
    expired.forEach((u) => {
      users.delete(u.id);
      wipeUserChats(u.id);
      groups.forEach((g) => {
        if (g.members.delete(u.id) && g.members.size === 0) groups.delete(g.id);
      });
    });
    broadcastUsers();
    broadcastGroups();
    expired.forEach((u) =>
      broadcast({
        type: 'system',
        text: `${u.name} nije koristio/la račun ${ACCOUNT_MINUTES} min pa je račun obrisan.`,
        ts: now,
      })
    );
  }

  // 2) osoba koja nije bila online FORGET_MINUTES: privatni razgovori s njom se brišu
  const wiped = [];
  users.forEach((u) => {
    if (!isOnline(u) && u.leftAt && !u.wiped && now - u.leftAt >= FORGET_MS) {
      u.wiped = true;
      wipeUserChats(u.id);
      wiped.push(u);
    }
  });
  wiped.forEach((u) => {
    broadcast({ type: 'wiped', userId: u.id });
    broadcast({
      type: 'system',
      text: `${u.name} nije bio/la online ${FORGET_MINUTES} min: privatni razgovori s tom osobom su obrisani.`,
      ts: now,
    });
  });

  // 3) kad nitko nije online FORGET_MINUTES, briše se javna povijest;
  //    isto vrijedi za svaku grupu u kojoj nijedan član nije online
  const anyOnline = [...users.values()].some(isOnline);
  if (anyOnline) {
    general.emptySince = null;
    general.wiped = false;
  } else {
    if (general.emptySince == null) general.emptySince = now;
    if (!general.wiped && now - general.emptySince >= FORGET_MS) {
      general.history = [];
      general.wiped = true;
    }
  }

  groups.forEach((g) => {
    let online = false;
    g.members.forEach((id) => {
      const m = users.get(id);
      if (m && isOnline(m)) online = true;
    });
    if (online) {
      g.emptySince = null;
      g.wiped = false;
    } else {
      if (g.emptySince == null) g.emptySince = now;
      if (!g.wiped && now - g.emptySince >= FORGET_MS) {
        g.history = [];
        g.wiped = true;
      }
    }
  });

  attempts.forEach((a, ip) => {
    if (now > a.resetAt) attempts.delete(ip);
  });
}

setInterval(sweep, SWEEP_MS);

// Ping svakih 30 s: drži vezu živom na Renderu i čisti mrtve veze
setInterval(() => {
  wss.clients.forEach((ws) => {
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

/* ---------- Gašenje servera: nestaje sve ---------- */

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal}: server se gasi, svi računi, grupe i poruke se brišu.`);

  broadcast({
    type: 'shutdown',
    text: 'Server se ugasio pa su svi računi, grupe i poruke obrisani. Prijavi se ponovno.',
  });
  users.clear();
  groups.clear();
  dmHistory.clear();
  attempts.clear();
  wss.clients.forEach((ws) => ws.close(1001, 'server shutdown'));
  wss.close();
  httpServer.close();
  setTimeout(() => process.exit(0), 500);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

console.log(
  `Chat WebSocket server pokrenut na portu ${PORT} (brisanje razgovora: ${FORGET_MINUTES} min, brisanje neiskorištenog računa: ${ACCOUNT_MINUTES} min)`
);
