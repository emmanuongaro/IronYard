const express = require('express'), crypto = require('crypto'), path = require('path');
const { db, today, addDays, audit, hash, check, ROLES, createGym } = require('./db');
const mpesa = require('./mpesa');

const PROD = process.env.NODE_ENV === 'production';
const SECRET = process.env.JWT_SECRET || (PROD ? null : 'dev-only-secret');
if (!SECRET) { console.error('JWT_SECRET must be set when NODE_ENV=production'); process.exit(1); }
const SESSION_FEE = +process.env.SESSION_FEE || 2000;

// ---- first run: make sure someone can sign in
if (!db.prepare('SELECT COUNT(*) c FROM users').get().c) {
  const email = (process.env.ADMIN_EMAIL || 'admin@findfit.local').toLowerCase();
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  db.prepare("INSERT INTO users(email,name,role,pass_hash) VALUES(?,?,?,?)").run(email, 'Administrator', 'Super Admin', hash(pw));
  audit(null, 'user.create', email + ' (first run)');
  console.log(`First run: created ${email}` + (process.env.ADMIN_PASSWORD ? '' : ` with password ${pw}  (change it after signing in)`));
}

// ---- tokens
const sign = p => { const b = Buffer.from(JSON.stringify(p)).toString('base64url'); return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); };
const verify = t => {
  try {
    const [b, s] = String(t).split('.'); if (!b || !s) return null;
    const ok = crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
    if (s.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(ok))) return null;
    const p = JSON.parse(Buffer.from(b, 'base64url')); return p.exp > Date.now() ? p : null;
  } catch { return null; }
};

const app = express();
if (PROD) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '50kb' }));
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'" });
  next();
});

const fail = (s, m) => { const e = new Error(m); e.status = s; throw e; };
const wrap = f => async (req, res) => { try { await f(req, res); } catch (e) { if (e.status) return res.status(e.status).json({ error: e.message }); console.error(e); res.status(500).json({ error: 'Something went wrong on the server.' }); } };
const auth = (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''), p = m && verify(m[1]);
  const u = p && db.prepare('SELECT * FROM users WHERE id=? AND active=1').get(p.uid);
  if (!u) return res.status(401).json({ error: 'Please sign in.' });
  let gym;
  if (u.role === 'Super Admin') gym = db.prepare('SELECT * FROM gyms WHERE id=?').get(+req.headers['x-gym'] || 0) || db.prepare('SELECT * FROM gyms WHERE active=1 ORDER BY id LIMIT 1').get() || db.prepare('SELECT * FROM gyms ORDER BY id LIMIT 1').get();
  else { gym = db.prepare('SELECT * FROM gyms WHERE id=?').get(u.gym_id || 0); if (!gym || !gym.active) return res.status(403).json({ error: 'This gym is deactivated. Contact the platform administrator.' }); }
  req.user = u; req.gym = gym; req.gid = gym.id; next();
};
const allow = (...roles) => (req, res, next) => (req.user.role === 'Super Admin' || roles.includes(req.user.role)) ? next() : res.status(403).json({ error: 'Your role cannot do this.' });
const FRONT = ['Gym Owner', 'Manager', 'Receptionist'], FIN = ['Gym Owner', 'Manager', 'Accountant'], MGMT = ['Gym Owner', 'Manager'];
const A = (req, a, d) => audit(req.user, a, d, req.gid);
const KES = n => 'KES ' + Math.round(n).toLocaleString('en-KE');
const receipt = id => 'R' + (1000 + id);
const findMember = (code, gid) => db.prepare('SELECT * FROM members WHERE code=? AND gym_id=?').get(String(code || ''), gid) || fail(404, 'Member not found.');
const statusOf = m => m.suspended ? 'suspended' : m.frozen ? 'frozen' : m.expires < today() ? 'expired' : 'active';
const str = (v, min, max, label) => { v = String(v ?? '').trim(); if (v.length < min || v.length > max) fail(400, `${label} must be ${min}–${max} characters.`); return v; };
const optPhone = v => { v = String(v || '').trim(); if (v && !/^[0-9+ ]{7,15}$/.test(v)) fail(400, 'Phone number looks invalid.'); return v || null; };

// ---- auth
const tries = new Map();
app.post('/api/login', wrap((req, res) => {
  const now = Date.now(), t = (tries.get(req.ip) || []).filter(x => now - x < 9e5);
  if (t.length >= 10) fail(429, 'Too many attempts. Try again in 15 minutes.');
  const u = db.prepare('SELECT * FROM users WHERE email=? AND active=1').get(String(req.body.email || '').toLowerCase().trim());
  if (!u || !check(String(req.body.password || ''), u.pass_hash)) { t.push(now); tries.set(req.ip, t); audit(null, 'login.failed', String(req.body.email || '').slice(0, 80)); fail(401, 'Wrong email or password.'); }
  tries.delete(req.ip); audit(u, 'login', '', u.gym_id);
  res.json({ token: sign({ uid: u.id, exp: Date.now() + 12 * 3600e3 }) });
}));
app.get('/api/me', auth, wrap((req, res) => { const { id, name, email, role, member_id, trainer_id } = req.user; res.json({ id, name, email, role, member_id, trainer_id }); }));
app.post('/api/password', auth, wrap((req, res) => {
  if (!check(String(req.body.old || ''), req.user.pass_hash)) fail(400, 'Current password is wrong.');
  const n = String(req.body.new || ''); if (n.length < 10) fail(400, 'New password must be at least 10 characters.');
  db.prepare('UPDATE users SET pass_hash=? WHERE id=?').run(hash(n), req.user.id); A(req, 'password.change');
  res.json({ message: 'Password changed.' });
}));

// ---- everything the screen needs, filtered by role
const monthKeys = () => { const t = today(); let y = +t.slice(0, 4), m = +t.slice(5, 7); const o = []; for (let i = 5; i >= 0; i--) { let mm = m - i, yy = y; while (mm < 1) { mm += 12; yy--; } o.push(yy + '-' + String(mm).padStart(2, '0')); } return o; };
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const RANK = { 'Super Admin': 5, 'Gym Owner': 4, Manager: 3, Receptionist: 2, Trainer: 2, Accountant: 2, Member: 1 };
const creatable = r => Object.keys(RANK).filter(x => x !== 'Super Admin' && x !== 'Member' && (r === 'Super Admin' || RANK[x] < RANK[r]));
app.get('/api/bootstrap', auth, wrap((req, res) => {
  const u = req.user, r = u.role, g = req.gid, t0 = today(), mk = monthKeys(), cur = mk[5];
  const SA = r === 'Super Admin', fin = SA || FIN.includes(r), mg = SA || MGMT.includes(r), ops = SA || FRONT.includes(r);
  let where = ' WHERE m.gym_id=?', args = [g];
  if (r === 'Trainer') { where += ' AND m.trainer_id=?'; args.push(u.trainer_id); } else if (r === 'Member') { where += ' AND m.id=?'; args.push(u.member_id); }
  const open = new Set(db.prepare("SELECT a.member_id FROM attendance a JOIN members m ON m.id=a.member_id WHERE a.check_out IS NULL AND substr(a.check_in,1,10)=? AND m.gym_id=?").all(t0, g).map(x => x.member_id));
  const members = db.prepare('SELECT m.*,t.name AS trainer FROM members m LEFT JOIN trainers t ON t.id=m.trainer_id' + where + ' ORDER BY m.id DESC').all(...args)
    .map(m => ({ id: m.code, name: m.name, plan: m.plan, exp: m.expires, due: m.due, trainer: m.trainer || '—', joined: m.joined, frozen: !!m.frozen, suspended: !!m.suspended, att: open.has(m.id) }));
  let pay = [];
  if (r === 'Member') pay = db.prepare('SELECT p.*,m.code FROM payments p JOIN members m ON m.id=p.member_id WHERE p.member_id=? ORDER BY p.id DESC LIMIT 100').all(u.member_id);
  else if (ops || fin) pay = db.prepare('SELECT p.*,m.code FROM payments p JOIN members m ON m.id=p.member_id WHERE m.gym_id=? ORDER BY p.id DESC LIMIT 200').all(g);
  const sum = (sql, ...a) => db.prepare(sql).get(...a).s;
  const revSql = "SELECT COALESCE(SUM(p.amount),0) s FROM payments p JOIN members m ON m.id=p.member_id WHERE p.status='paid' AND m.gym_id=? AND substr(p.created_at,1,7)=?";
  const stats = fin ? { revenue: sum(revSql, g, cur), expenses: sum('SELECT COALESCE(SUM(amount),0) s FROM expenses WHERE gym_id=? AND substr(date,1,7)=?', g, cur) } : { revenue: 0, expenses: 0 };
  const series = fin ? { labels: mk.map(k => MON[+k.slice(5) - 1]), rev: mk.map(k => Math.round(sum(revSql, g, k) / 1000)), mem: mk.map(k => sum('SELECT COUNT(*) s FROM members WHERE gym_id=? AND joined<=?', g, k + '-31')) } : { labels: [], rev: [], mem: [] };
  const trainers = r === 'Member' ? [] : db.prepare(`SELECT t.id,t.name,t.commission,(SELECT COUNT(*) FROM sessions s WHERE s.trainer_id=t.id AND substr(s.date,1,7)=?) sess,(SELECT COUNT(*) FROM members m WHERE m.trainer_id=t.id) clients FROM trainers t WHERE t.gym_id=?` + (r === 'Trainer' ? ' AND t.id=?' : '')).all(...(r === 'Trainer' ? [cur, g, u.trainer_id] : [cur, g]))
    .map(t => ({ n: t.name, sess: t.sess, clients: t.clients, comm: t.sess * SESSION_FEE * t.commission }));
  const workouts = (r === 'Member') ? [] : db.prepare('SELECT w.*,m.name,m.code FROM workouts w JOIN members m ON m.id=w.member_id' + where + ' ORDER BY w.id').all(...args);
  const gm = req.gym;
  res.json({
    members, payments: pay.map(p => ({ id: receipt(p.id), m: p.code, plan: p.plan, amt: p.amount, how: p.method, date: p.created_at.slice(0, 10), status: p.status })),
    stats, series, workouts, trainers,
    expenses: fin ? db.prepare('SELECT item,amount,date FROM expenses WHERE gym_id=? AND substr(date,1,7)=? ORDER BY id DESC').all(g, cur) : [],
    stock: mg ? db.prepare('SELECT id,name n,qty q,min_qty min,price p FROM stock WHERE gym_id=? ORDER BY id').all(g) : [],
    equip: mg ? db.prepare('SELECT name n,status s,next_service next FROM equipment WHERE gym_id=? ORDER BY id').all(g) : [],
    measures: r === 'Member' ? db.prepare('SELECT date,weight FROM measurements WHERE member_id=? ORDER BY date').all(u.member_id) : [],
    bookings: r === 'Member' ? db.prepare('SELECT slot,created_at FROM bookings WHERE member_id=? ORDER BY id DESC LIMIT 10').all(u.member_id) : [],
    audit: mg ? db.prepare('SELECT user_name u,action a,detail d,at FROM audit WHERE gym_id=? ORDER BY id DESC LIMIT 100').all(g) : [],
    PLANS: Object.fromEntries(db.prepare('SELECT * FROM gym_plans WHERE gym_id=? AND active=1 ORDER BY price').all(g).map(p => [p.name, { p: p.price, days: p.days }])),
    gym: { id: gm.id, name: gm.name, address: gm.address, phone: gm.phone, email: gm.email, hours: gm.hours, capacity: gm.capacity, till: gm.till, footer: gm.footer },
    planRows: mg ? db.prepare('SELECT id,name,price,days,active FROM gym_plans WHERE gym_id=? ORDER BY price').all(g).map(p => ({ ...p, active: !!p.active })) : [],
    staff: mg ? db.prepare("SELECT id,name,email,role,active FROM users WHERE gym_id=? AND role!='Member' ORDER BY id").all(g).map(x => ({ ...x, active: !!x.active, manage: x.id !== u.id && (SA || RANK[x.role] < RANK[r]) })) : [],
    gyms: SA ? db.prepare('SELECT g.id,g.name,g.active,(SELECT COUNT(*) FROM members m WHERE m.gym_id=g.id) members FROM gyms g ORDER BY g.id').all().map(x => ({ ...x, active: !!x.active })) : [],
    creatable: mg ? creatable(r) : [] });
}));

// ---- members
app.post('/api/members', auth, allow(...FRONT), wrap((req, res) => {
  const name = str(req.body.name, 2, 80, 'Name'), phone = optPhone(req.body.phone), ec = String(req.body.emergency_contact || '').slice(0, 120) || null;
  const email = String(req.body.email || '').toLowerCase().trim() || null;
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail(400, 'Email looks invalid.');
  if (email && db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) fail(409, 'That email already has an account.');
  const P = db.prepare('SELECT * FROM gym_plans WHERE gym_id=? AND name=? AND active=1').get(req.gid, String(req.body.plan)) || fail(400, 'Choose a plan.');
  let code, temp = null;
  db.transaction(() => {
    const t = db.prepare('SELECT t.id FROM trainers t WHERE t.gym_id=? ORDER BY (SELECT COUNT(*) FROM members m WHERE m.trainer_id=t.id) LIMIT 1').get(req.gid);
    const i = db.prepare('INSERT INTO members(code,name,phone,email,emergency_contact,plan,expires,due,trainer_id,joined,gym_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
      .run('tmp' + crypto.randomBytes(4).toString('hex'), name, phone, email, ec, P.name, addDays(today(), P.days), P.price, (t && t.id) || null, today(), req.gid);
    code = 'M' + (100 + i.lastInsertRowid); db.prepare('UPDATE members SET code=? WHERE id=?').run(code, i.lastInsertRowid);
    if (email) { temp = crypto.randomBytes(6).toString('base64url'); db.prepare("INSERT INTO users(email,name,role,pass_hash,member_id,gym_id) VALUES(?,?,'Member',?,?,?)").run(email, name, hash(temp), i.lastInsertRowid, req.gid); }
  })();
  A(req, 'member.create', `${code} ${name}`);
  res.json({ long: !!temp, message: `${name} registered as ${code}. ${KES(P.price)} is due.` + (temp ? ` Portal login: ${email} / ${temp} (shown once).` : '') });
}));
app.patch('/api/members/:code', auth, allow(...FRONT), wrap((req, res) => {
  const m = findMember(req.params.code, req.gid), ch = [];
  for (const k of ['frozen', 'suspended']) if (typeof req.body[k] === 'boolean') { db.prepare(`UPDATE members SET ${k}=? WHERE id=?`).run(req.body[k] ? 1 : 0, m.id); ch.push(k + '=' + req.body[k]); }
  if (!ch.length) fail(400, 'Nothing to change.');
  A(req, 'member.update', `${m.code} ${ch.join(',')}`); res.json({ message: `${m.name} updated.` });
}));
app.post('/api/members/:code/renew', auth, allow(...FRONT), wrap((req, res) => {
  const m = findMember(req.params.code, req.gid), P = db.prepare('SELECT * FROM gym_plans WHERE gym_id=? AND name=?').get(req.gid, m.plan) || fail(400, 'This member’s plan no longer exists. Change it in Settings first.');
  const dc = Math.min(100, Math.max(0, +req.body.discount || 0)), amt = Math.round(P.price * (1 - dc / 100));
  const method = ['Cash', 'Bank'].includes(req.body.method) ? req.body.method : 'Cash';
  const exp = addDays(m.expires > today() ? m.expires : today(), P.days); let id;
  db.transaction(() => {
    db.prepare('UPDATE members SET expires=? WHERE id=?').run(exp, m.id);
    id = db.prepare("INSERT INTO payments(member_id,plan,amount,method,status,purpose,created_at,created_by) VALUES(?,?,?,?, 'paid','renewal',?,?)").run(m.id, m.plan, amt, method, new Date().toISOString(), req.user.id).lastInsertRowid;
  })();
  A(req, 'member.renew', `${m.code} to ${exp} ${KES(amt)} disc ${dc}%`);
  res.json({ message: `${m.name} renewed until ${exp}. Receipt ${receipt(id)} for ${KES(amt)} issued.` });
}));

// ---- attendance
app.post('/api/attendance/checkin', auth, allow(...FRONT), wrap((req, res) => {
  const m = findMember(req.body.member, req.gid), s = statusOf(m);
  if (s !== 'active') fail(403, `Entry denied: ${m.name} is ${s}. Renew at reception.`);
  if (db.prepare('SELECT 1 FROM attendance WHERE member_id=? AND check_out IS NULL').get(m.id)) fail(409, `${m.name} is already checked in.`);
  const inside = db.prepare('SELECT COUNT(*) c FROM attendance a JOIN members x ON x.id=a.member_id WHERE a.check_out IS NULL AND x.gym_id=?').get(req.gid).c;
  if (inside >= req.gym.capacity) fail(409, 'Gym is at capacity.');
  db.prepare('INSERT INTO attendance(member_id,check_in) VALUES(?,?)').run(m.id, new Date().toISOString());
  A(req, 'attendance.in', m.code); res.json({ message: `Welcome, ${m.name}. Checked in.` });
}));
app.post('/api/attendance/checkout', auth, allow(...FRONT), wrap((req, res) => {
  const m = findMember(req.body.member, req.gid);
  db.prepare('UPDATE attendance SET check_out=? WHERE member_id=? AND check_out IS NULL').run(new Date().toISOString(), m.id);
  A(req, 'attendance.out', m.code); res.json({ message: `${m.name} checked out.` });
}));

// ---- payments
const applyPaid = p => { db.prepare("UPDATE payments SET status='paid' WHERE id=?").run(p.id); if (p.purpose === 'balance') db.prepare('UPDATE members SET due=MAX(0,due-?) WHERE id=?').run(p.amount, p.member_id); };
app.post('/api/payments', auth, allow(...FRONT), wrap(async (req, res) => {
  const m = findMember(req.body.member, req.gid), amt = Math.round(+req.body.amount), method = req.body.method;
  if (!(amt >= 1 && amt <= 1000000)) fail(400, 'Enter an amount between 1 and 1,000,000.');
  if (!['M-Pesa', 'Cash', 'Bank'].includes(method)) fail(400, 'Choose a payment method.');
  const ins = (status, phone, ref) => db.prepare("INSERT INTO payments(member_id,plan,amount,method,status,purpose,reference,phone,created_at,created_by) VALUES(?,?,?,?,?, 'balance',?,?,?,?)").run(m.id, m.plan, amt, method, status, ref || null, phone || null, new Date().toISOString(), req.user.id).lastInsertRowid;
  const get = id => db.prepare('SELECT * FROM payments WHERE id=?').get(id);
  if (method !== 'M-Pesa') { const id = ins('pending'); applyPaid(get(id)); A(req, 'payment.' + method, `${m.code} ${KES(amt)}`); return res.json({ message: `Payment received. Receipt ${receipt(id)} issued.` }); }
  const phone = mpesa.normalize(req.body.phone) || fail(400, 'Enter a valid Safaricom number like 0712345678.');
  if (mpesa.enabled()) {
    const id = ins('pending', phone);
    try { const r = await mpesa.stkPush({ phone, amount: amt, ref: m.code }); db.prepare('UPDATE payments SET checkout_id=? WHERE id=?').run(r.CheckoutRequestID, id); }
    catch (e) { db.prepare("UPDATE payments SET status='failed' WHERE id=?").run(id); fail(502, 'M-Pesa: ' + e.message); }
    A(req, 'payment.mpesa.sent', `${m.code} ${KES(amt)}`);
    return res.json({ pending: true, message: `STK push sent to ${phone}. Ask the customer to enter their PIN.` });
  }
  if (PROD && process.env.MPESA_SIMULATE !== '1') fail(503, 'M-Pesa is not configured on this server.');
  const id = ins('pending', phone, 'SIMULATED'); applyPaid(get(id)); A(req, 'payment.mpesa.simulated', `${m.code} ${KES(amt)}`);
  res.json({ message: `M-Pesa is not configured, so this payment was simulated. Receipt ${receipt(id)}.` });
}));
app.post('/api/mpesa/callback/:secret', (req, res) => {
  const s = String(process.env.MPESA_CALLBACK_SECRET || ''), g = String(req.params.secret);
  if (!s || s.length !== g.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(g))) return res.sendStatus(403);
  try {
    const cb = req.body.Body.stkCallback, p = db.prepare("SELECT * FROM payments WHERE checkout_id=? AND status='pending'").get(cb.CheckoutRequestID);
    if (p) {
      if (cb.ResultCode === 0) {
        const items = Object.fromEntries((cb.CallbackMetadata?.Item || []).map(i => [i.Name, i.Value]));
        if (items.Amount != null && Math.round(+items.Amount) !== p.amount) audit(null, 'payment.mpesa.amount_mismatch', `${p.id} expected ${p.amount} got ${items.Amount}`);
        db.prepare('UPDATE payments SET reference=? WHERE id=?').run(items.MpesaReceiptNumber || null, p.id); applyPaid(p); audit(null, 'payment.mpesa.paid', `${receipt(p.id)} ${items.MpesaReceiptNumber || ''}`);
      } else { db.prepare("UPDATE payments SET status='failed' WHERE id=?").run(p.id); audit(null, 'payment.mpesa.failed', `${receipt(p.id)} ${cb.ResultDesc || ''}`.slice(0, 200)); }
    }
  } catch (e) { console.error('callback', e.message); }
  res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
});

// ---- finance, stock, training
app.post('/api/expenses', auth, allow(...FIN), wrap((req, res) => {
  const item = str(req.body.item, 2, 80, 'Item'), amt = Math.round(+req.body.amount);
  if (!(amt >= 1 && amt <= 1e7)) fail(400, 'Enter a valid amount.');
  db.prepare('INSERT INTO expenses(item,amount,date,gym_id) VALUES(?,?,?,?)').run(item, amt, today(), req.gid); A(req, 'expense.add', `${item} ${KES(amt)}`); res.json({ message: 'Expense recorded.' });
}));
app.post('/api/stock/:id/restock', auth, allow(...MGMT), wrap((req, res) => {
  const q = Math.round(+req.body.qty); if (!(q >= 1 && q <= 1000)) fail(400, 'Quantity must be 1–1000.');
  const r = db.prepare('UPDATE stock SET qty=qty+? WHERE id=? AND gym_id=?').run(q, +req.params.id, req.gid); if (!r.changes) fail(404, 'Item not found.');
  A(req, 'stock.restock', `#${req.params.id} +${q}`); res.json({ message: 'Stock updated.' });
}));
app.post('/api/sessions', auth, allow(...FRONT, 'Trainer'), wrap((req, res) => {
  const m = findMember(req.body.member, req.gid);
  if (req.user.role === 'Trainer' && m.trainer_id !== req.user.trainer_id) fail(403, 'That member is not assigned to you.');
  if (!m.trainer_id) fail(400, 'Member has no trainer assigned.');
  db.prepare('INSERT INTO sessions(trainer_id,member_id,date) VALUES(?,?,?)').run(m.trainer_id, m.id, today()); A(req, 'session.log', m.code); res.json({ message: `Session logged for ${m.name}.` });
}));

// ---- member portal
app.post('/api/measurements', auth, allow('Member'), wrap((req, res) => {
  const w = +req.body.weight; if (!(w >= 20 && w <= 400)) fail(400, 'Enter a weight between 20 and 400 kg.');
  db.prepare('DELETE FROM measurements WHERE member_id=? AND date=?').run(req.user.member_id, today());
  db.prepare('INSERT INTO measurements(member_id,date,weight) VALUES(?,?,?)').run(req.user.member_id, today(), w); res.json({ message: 'Weight logged.' });
}));
app.post('/api/bookings', auth, allow('Member'), wrap((req, res) => {
  const slot = str(req.body.slot, 3, 40, 'Slot'), m = db.prepare('SELECT * FROM members WHERE id=?').get(req.user.member_id);
  if (statusOf(m) !== 'active') fail(403, 'Your membership is not active. Please renew at reception.');
  db.prepare('INSERT INTO bookings(member_id,trainer_id,slot,created_at) VALUES(?,?,?,?)').run(m.id, m.trainer_id, slot, new Date().toISOString());
  A(req, 'booking.create', slot); res.json({ message: `Session booked: ${slot}.` });
}));


// ---- settings: gym details, plans, staff, gyms
const tempPw = () => crypto.randomBytes(6).toString('base64url');
const str0 = (v, max) => { v = String(v ?? '').trim(); if (v.length > max) fail(400, 'Text is too long.'); return v || null; };
const mail = v => { v = String(v || '').toLowerCase().trim(); if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v) || v.length > 120) fail(400, 'Enter a valid email address.'); return v; };
app.patch('/api/gym', auth, allow('Gym Owner'), wrap((req, res) => {
  const b = req.body, cap = Math.round(+b.capacity);
  if (!(cap >= 1 && cap <= 5000)) fail(400, 'Capacity must be between 1 and 5000.');
  const em = str0(b.email, 120); if (em) mail(em);
  db.prepare('UPDATE gyms SET name=?,address=?,phone=?,email=?,hours=?,capacity=?,till=?,footer=? WHERE id=?')
    .run(str(b.name, 2, 80, 'Gym name'), str0(b.address, 160), optPhone(b.phone), em, str0(b.hours, 120), cap, str0(b.till, 30), str0(b.footer, 160), req.gid);
  A(req, 'gym.update', String(b.name).slice(0, 80)); res.json({ message: 'Gym details saved.' });
}));
app.post('/api/plans', auth, allow('Gym Owner'), wrap((req, res) => {
  const name = str(req.body.name, 2, 30, 'Plan name'), price = Math.round(+req.body.price), days = Math.round(+req.body.days);
  if (!(price >= 1 && price <= 1e6)) fail(400, 'Price must be between 1 and 1,000,000.');
  if (!(days >= 1 && days <= 3650)) fail(400, 'Days must be between 1 and 3650.');
  if (db.prepare('SELECT 1 FROM gym_plans WHERE gym_id=? AND name=?').get(req.gid, name)) fail(409, 'A plan with that name already exists.');
  db.prepare('INSERT INTO gym_plans(gym_id,name,price,days) VALUES(?,?,?,?)').run(req.gid, name, price, days);
  A(req, 'plan.create', `${name} ${KES(price)}/${days}d`); res.json({ message: `Plan ${name} added.` });
}));
app.patch('/api/plans/:id', auth, allow('Gym Owner'), wrap((req, res) => {
  const p = db.prepare('SELECT * FROM gym_plans WHERE id=? AND gym_id=?').get(+req.params.id, req.gid) || fail(404, 'Plan not found.');
  const price = req.body.price === undefined ? p.price : Math.round(+req.body.price), days = req.body.days === undefined ? p.days : Math.round(+req.body.days);
  const active = typeof req.body.active === 'boolean' ? (req.body.active ? 1 : 0) : p.active;
  if (!(price >= 1 && price <= 1e6) || !(days >= 1 && days <= 3650)) fail(400, 'Check the price (1–1,000,000) and days (1–3650).');
  db.prepare('UPDATE gym_plans SET price=?,days=?,active=? WHERE id=?').run(price, days, active, p.id);
  A(req, 'plan.update', `${p.name} ${KES(price)}/${days}d active=${active}`); res.json({ message: `Plan ${p.name} updated. Existing members keep their current dates.` });
}));
const staffTarget = req => {
  const t = db.prepare("SELECT * FROM users WHERE id=? AND gym_id=? AND role NOT IN ('Member','Super Admin')").get(+req.params.id, req.gid) || fail(404, 'Staff member not found.');
  if (t.id === req.user.id) fail(400, 'You cannot change your own account here.');
  if (req.user.role !== 'Super Admin' && RANK[t.role] >= RANK[req.user.role]) fail(403, 'You cannot manage that role.');
  return t;
};
app.post('/api/staff', auth, allow(...MGMT), wrap((req, res) => {
  const name = str(req.body.name, 2, 80, 'Name'), email = mail(req.body.email), role = String(req.body.role);
  if (!creatable(req.user.role).includes(role)) fail(403, 'You cannot create that role.');
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) fail(409, 'That email already has an account.');
  const temp = tempPw();
  db.transaction(() => {
    const tid = role === 'Trainer' ? db.prepare('INSERT INTO trainers(name,gym_id) VALUES(?,?)').run(name, req.gid).lastInsertRowid : null;
    db.prepare('INSERT INTO users(email,name,role,pass_hash,trainer_id,gym_id) VALUES(?,?,?,?,?,?)').run(email, name, role, hash(temp), tid, req.gid);
  })();
  A(req, 'staff.create', `${email} as ${role}`); res.json({ long: true, message: `${name} added as ${role}. Login: ${email} / ${temp} (shown once).` });
}));
app.patch('/api/staff/:id', auth, allow(...MGMT), wrap((req, res) => {
  const t = staffTarget(req); if (typeof req.body.active !== 'boolean') fail(400, 'Nothing to change.');
  db.prepare('UPDATE users SET active=? WHERE id=?').run(req.body.active ? 1 : 0, t.id);
  A(req, req.body.active ? 'staff.activate' : 'staff.deactivate', t.email); res.json({ message: `${t.name} ${req.body.active ? 'activated' : 'deactivated'}.` });
}));
app.post('/api/staff/:id/reset-password', auth, allow(...MGMT), wrap((req, res) => {
  const t = staffTarget(req), temp = tempPw();
  db.prepare('UPDATE users SET pass_hash=? WHERE id=?').run(hash(temp), t.id); A(req, 'staff.reset_password', t.email);
  res.json({ long: true, message: `New password for ${t.email}: ${temp} (shown once).` });
}));
app.post('/api/gyms', auth, allow(), wrap((req, res) => {
  const b = req.body, name = str(b.name, 2, 80, 'Gym name'), oname = str(b.owner_name, 2, 80, 'Owner name'), oemail = mail(b.owner_email);
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(oemail)) fail(409, 'That owner email already has an account.');
  const cap = b.capacity ? Math.round(+b.capacity) : 40; if (!(cap >= 1 && cap <= 5000)) fail(400, 'Capacity must be between 1 and 5000.');
  const temp = tempPw(); let gid;
  db.transaction(() => {
    gid = createGym({ name, address: str0(b.address, 160), phone: optPhone(b.phone), capacity: cap });
    db.prepare("INSERT INTO users(email,name,role,pass_hash,gym_id) VALUES(?,?,'Gym Owner',?,?)").run(oemail, oname, hash(temp), gid);
  })();
  audit(req.user, 'gym.create', name, gid); res.json({ long: true, gymId: gid, message: `${name} created. Owner login: ${oemail} / ${temp} (shown once). Use the switcher to open it.` });
}));
app.patch('/api/gyms/:id', auth, allow(), wrap((req, res) => {
  const g = db.prepare('SELECT * FROM gyms WHERE id=?').get(+req.params.id) || fail(404, 'Gym not found.');
  if (typeof req.body.active !== 'boolean') fail(400, 'Nothing to change.');
  if (!req.body.active && !db.prepare('SELECT 1 FROM gyms WHERE active=1 AND id!=?').get(g.id)) fail(400, 'At least one gym must stay active.');
  db.prepare('UPDATE gyms SET active=? WHERE id=?').run(req.body.active ? 1 : 0, g.id); audit(req.user, req.body.active ? 'gym.activate' : 'gym.deactivate', g.name, g.id);
  res.json({ message: `${g.name} ${req.body.active ? 'activated' : 'deactivated'}.` });
}));

app.get('/healthz', (q, r) => r.send('ok'));
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
const port = +process.env.PORT || 3000;
if (require.main === module) app.listen(port, () => console.log('FindFit running on http://localhost:' + port));
module.exports = app;
