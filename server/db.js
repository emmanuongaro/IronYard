process.env.TZ = process.env.TZ || 'Africa/Nairobi';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite'); // built into Node 22.5+, no native build needed
const file = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'findfit.db');
fs.mkdirSync(path.dirname(file), { recursive: true });
const raw = new DatabaseSync(file);
raw.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
const db = {
  exec: s => raw.exec(s),
  prepare: s => raw.prepare(s),
  transaction: fn => (...a) => { raw.exec('BEGIN'); try { const r = fn(...a); raw.exec('COMMIT'); return r; } catch (e) { raw.exec('ROLLBACK'); throw e; } }
};
const membersDdl = (name, ine = '') => `CREATE TABLE ${ine}${name}(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, phone TEXT, email TEXT,
  emergency_contact TEXT, medical_notes TEXT, plan TEXT NOT NULL, expires TEXT NOT NULL, due INTEGER NOT NULL DEFAULT 0,
  trainer_id INTEGER REFERENCES trainers(id), joined TEXT NOT NULL, frozen INTEGER NOT NULL DEFAULT 0,
  suspended INTEGER NOT NULL DEFAULT 0, gym_id INTEGER NOT NULL DEFAULT 1)`;

db.exec(`
CREATE TABLE IF NOT EXISTS gyms(id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT, phone TEXT, email TEXT, hours TEXT,
  capacity INTEGER NOT NULL DEFAULT 40, till TEXT, footer TEXT, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gym_plans(id INTEGER PRIMARY KEY, gym_id INTEGER NOT NULL, name TEXT NOT NULL, price INTEGER NOT NULL, days INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, UNIQUE(gym_id, name));
CREATE TABLE IF NOT EXISTS trainers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, commission REAL NOT NULL DEFAULT 0.4, gym_id INTEGER NOT NULL DEFAULT 1);
${membersDdl('members', 'IF NOT EXISTS ')};
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
  pass_hash TEXT NOT NULL, member_id INTEGER REFERENCES members(id), trainer_id INTEGER REFERENCES trainers(id),
  active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, gym_id INTEGER);
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), check_in TEXT NOT NULL, check_out TEXT);
CREATE TABLE IF NOT EXISTS payments(
  id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), plan TEXT, amount INTEGER NOT NULL,
  method TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'paid', purpose TEXT NOT NULL DEFAULT 'balance',
  reference TEXT, phone TEXT, checkout_id TEXT, created_at TEXT NOT NULL, created_by INTEGER);
CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY, item TEXT NOT NULL, amount INTEGER NOT NULL, date TEXT NOT NULL, gym_id INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL, min_qty INTEGER NOT NULL, price INTEGER NOT NULL, gym_id INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS equipment(id INTEGER PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL, next_service TEXT, gym_id INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, trainer_id INTEGER NOT NULL REFERENCES trainers(id), member_id INTEGER NOT NULL REFERENCES members(id), date TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS workouts(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), goal TEXT, plan TEXT, progress INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS measurements(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), date TEXT NOT NULL, weight REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), trainer_id INTEGER, slot TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, user_name TEXT, action TEXT NOT NULL, detail TEXT, at TEXT NOT NULL, gym_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_pay_member ON payments(member_id);
CREATE INDEX IF NOT EXISTS idx_pay_created ON payments(created_at);
CREATE INDEX IF NOT EXISTS idx_att_member ON attendance(member_id, check_out);
CREATE INDEX IF NOT EXISTS idx_sess_trainer ON sessions(trainer_id, date);
`);

// ---- migration from the single-gym version (safe to run every start)
const hasCol = (t, c) => raw.prepare(`PRAGMA table_info(${t})`).all().some(x => x.name === c);
const addCol = (t, c, def) => { if (!hasCol(t, c)) raw.exec(`ALTER TABLE ${t} ADD COLUMN ${c} ${def}`); };
['members', 'trainers', 'expenses', 'stock', 'equipment'].forEach(t => addCol(t, 'gym_id', 'INTEGER NOT NULL DEFAULT 1'));
addCol('users', 'gym_id', 'INTEGER'); addCol('audit', 'gym_id', 'INTEGER');

const DEFAULT_PLANS = [['Daily', 300, 1], ['Weekly', 1500, 7], ['Monthly', 4500, 30], ['Student', 3000, 30], ['Premium', 7500, 30], ['Annual', 45000, 365]];
function createGym(f = {}) {
  const id = db.prepare('INSERT INTO gyms(name,address,phone,email,hours,capacity,till,footer,created_at) VALUES(?,?,?,?,?,?,?,?,?)')
    .run(f.name || 'My Gym', f.address || null, f.phone || null, f.email || null, f.hours || null, f.capacity || +process.env.GYM_CAPACITY || 40, f.till || null, f.footer || null, new Date().toISOString()).lastInsertRowid;
  DEFAULT_PLANS.forEach(p => db.prepare('INSERT INTO gym_plans(gym_id,name,price,days) VALUES(?,?,?,?)').run(id, ...p));
  return id;
}
if (!db.prepare('SELECT COUNT(*) c FROM gyms').get().c) createGym({ name: 'My Gym' });
db.prepare("UPDATE users SET gym_id=1 WHERE gym_id IS NULL AND role!='Super Admin'").run();

if (raw.prepare('PRAGMA foreign_key_list(members)').all().some(f => f.table === 'plans')) { // old FK to plans(name) blocks custom plans
  raw.exec('PRAGMA foreign_keys = OFF; BEGIN');
  try {
    raw.exec(membersDdl('members_new'));
    raw.exec('INSERT INTO members_new SELECT id,code,name,phone,email,emergency_contact,medical_notes,plan,expires,due,trainer_id,joined,frozen,suspended,gym_id FROM members');
    raw.exec('DROP TABLE members; ALTER TABLE members_new RENAME TO members; COMMIT');
  } catch (e) { raw.exec('ROLLBACK'); throw e; }
  raw.exec('PRAGMA foreign_keys = ON');
}
if (raw.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='plans'").get()) {
  raw.exec('INSERT OR REPLACE INTO gym_plans(gym_id,name,price,days) SELECT 1,name,price,days FROM plans; DROP TABLE plans;');
}

const today = () => new Date().toLocaleDateString('sv-SE', { timeZone: process.env.TZ });
const addDays = (s, n) => { const d = new Date(s + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
const audit = (u, action, detail = '', gid) =>
  db.prepare('INSERT INTO audit(user_id,user_name,action,detail,at,gym_id) VALUES(?,?,?,?,?,?)')
    .run(u ? u.id : null, u ? u.name : 'system', action, detail, new Date().toISOString(), gid ?? (u ? u.gym_id : null) ?? null);
const hash = pw => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + crypto.scryptSync(pw, s, 64).toString('hex'); };
const check = (pw, h) => { const [s, k] = String(h).split(':'); const d = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64), kb = Buffer.from(k, 'hex'); return d.length === kb.length && crypto.timingSafeEqual(d, kb); };
const ROLES = ['Super Admin', 'Gym Owner', 'Manager', 'Receptionist', 'Trainer', 'Accountant', 'Member'];
module.exports = { db, today, addDays, audit, hash, check, ROLES, createGym };
