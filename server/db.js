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

db.exec(`
CREATE TABLE IF NOT EXISTS plans(name TEXT PRIMARY KEY, price INTEGER NOT NULL, days INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trainers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, commission REAL NOT NULL DEFAULT 0.4);
CREATE TABLE IF NOT EXISTS members(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, phone TEXT, email TEXT,
  emergency_contact TEXT, medical_notes TEXT, plan TEXT NOT NULL REFERENCES plans(name),
  expires TEXT NOT NULL, due INTEGER NOT NULL DEFAULT 0, trainer_id INTEGER REFERENCES trainers(id),
  joined TEXT NOT NULL, frozen INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
  pass_hash TEXT NOT NULL, member_id INTEGER REFERENCES members(id), trainer_id INTEGER REFERENCES trainers(id),
  active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), check_in TEXT NOT NULL, check_out TEXT);
CREATE TABLE IF NOT EXISTS payments(
  id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), plan TEXT, amount INTEGER NOT NULL,
  method TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'paid', purpose TEXT NOT NULL DEFAULT 'balance',
  reference TEXT, phone TEXT, checkout_id TEXT, created_at TEXT NOT NULL, created_by INTEGER);
CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY, item TEXT NOT NULL, amount INTEGER NOT NULL, date TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL, min_qty INTEGER NOT NULL, price INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS equipment(id INTEGER PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL, next_service TEXT);
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, trainer_id INTEGER NOT NULL REFERENCES trainers(id), member_id INTEGER NOT NULL REFERENCES members(id), date TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS workouts(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), goal TEXT, plan TEXT, progress INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS measurements(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), date TEXT NOT NULL, weight REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), trainer_id INTEGER, slot TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, user_name TEXT, action TEXT NOT NULL, detail TEXT, at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pay_member ON payments(member_id);
CREATE INDEX IF NOT EXISTS idx_pay_created ON payments(created_at);
CREATE INDEX IF NOT EXISTS idx_att_member ON attendance(member_id, check_out);
CREATE INDEX IF NOT EXISTS idx_sess_trainer ON sessions(trainer_id, date);
`);
const ip = db.prepare('INSERT OR IGNORE INTO plans(name,price,days) VALUES(?,?,?)');
[['Daily', 300, 1], ['Weekly', 1500, 7], ['Monthly', 4500, 30], ['Student', 3000, 30], ['Premium', 7500, 30], ['Annual', 45000, 365]].forEach(p => ip.run(...p));

const today = () => new Date().toLocaleDateString('sv-SE', { timeZone: process.env.TZ });
const addDays = (s, n) => { const d = new Date(s + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
const audit = (u, action, detail = '') =>
  db.prepare('INSERT INTO audit(user_id,user_name,action,detail,at) VALUES(?,?,?,?,?)').run(u ? u.id : null, u ? u.name : 'system', action, detail, new Date().toISOString());
const hash = pw => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + crypto.scryptSync(pw, s, 64).toString('hex'); };
const check = (pw, h) => { const [s, k] = String(h).split(':'); const d = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64), kb = Buffer.from(k, 'hex'); return d.length === kb.length && crypto.timingSafeEqual(d, kb); };
const ROLES = ['Super Admin', 'Gym Owner', 'Manager', 'Receptionist', 'Trainer', 'Accountant', 'Member'];
module.exports = { db, today, addDays, audit, hash, check, ROLES };
