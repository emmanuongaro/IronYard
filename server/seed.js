// Demo data for trying the system. Do NOT run against a real gym's database.
const crypto = require('crypto');
const { db, today, addDays, hash, audit } = require('./db');
if (db.prepare('SELECT COUNT(*) c FROM members').get().c) { console.log('Members already exist, seed skipped.'); process.exit(0); }
const T = today(), pw = process.env.SEED_PASSWORD || crypto.randomBytes(7).toString('base64url');
db.prepare('UPDATE gyms SET name=?,address=?,phone=?,hours=?,till=? WHERE id=1').run('FindFit Demo Gym', 'Kenyatta Avenue, Nairobi', '0711 000 000', 'Mon–Fri 5:30am–10pm, Sat–Sun 7am–6pm', '000000');
const tr = ['Brian Otieno', 'Mercy Wanjiru', 'Kevin Mutua'].map(n => db.prepare('INSERT INTO trainers(name,gym_id) VALUES(?,1)').run(n).lastInsertRowid);
const price = n => db.prepare('SELECT price FROM gym_plans WHERE gym_id=1 AND name=?').get(n).price;
const M = [['Akinyi Odhiambo', 'Premium', 40, 0, 0], ['Peter Kamau', 'Monthly', 12, 0, 1], ['Faith Chebet', 'Student', 3, 0, 2], ['Dennis Ouma', 'Monthly', -6, 1500, 0], ['Lucy Njeri', 'Annual', 210, 0, 1], ['Samuel Kiptoo', 'Weekly', -2, 0, 2], ['Joyce Atieno', 'Premium', 20, 0, 0], ['Hassan Ali', 'Monthly', -15, 4500, 1], ['Grace Mwende', 'Student', 25, 0, 2], ['Collins Rotich', 'Monthly', 6, 0, 0]];
const ids = M.map((m, i) => {
  const r = db.prepare('INSERT INTO members(code,name,phone,email,plan,expires,due,trainer_id,joined) VALUES(?,?,?,?,?,?,?,?,?)')
    .run('tmp' + i, m[0], '0711000' + (100 + i), i === 0 ? 'member@findfit.local' : null, m[1], addDays(T, m[2]), m[3], tr[m[4]], addDays(T, -(i * 17 + 5)));
  db.prepare('UPDATE members SET code=? WHERE id=?').run('M' + (100 + r.lastInsertRowid), r.lastInsertRowid);
  return r.lastInsertRowid;
});
const P = ['Monthly', 'Premium', 'Student'];
for (let mb = 5; mb >= 0; mb--) for (let k = 0; k < 4 + (5 - mb); k++) {
  const plan = P[(k + mb) % 3];
  db.prepare("INSERT INTO payments(member_id,plan,amount,method,status,purpose,created_at) VALUES(?,?,?,?, 'paid','renewal',?)")
    .run(ids[(k + mb) % 10], plan, price(plan), ['M-Pesa', 'Cash', 'Bank'][k % 3], addDays(T, -(mb * 30 + k * 3 + 1)) + 'T09:00:00.000Z');
}
[['Rent', 90000], ['Salaries', 140000], ['Utilities', 32000], ['Equipment repairs', 18000]].forEach(e => db.prepare('INSERT INTO expenses(item,amount,date) VALUES(?,?,?)').run(e[0], e[1], T));
[['Whey protein 2kg', 14, 5, 6500], ['Gym towel', 4, 8, 800], ['Shaker bottle', 22, 6, 600], ['Resistance bands', 3, 5, 1200]].forEach(s => db.prepare('INSERT INTO stock(name,qty,min_qty,price) VALUES(?,?,?,?)').run(...s));
[['Treadmill T1', 'Working', '12 Dec'], ['Leg press', 'Service due', '7 Dec'], ['Spin bike 3', 'Working', '20 Jan'], ['Cable machine', 'Out of order', 'Awaiting part']].forEach(e => db.prepare('INSERT INTO equipment(name,status,next_service) VALUES(?,?,?)').run(...e));
[46, 38, 27].forEach((n, t) => { const mine = ids.filter((_, i) => M[i][4] === t); for (let i = 0; i < n; i++) db.prepare('INSERT INTO sessions(trainer_id,member_id,date) VALUES(?,?,?)').run(tr[t], mine[i % mine.length], T.slice(0, 8) + '01'); });
[['Fat loss', '4-day split', 70], ['Muscle gain', 'Push/pull/legs', 45], ['Endurance', '5k builder', 82], ['Strength', '5x5', 30], ['Mobility', 'Yoga + core', 60]].forEach((w, i) => db.prepare('INSERT INTO workouts(member_id,goal,plan,progress) VALUES(?,?,?,?)').run(ids[i], ...w));
[84, 83, 82, 81.2, 80.5, 79.6].forEach((w, i) => db.prepare('INSERT INTO measurements(member_id,date,weight) VALUES(?,?,?)').run(ids[0], addDays(T, -(5 - i) * 28), w));
[0, 1, 4, 6, 9].forEach(i => db.prepare('INSERT INTO attendance(member_id,check_in) VALUES(?,?)').run(ids[i], new Date().toISOString()));
[['admin@findfit.local', 'Admin', 'Super Admin'], ['owner@findfit.local', 'Wanjiku Owner', 'Gym Owner'], ['manager@findfit.local', 'Manager', 'Manager'], ['reception@findfit.local', 'Reception', 'Receptionist'], ['trainer@findfit.local', 'Brian Otieno', 'Trainer'], ['accountant@findfit.local', 'Accountant', 'Accountant'], ['member@findfit.local', 'Akinyi Odhiambo', 'Member']]
  .forEach(([e, n, r]) => db.prepare('INSERT OR IGNORE INTO users(email,name,role,pass_hash,member_id,trainer_id,gym_id) VALUES(?,?,?,?,?,?,?)').run(e, n, r, hash(pw), r === 'Member' ? ids[0] : null, r === 'Trainer' ? tr[0] : null, r === 'Super Admin' ? null : 1));
audit(null, 'seed', 'demo data loaded');
console.log('Demo data loaded.\nLogins: admin@ owner@ manager@ reception@ trainer@ accountant@ member@  (all @findfit.local)\nPassword for all: ' + pw);
