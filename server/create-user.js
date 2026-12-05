// usage: npm run create-user -- email "Full Name" Role password [trainerId | memberCode]
const { db, hash, audit, ROLES } = require('./db');
const [email, name, role, password, link] = process.argv.slice(2);
if (!email || !name || !ROLES.includes(role) || !password || password.length < 10) {
  console.error('Usage: npm run create-user -- email "Full Name" Role password(min 10 chars) [trainerId|memberCode]\nRoles: ' + ROLES.join(', '));
  process.exit(1);
}
let member = null, trainer = null;
if (role === 'Member') { member = db.prepare('SELECT id FROM members WHERE code=?').get(link || ''); if (!member) { console.error('Member needs a valid member code, e.g. M101'); process.exit(1); } }
if (role === 'Trainer') { trainer = db.prepare('SELECT id FROM trainers WHERE id=?').get(+link || 0); if (!trainer) { console.error('Trainer needs a valid trainer id'); process.exit(1); } }
db.prepare('INSERT INTO users(email,name,role,pass_hash,member_id,trainer_id,gym_id) VALUES(?,?,?,?,?,?,?)')
  .run(email.toLowerCase(), name, role, hash(password), member && member.id, trainer && trainer.id, role === 'Super Admin' ? null : (+process.env.GYM_ID || 1));
audit(null, 'user.create', email + ' as ' + role);
console.log('Created ' + role + ' ' + email);
