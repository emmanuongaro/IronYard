# FindFit Gym Manager

Gym management system: members, memberships, attendance with entry blocking, trainers and workout plans,
payments (cash, bank, M-Pesa STK push), expenses, inventory, member portal, role-based access and an audit log.

**Stack:** Node.js + Express, SQLite (`node:sqlite`), plain HTML/JS front end served from `public/`.

## Run it
Needs Node.js 22.5 or newer (uses the built-in SQLite, so nothing to compile).
```bash
npm install
npm run seed      # optional: demo data + demo logins (prints a random password)
npm start         # http://localhost:3000
```
Without the seed, the first start creates `admin@findfit.local` (or `ADMIN_EMAIL`) and prints a one-time password.
Copy `.env.example` to `.env` settings into your host's environment variables.

## Roles
Super Admin, Gym Owner, Manager, Receptionist, Trainer, Accountant, Member. Permissions are enforced on the server
(see `server/index.js`), not just hidden in the UI. Trainers see only their own clients; members see only their own record.
Create more users with `npm run create-user -- email "Full Name" Role password [trainerId|memberCode]`.
Registering a member with an email also creates their portal login (temporary password is shown once).

## M-Pesa
Set the `MPESA_*` variables from your Safaricom Daraja app. The server sends an STK push and marks the payment paid only when
Safaricom's callback arrives at `/api/mpesa/callback/<MPESA_CALLBACK_SECRET>`. With no credentials, payments are
simulated outside production, and refused in production. The Daraja flow has not been tested against Safaricom's live
or sandbox servers yet: test it in the sandbox first.

## Deploy
Needs a host that runs Node and has a **persistent disk** for the SQLite file (Render, Railway, Fly.io, a VPS).
It will not work on Vercel/serverless, where the filesystem is not persistent. A `Dockerfile` is included.
Set `NODE_ENV=production` and `JWT_SECRET`, serve over HTTPS, and back up `data/findfit.db` regularly.

## Not built yet
Multi-branch, SMS/WhatsApp/email sending, QR/card scanner hardware input, class booking calendar, payroll,
CRM/leads and marketing, equipment status editing, scheduled backups, PostgreSQL. `demo/index.html` is the old
standalone prototype with fake in-memory data.
