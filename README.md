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

## Gyms and settings
- **Super Admin** adds gyms (Settings → Add a gym). Each gym gets its own members, plans, staff, stock, expenses and audit log, plus a
  Gym Owner login (temporary password shown once). A switcher in the sidebar moves between gyms. Gyms can be deactivated; their users are then locked out.
- **Gym Owner** (or Super Admin) edits the gym's details (name, address, phone, email, opening hours, capacity, M-Pesa till, receipt footer)
  and its membership plans (add, reprice, hide). Receipts can be printed with these details.
- **Staff:** owners add Managers, Receptionists, Trainers and Accountants; managers add the last three. Owners/managers can reset passwords and deactivate
  staff below their own level.
- Databases created by the single-gym version are upgraded automatically on first start (existing data becomes gym #1).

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
Consolidated cross-gym reports, SMS/WhatsApp/email sending, QR/card scanner hardware input, class booking calendar, payroll,
CRM/leads and marketing, equipment status editing, scheduled backups, PostgreSQL. `demo/index.html` is the old
standalone prototype with fake in-memory data.
