// Safaricom Daraja STK push (Lipa na M-Pesa Online). Needs real credentials from developer.safaricom.co.ke.
const E = process.env;
const BASE = E.MPESA_ENV === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke';
const enabled = () => !!(E.MPESA_CONSUMER_KEY && E.MPESA_CONSUMER_SECRET && E.MPESA_SHORTCODE && E.MPESA_PASSKEY && E.MPESA_CALLBACK_URL && E.MPESA_CALLBACK_SECRET);
const normalize = p => {
  const s = String(p || '').replace(/[\s+-]/g, '');
  if (/^0[17]\d{8}$/.test(s)) return '254' + s.slice(1);
  if (/^254[17]\d{8}$/.test(s)) return s;
  return null;
};
async function token() {
  const r = await fetch(BASE + '/oauth/v1/generate?grant_type=client_credentials', {
    headers: { Authorization: 'Basic ' + Buffer.from(E.MPESA_CONSUMER_KEY + ':' + E.MPESA_CONSUMER_SECRET).toString('base64') } });
  if (!r.ok) throw new Error('M-Pesa authentication failed');
  return (await r.json()).access_token;
}
async function stkPush({ phone, amount, ref }) {
  const ts = new Date().toLocaleString('sv-SE', { timeZone: 'Africa/Nairobi' }).replace(/\D/g, '').slice(0, 14);
  const password = Buffer.from(E.MPESA_SHORTCODE + E.MPESA_PASSKEY + ts).toString('base64');
  const r = await fetch(BASE + '/mpesa/stkpush/v1/processrequest', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + await token(), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      BusinessShortCode: E.MPESA_SHORTCODE, Password: password, Timestamp: ts,
      TransactionType: E.MPESA_TXN_TYPE || 'CustomerPayBillOnline', Amount: amount, PartyA: phone,
      PartyB: E.MPESA_SHORTCODE, PhoneNumber: phone,
      CallBackURL: E.MPESA_CALLBACK_URL.replace(/\/$/, '') + '/' + E.MPESA_CALLBACK_SECRET,
      AccountReference: String(ref).slice(0, 12), TransactionDesc: 'Gym payment' }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.ResponseCode !== '0') throw new Error(j.errorMessage || j.CustomerMessage || 'M-Pesa request failed');
  return j;
}
module.exports = { enabled, normalize, stkPush };
