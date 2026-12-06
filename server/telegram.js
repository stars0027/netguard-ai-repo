'use strict';
// Telegram: instant alerts with inline Block / Ignore buttons. The bot token stays on the server (TELEGRAM_BOT_TOKEN).
// Users link their own chat with a one-time code; there is no shared chat. Webhook calls are verified with a secret.
const crypto = require('node:crypto');
const { db } = require('./db');
const engine = require('./engine');
const { getSettings } = require('./settings');

const API = () => (process.env.TELEGRAM_API || 'https://api.telegram.org').replace(/\/$/, '');
const token = () => process.env.TELEGRAM_BOT_TOKEN || '';
const ready = () => !!token();
const secret = () => crypto.createHash('sha256').update('ng-tg|' + token()).digest('hex').slice(0, 32);
const codes = new Map(); // one-time link codes -> { userId, exp }
let botName = null;
const now = () => Date.now();

async function call(method, body) {
  const r = await fetch(`${API()}/bot${token()}/${method}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}), signal: AbortSignal.timeout(8000) });
  const j = await r.json().catch(() => ({}));
  if (!j.ok) throw new Error('telegram: ' + (j.description || r.status));
  return j.result;
}
async function username() { if (!botName) botName = (await call('getMe')).username; return botName; }

async function newLink(userId) {
  if (!ready()) return { configured: false };
  const code = crypto.randomBytes(9).toString('base64url');
  codes.set(code, { userId, exp: now() + 600000 });
  for (const [k, v] of codes) if (v.exp < now()) codes.delete(k);
  return { configured: true, code, link: `https://t.me/${await username()}?start=${code}` };
}
const linked = (userId) => !!db.prepare('SELECT 1 FROM tg_links WHERE user_id=?').get(userId);
const unlink = (userId) => db.prepare('DELETE FROM tg_links WHERE user_id=?').run(userId);

const esc = (s) => String(s == null ? '' : s).replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
const lastSent = new Map();
async function notifyAlert(row, device) {
  if (!ready() || !row || row.demo || (device && device.virtual)) return;
  if (!['critical', 'high'].includes(row.severity)) return;
  const links = db.prepare('SELECT chat_id FROM tg_links WHERE user_id=?').all(row.user_id);
  if (!links.length) return;
  const key = row.user_id + '|' + (row.src_ip || row.type + ':' + row.device_id), t = now();
  if (lastSent.has(key) && t - lastSent.get(key) < 5 * 60000) return;
  lastSent.set(key, t);
  const text = `🚨 <b>${esc(row.severity.toUpperCase())}</b> on <b>${esc(row.device_name)}</b>\n${esc(row.title)}\n` + (row.src_ip ? `Source: <code>${esc(row.src_ip)}</code>\n` : '') + `\n${esc(engine.plainReason(row.type))}`;
  const buttons = [];
  if (row.src_ip) buttons.push({ text: `⛔ Block ${row.src_ip}`, callback_data: 'b:' + row.id });
  buttons.push({ text: '✅ Ignore', callback_data: 'i:' + row.id });
  for (const l of links) await call('sendMessage', { chat_id: l.chat_id, text, parse_mode: 'HTML', reply_markup: { inline_keyboard: [buttons] } });
}
const notify = (row, device) => { notifyAlert(row, device).catch((e) => console.error('telegram alert failed:', e.message)); };

// incoming update from Telegram (webhook)
async function handleUpdate(u) {
  if (u.message && typeof u.message.text === 'string') {
    const chat = String(u.message.chat && u.message.chat.id || '');
    const m = /^\/start\s+([A-Za-z0-9_-]{6,40})$/.exec(u.message.text.trim());
    if (m && chat) {
      const c = codes.get(m[1]);
      if (c && c.exp > now()) {
        codes.delete(m[1]);
        db.prepare('INSERT OR REPLACE INTO tg_links(chat_id,user_id,created) VALUES(?,?,?)').run(chat, c.userId, now());
        await call('sendMessage', { chat_id: chat, text: '✅ NetGuard AI is linked. You will get high and critical alerts here, with Block and Ignore buttons.' });
      } else await call('sendMessage', { chat_id: chat, text: 'That link code expired. Open Settings in NetGuard AI and press Connect Telegram again.' });
    } else if (chat) await call('sendMessage', { chat_id: chat, text: 'To link this chat, open NetGuard AI → Settings → Connect Telegram.' });
    return;
  }
  const cq = u.callback_query;
  if (!cq || typeof cq.data !== 'string') return;
  const chat = String(cq.message && cq.message.chat && cq.message.chat.id || '');
  const link = db.prepare('SELECT user_id FROM tg_links WHERE chat_id=?').get(chat);
  const m = /^([bi]):(\d{1,12})$/.exec(cq.data);
  let say = 'Not allowed';
  if (link && m) {
    const a = db.prepare('SELECT * FROM alerts WHERE id=? AND user_id=? AND demo=0').get(Number(m[2]), link.user_id);
    if (!a) say = 'Alert not found';
    else if (m[1] === 'i') { db.prepare("UPDATE alerts SET status='resolved' WHERE id=?").run(a.id); engine.syncIncident(a.id); say = 'Ignored'; }
    else if (!a.src_ip) say = 'No address to block';
    else {
      const why = engine.protectedReason(a.user_id, a.src_ip);
      if (why) say = 'Not blocked: ' + why;
      else {
        const cfg = getSettings(a.user_id);
        engine.addBlock(a.user_id, { ip: a.src_ip, reason: a.title, source: 'manual', scope: 'fleet', alertId: a.id, ttlMin: cfg.block_ttl_min });
        db.prepare('UPDATE alerts SET action=? WHERE id=?').run(`Blocked ${a.src_ip} from Telegram`, a.id);
        say = `Blocked ${a.src_ip}`;
      }
    }
  }
  await call('answerCallbackQuery', { callback_query_id: cq.id, text: say });
}

async function register(publicUrl) {
  if (!ready() || !publicUrl) return;
  try { await call('setWebhook', { url: `${publicUrl.replace(/\/$/, '')}/api/telegram/webhook`, secret_token: secret(), allowed_updates: ['message', 'callback_query'] }); }
  catch (e) { console.error('telegram setWebhook failed:', e.message); }
}
module.exports = { ready, newLink, linked, unlink, notify, handleUpdate, register, secret };
