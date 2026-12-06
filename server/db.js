'use strict';
// SQLite via Node's built-in node:sqlite (Node >= 22.13). No native modules, no npm install.
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, process.env.DB_FILE || 'netguard.db'));

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  settings TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  virtual INTEGER NOT NULL DEFAULT 0,
  hostname TEXT, os TEXT, agent_version TEXT,
  enforce INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  last_seen INTEGER,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
  device_name TEXT,
  type TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip TEXT,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  action TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  count INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_user ON alerts(user_id, created DESC);
CREATE TABLE IF NOT EXISTS blocks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  reason TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'auto',
  scope TEXT NOT NULL DEFAULT 'fleet',
  alert_id INTEGER,
  active INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  expires INTEGER
);
CREATE INDEX IF NOT EXISTS blocks_user ON blocks(user_id, active);
CREATE TABLE IF NOT EXISTS allowlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  note TEXT,
  UNIQUE(user_id, ip)
);
CREATE TABLE IF NOT EXISTS metrics (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  pps REAL NOT NULL,
  conns INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS metrics_dev ON metrics(device_id, ts);
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER,
  ts INTEGER NOT NULL,
  level TEXT NOT NULL,
  msg TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS logs_user ON logs(user_id, id DESC);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resets (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  ts INTEGER NOT NULL,
  ip TEXT,
  action TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_user ON audit(user_id, ts);
CREATE TABLE IF NOT EXISTS canaries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  last_hit INTEGER,
  created INTEGER NOT NULL
);
`);

// ---- migrations (safe to run on every start) ----
const addCol = (sql) => { try { db.exec(sql); } catch { /* column already exists */ } };
addCol('ALTER TABLE sessions ADD COLUMN locked INTEGER NOT NULL DEFAULT 0');
db.exec(`CREATE TABLE IF NOT EXISTS vtickets (
  ticket TEXT PRIMARY KEY, uid INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'verify', email TEXT NOT NULL,
  code_hash TEXT NOT NULL, exp INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0
)`);
addCol('ALTER TABLE alerts ADD COLUMN demo INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE blocks ADD COLUMN demo INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE logs ADD COLUMN demo INTEGER NOT NULL DEFAULT 0');
// one-time clean-up of false alerts that older versions raised on normal laptop traffic (real, non-demo data only)
db.exec('CREATE TABLE IF NOT EXISTS migrations (name TEXT PRIMARY KEY)');
if (!db.prepare('SELECT 1 FROM migrations WHERE name=?').get('v23_false_alerts')) {
  db.exec("DELETE FROM alerts WHERE demo=0 AND ((type='flood' AND src_ip IS NULL) OR type='traffic_drop')");
  db.prepare('INSERT OR IGNORE INTO migrations (name) VALUES (?)').run('v23_false_alerts');
}
// Per-device protection mode. Devices that already exist keep working exactly as before ('live');
// devices created from now on start in 'monitor' (dry run) until the owner switches them on.
addCol("ALTER TABLE devices ADD COLUMN mode TEXT NOT NULL DEFAULT 'live'");
// v25: learned baseline + agent public IP survive server restarts
addCol('ALTER TABLE canaries ADD COLUMN auto_block INTEGER NOT NULL DEFAULT 0');
// v28: incidents, isolation, plain-language block reasons, Telegram links, 1-minute metric summaries
db.exec(`CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL, src_ip TEXT, device_id INTEGER, device_name TEXT,
  title TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  alerts INTEGER NOT NULL DEFAULT 1, types TEXT NOT NULL DEFAULT '[]',
  created INTEGER NOT NULL, updated INTEGER NOT NULL, demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS incidents_user ON incidents(user_id, status, updated);
CREATE TABLE IF NOT EXISTS tg_links (chat_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS metrics_1m (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  b INTEGER NOT NULL, pps_avg REAL NOT NULL, pps_max REAL NOT NULL, conns_max INTEGER NOT NULL DEFAULT 0, n INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (device_id, b)
);`);
addCol('ALTER TABLE alerts ADD COLUMN incident_id INTEGER');
addCol('ALTER TABLE blocks ADD COLUMN why TEXT');
addCol('ALTER TABLE devices ADD COLUMN isolated INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE devices ADD COLUMN iso_state TEXT');
addCol('ALTER TABLE devices ADD COLUMN agent_ip TEXT');
addCol('ALTER TABLE devices ADD COLUMN base_n INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE devices ADD COLUMN base_mean REAL NOT NULL DEFAULT 0');
addCol('ALTER TABLE devices ADD COLUMN base_m2 REAL NOT NULL DEFAULT 0');
addCol('ALTER TABLE devices ADD COLUMN base_var REAL NOT NULL DEFAULT 0');
addCol('ALTER TABLE devices ADD COLUMN base_learned INTEGER NOT NULL DEFAULT 0');
// Simulator rows created by older versions: tag them so they stop mixing with real data.
try {
  db.exec(`UPDATE alerts SET demo=1 WHERE demo=0 AND device_id IN (SELECT id FROM devices WHERE virtual=1);
           UPDATE logs   SET demo=1 WHERE demo=0 AND device_id IN (SELECT id FROM devices WHERE virtual=1);
           UPDATE blocks SET demo=1, scope='device' WHERE demo=0 AND device_id IN (SELECT id FROM devices WHERE virtual=1);`);
} catch { /* ignore */ }

// ---- account security columns ----
addCol('ALTER TABLE users ADD COLUMN pin_hash TEXT');
addCol('ALTER TABLE users ADD COLUMN totp_secret TEXT');
addCol("ALTER TABLE devices ADD COLUMN cloak_ports TEXT NOT NULL DEFAULT '[]'");
addCol('ALTER TABLE devices ADD COLUMN cloak_state TEXT');
db.exec('CREATE TABLE IF NOT EXISTS cloak_unlocks (device_id INTEGER NOT NULL, ip TEXT NOT NULL, until INTEGER NOT NULL, PRIMARY KEY (device_id, ip))');
addCol('ALTER TABLE users ADD COLUMN totp_on INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE users ADD COLUMN email_otp INTEGER NOT NULL DEFAULT 0');
addCol('ALTER TABLE users ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0'); // sandbox demo account: can look, cannot change anything

addCol('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1'); // existing accounts stay verified

module.exports = { db, DATA_DIR };
