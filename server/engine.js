'use strict';
/*
 * NetGuard detection + response engine.
 *
 * Every agent sample goes through ingest():
 *   1. learn a per-device traffic baseline (Welford mean/variance), then keep it adaptive (EWMA,
 *      frozen while an anomaly is in progress so an attack cannot "teach" the model that it is normal)
 *   2. run detectors: traffic flood, per-source flood, port scan, connection flood, SSH/login
 *      brute force, sudden traffic drop, exposed risky services, device offline
 *   3. respond: raise a de-duplicated alert, block the attacking IP (fleet-wide or per device,
 *      with TTL), notify a webhook, and push everything live to the dashboard
 * Agents receive the full desired block list in every response and reconcile their firewall to it.
 */
const { db } = require('./db');
const hub = require('./hub');
const { now, cleanIp, isLoopbackOrSpecial, clamp, json } = require('./util');
const { getSettings } = require('./settings');
const { sendWebhook } = require('./notify');

const OT_PORTS = { 502: 'Modbus/TCP (502)', 102: 'S7comm (102)', 20000: 'DNP3 (20000)', 4840: 'OPC-UA (4840)' };
const states = new Map(); // deviceId -> runtime state (rebuilt after restart; baseline re-learns)

const RISKY_PORTS = {
  23: 'Telnet', 2323: 'Telnet (alt)', 3389: 'Remote Desktop', 5900: 'VNC', 445: 'SMB', 139: 'NetBIOS',
  6379: 'Redis', 27017: 'MongoDB', 9200: 'Elasticsearch', 3306: 'MySQL', 5432: 'PostgreSQL',
  502: 'Modbus/TCP (no authentication)', 20000: 'DNP3', 44818: 'EtherNet/IP', 102: 'Siemens S7',
};
// v24: fully autonomous detection. These constants replace the user-editable thresholds, so nobody can break detection (or cause a false-alert storm) by typing small numbers.
const AUTO = { WARMUP: 15, SIGMA: 4.0, FLOOR_PPS: 500, EXTREME_PPS: 1500, SCAN_PORTS: 15, AUTH_FAILS: 6, SYN_RECV: 50, CONN: 100, EMA_ALPHA: 0.05 };
const K = { low: 6, medium: 4, high: 3 };
// v28: plain-language explanations, incident grouping, batched metric writes
const TYPE_NAMES = { port_scan: 'Port scan', brute_force: 'Password guessing', flood: 'Traffic flood', syn_flood: 'SYN flood', conn_flood: 'Connection flood', anomaly: 'Unusual traffic', ot_probe: 'Factory-system probe', exposed_service: 'Exposed service', decoy_port: 'Decoy trap touched', decoy_file: 'Ransomware tripwire', canary: 'Trap link opened', device_offline: 'Device offline', heartbeat_lost: 'Agent went silent', ghost_shell: 'Ghost shell (hidden remote control)', swarm_recon: 'Distributed slow scan', data_exfiltration: 'Data leaving the network', backdoor_persistence: 'New backdoor / startup entry', tamper_attempt: 'Protection tampered with' };
const WHY = {
  port_scan: 'This address tried many different doors (ports) on your device within seconds. That is how attackers look for a way in.',
  brute_force: 'This address failed to log in many times in a row. That looks like someone guessing passwords.',
  flood: 'This address sent far more traffic than your device normally sees, which can knock a service offline.',
  syn_flood: 'This address opened a huge number of half-finished connections, a classic way to overload a server.',
  conn_flood: 'This address opened an unusually large number of connections at once.',
  anomaly: 'Your device saw a traffic spike far above its learned normal, and this address was the main source.',
  ot_probe: 'This address touched a factory-control port (Modbus, S7, DNP3 or OPC UA). Nothing outside should talk to those.',
  decoy_port: 'This address connected to a fake service that NetGuard set up as a trap. No real user has any reason to do that.',
  canary: 'This address opened a trap link that only someone snooping around would find.',
};
Object.assign(WHY, {
  ghost_shell: 'A program that normally never talks to strangers (a shell, script tool or Office app) opened a connection to an outside address. That is how attackers keep remote control of a machine, even over normal web ports.',
  swarm_recon: 'Several addresses from one network block, or one address over many hours, quietly tried different ports. Slow, spread-out scanning is used to avoid being noticed.',
  data_exfiltration: 'This device is sending far more data out than it normally does, and much more than it receives. That can mean files are being copied out.',
  backdoor_persistence: 'A new or changed startup entry (scheduled job, startup key or SSH key) appeared. Attackers add these so they can come back after a restart.',
  tamper_attempt: 'Someone stopped the NetGuard agent or removed its firewall rules. Attackers do this just before they act.',
});
const plainReason = (type) => WHY[type] || 'NetGuard saw this address behave like an attacker.';
const SEVR = { low: 1, medium: 2, high: 3, critical: 4, info: 0 };
function attachIncident(userId, device, a, alertId, t, demo) {
  const key = a.src_ip ? 'ip:' + a.src_ip : 'dev:' + device.id;
  const name = TYPE_NAMES[a.type] || String(a.type).replace(/_/g, ' ');
  let inc = db.prepare("SELECT * FROM incidents WHERE user_id=? AND key=? AND demo=? AND status='open' AND updated>? ORDER BY id DESC LIMIT 1").get(userId, key, demo, t - 1800000);
  if (!inc) {
    const r = db.prepare('INSERT INTO incidents(user_id,key,src_ip,device_id,device_name,title,severity,status,alerts,types,created,updated,demo) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(userId, key, a.src_ip || null, device.id, device.name, `${a.src_ip || device.name}: ${name}`, a.severity, 'open', 1, JSON.stringify([name]), t, t, demo);
    inc = { id: Number(r.lastInsertRowid) };
  } else {
    const types = JSON.parse(inc.types || '[]'); if (!types.includes(name)) types.push(name);
    const sev = (SEVR[a.severity] || 0) > (SEVR[inc.severity] || 0) ? a.severity : inc.severity;
    db.prepare('UPDATE incidents SET alerts=alerts+1, types=?, severity=?, title=?, updated=? WHERE id=?').run(JSON.stringify(types), sev, `${a.src_ip || device.name}: ${types.join(' + ')}`, t, inc.id);
  }
  db.prepare('UPDATE alerts SET incident_id=? WHERE id=?').run(inc.id, alertId);
  hub.emit(userId, 'incident', { id: inc.id });
}
// keep an incident's status in step with its alerts (all resolved = resolved)
function syncIncident(alertId) {
  const a = db.prepare('SELECT incident_id FROM alerts WHERE id=?').get(alertId);
  if (!a || !a.incident_id) return;
  const open = db.prepare("SELECT COUNT(*) c FROM alerts WHERE incident_id=? AND status!='resolved'").get(a.incident_id).c;
  db.prepare('UPDATE incidents SET status=? WHERE id=?').run(open ? 'open' : 'resolved', a.incident_id);
}
function setIncidentStatus(userId, id, status) {
  const inc = db.prepare('SELECT id FROM incidents WHERE id=? AND user_id=?').get(id, userId);
  if (!inc) return false;
  db.prepare('UPDATE alerts SET status=? WHERE incident_id=? AND user_id=?').run(status === 'resolved' ? 'resolved' : 'open', id, userId);
  db.prepare('UPDATE incidents SET status=?, updated=? WHERE id=?').run(status, now(), id);
  hub.emit(userId, 'incident', { id });
  return true;
}
// metrics are queued and written in one transaction every 2 s (far fewer disk writes than one INSERT per heartbeat)
const metricQ = [];
function flushMetrics() {
  if (!metricQ.length) return;
  const rows = metricQ.splice(0, metricQ.length);
  try {
    db.exec('BEGIN');
    const ins = db.prepare('INSERT INTO metrics(device_id,ts,pps,conns) VALUES(?,?,?,?)');
    for (const r of rows) { try { ins.run(r[0], r[1], r[2], r[3]); } catch { /* device deleted meanwhile */ } }
    db.exec('COMMIT');
  } catch (e) { try { db.exec('ROLLBACK'); } catch { /* ignore */ } console.error('metrics flush:', e.message); }
}
setInterval(flushMetrics, 2000).unref();
process.on('exit', flushMetrics);
const MULT = { low: 3, medium: 2.2, high: 1.6 };
const MIN_DELTA = { low: 150, medium: 80, high: 40 };

const isPrivateIp = (ip) => require('./geo').isPrivate(ip);
function stateFor(device) {
  let s = states.get(device.id);
  if (!s) {
    const row = db.prepare('SELECT agent_ip, base_n, base_mean, base_m2, base_var, base_learned FROM devices WHERE id=?').get(device.id) || {};
    s = {
      userId: device.user_id, n: Number(row.base_n || 0), mean: Number(row.base_mean || 0), m2: Number(row.base_m2 || 0), variance: Number(row.base_var || 0),
      learned: !!row.base_learned, over: 0, low: 0,
      protect: new Set(), agentIp: row.agent_ip || null, enforced: [], lastPps: 0,
      scan: new Map(), brute: new Map(), cooldown: new Map(), warned: new Set(),
      safeUntil: 0, attackUntil: 0, thr: null,
    };
    states.set(device.id, s);
  }
  return s;
}
const forgetDevice = (id) => states.delete(id);

// ------------------------------------------------------------------ logging / alert plumbing
function log(userId, deviceId, level, msg) {
  const ts = now();
  let demo = 0;
  if (deviceId) { const d = db.prepare('SELECT virtual FROM devices WHERE id=?').get(deviceId); demo = d && d.virtual ? 1 : 0; }
  const r = db.prepare('INSERT INTO logs(user_id,device_id,ts,level,msg,demo) VALUES(?,?,?,?,?,?)').run(userId, deviceId || null, ts, level, String(msg).slice(0, 500), demo);
  hub.emit(userId, 'log', { id: Number(r.lastInsertRowid), ts, level, msg, device_id: deviceId || null, demo });
}

function protectedReason(userId, ip) {
  if (isLoopbackOrSpecial(ip)) return 'special/loopback address';
  if (db.prepare('SELECT 1 FROM allowlist WHERE user_id=? AND ip=?').get(userId, ip)) return 'on your allowlist';
  for (const st of states.values()) {
    if (st.userId !== userId) continue;
    if (st.protect.has(ip)) return 'this is your own device, gateway or DNS server';
    if (st.agentIp === ip) return 'this is the address your agent connects from';
  }
  return null;
}

// Real devices only ever receive REAL blocks; the demo device only ever sees demo blocks.
// This is what guarantees a simulator action can never reach a real firewall.
function desiredBlocks(userId, deviceId) {
  const d = db.prepare('SELECT virtual, mode FROM devices WHERE id=?').get(deviceId);
  if (d && d.virtual) {
    return db.prepare('SELECT ip FROM blocks WHERE user_id=? AND demo=1 AND active=1 AND (expires IS NULL OR expires>?) AND device_id=?')
      .all(userId, now(), deviceId).map((r) => r.ip);
  }
  // Dry run: a monitor-only device only ever receives blocks the owner created by hand, never automatic ones.
  const onlyManual = d && d.mode === 'monitor' ? " AND source='manual'" : '';
  return db.prepare(`SELECT ip FROM blocks WHERE user_id=? AND demo=0 AND active=1 AND (expires IS NULL OR expires>?) AND (scope='fleet' OR device_id=?)${onlyManual}`)
    .all(userId, now(), deviceId).map((r) => r.ip);
}

function appliedCount(userId, ip) {
  let n = 0;
  for (const st of states.values()) if (st.userId === userId && !st.virtual && st.enforced.includes(ip)) n += 1;
  return n;
}

function addBlock(userId, { ip, reason, source = 'auto', scope = 'fleet', deviceId = null, alertId = null, ttlMin = 0, demo = 0 }) {
  if (demo) { scope = 'device'; }
  const existing = db.prepare('SELECT * FROM blocks WHERE user_id=? AND ip=? AND active=1 AND demo=?').get(userId, ip, demo ? 1 : 0);
  if (existing) return { block: existing, created: false };
  // Safety brake: a bug, a spoofed flood or a wrong setting must never be able to lock a whole network out.
  // Automatic blocks are capped per hour (AUTO_BLOCK_MAX, default 25). Manual blocks are never limited.
  if (source === 'auto' && !demo) {
    const max = Number(process.env.AUTO_BLOCK_MAX || 25);
    const n = db.prepare("SELECT COUNT(*) c FROM blocks WHERE user_id=? AND source='auto' AND demo=0 AND created>?").get(userId, now() - 3600000).c;
    if (n >= max) { log(userId, deviceId, 'WARN', `Safety brake: ${max} automatic blocks in the last hour, so ${ip} was NOT blocked. Review the alerts and block by hand if needed.`); return { block: null, created: false, limited: true }; }
  }
  const t = now();
  const al = alertId ? db.prepare('SELECT type FROM alerts WHERE id=?').get(alertId) : null;
  const who = source === 'auto' ? 'NetGuard blocked it automatically.' : 'You approved this block.';
  const why = al ? plainReason(al.type) + ' ' + who : (source === 'auto' ? 'NetGuard blocked this address automatically because it behaved like an attacker.' : 'You blocked this address by hand.');
  const r = db.prepare('INSERT INTO blocks(user_id,device_id,ip,reason,source,scope,alert_id,active,created,expires,demo,why) VALUES(?,?,?,?,?,?,?,1,?,?,?,?)')
    .run(userId, scope === 'device' ? deviceId : null, ip, reason.slice(0, 300), source, scope, alertId, t, ttlMin > 0 ? t + ttlMin * 60000 : null, demo ? 1 : 0, why);
  const block = db.prepare('SELECT * FROM blocks WHERE id=?').get(Number(r.lastInsertRowid));
  hub.emit(userId, 'block', { ...block, applied: 0 });
  log(userId, deviceId, 'OK', `${demo ? '[Demo] ' : ''}Firewall rule created: block ${ip} (${source}, ${scope === 'fleet' ? 'all devices' : 'one device'})`);
  return { block, created: true };
}

function removeBlock(userId, id) {
  const b = db.prepare('SELECT * FROM blocks WHERE id=? AND user_id=? AND active=1').get(id, userId);
  if (!b) return false;
  db.prepare('UPDATE blocks SET active=0 WHERE id=?').run(id);
  hub.emit(userId, 'unblock', { id, ip: b.ip });
  log(userId, b.device_id || null, 'INFO', `${b.demo ? '[Demo] ' : ''}Block removed: ${b.ip}`);
  return true;
}

// Real alerts get Country/City/Lat/Lon/ISP/ASN from the (cached) geo lookup. Runs in the background; failures never block detection.
function enrichGeo(userId, id, ip) {
  require('./geo').lookup(ip, false).then((g) => {
    if (!g || g.error || g.private) return;
    const row = db.prepare('SELECT detail FROM alerts WHERE id=? AND user_id=?').get(id, userId);
    if (!row) return;
    const d = json(row.detail) || {};
    d.geo = { country: g.country, country_code: g.country_code, city: g.city, region: g.region, lat: g.lat, lon: g.lon, isp: g.isp, asn: g.asn, org: g.org };
    db.prepare('UPDATE alerts SET detail=? WHERE id=?').run(JSON.stringify(d), id);
    hub.emit(userId, 'alert_update', { id, updated: now(), detail: d });
  }).catch(() => {});
}
const fresh = (d) => db.prepare('SELECT mode, isolated FROM devices WHERE id=?').get(d.id) || d; // mode may change while the agent is running
function raise(device, a) {
  if (device.virtual && a.src_ip) { const tool = require('./geo').sampleTool(a.src_ip); a.detail = { ...(a.detail || {}), sample: true, ...(tool ? { fingerprint: tool + ' (sample)' } : {}) }; }
  const userId = device.user_id;
  const st = stateFor(device);
  const t = now();
  const key = `${a.type}|${a.src_ip || ''}`;
  const last = st.cooldown.get(key);
  if (a.src_ip) st.attackUntil = t + 10000;
  // Sliding window: while the same thing keeps happening it stays ONE alert with a rising count (10 min for scans, 60 s otherwise).
  // A resolved alert is never reused, so a new attack after you resolved it is shown again.
  const quiet = a.type === 'port_scan' ? 600000 : 60000;
  if (last && t - last.at < quiet) {
    const cur = db.prepare('SELECT status FROM alerts WHERE id=?').get(last.id);
    if (cur && cur.status !== 'resolved') {
      last.at = t;
      db.prepare('UPDATE alerts SET count=count+1, updated=? WHERE id=?').run(t, last.id);
      db.prepare('UPDATE incidents SET updated=? WHERE id=(SELECT incident_id FROM alerts WHERE id=?)').run(t, last.id);
      hub.emit(userId, 'alert_update', { id: last.id, updated: t });
      return last.id;
    }
  }
  const cfg = getSettings(userId);
  // which program on this device is talking to that address (when the agent could tell)
  const pp = a.src_ip && st.procByIp && st.procByIp.get(a.src_ip);
  if (pp && pp.size && !(a.detail && a.detail.procs)) a.detail = { ...(a.detail || {}), procs: [...pp].slice(0, 5) };
  const r = db.prepare('INSERT INTO alerts(user_id,device_id,device_name,type,severity,src_ip,title,detail,status,count,created,updated,demo) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(userId, device.id, device.name, a.type, a.severity, a.src_ip || null, a.title.slice(0, 300), JSON.stringify(a.detail || {}), 'open', 1, t, t, device.virtual ? 1 : 0);
  const id = Number(r.lastInsertRowid);
  st.cooldown.set(key, { at: t, id });
  attachIncident(userId, device, a, id, t, device.virtual ? 1 : 0);
  if (['critical', 'high'].includes(a.severity)) st.attackUntil = t + 10000;

  let action = a.action || null;
  if (a.src_ip && a.blockable) {
    const why = protectedReason(userId, a.src_ip);
    if (why) action = `Not blocked: ${why}`;
    else if (device.virtual) {
      // Demo traffic: the block exists only on the simulated device and is labelled Demo. It never touches a real device.
      const { block } = addBlock(userId, { ip: a.src_ip, reason: a.title, source: 'auto', scope: 'device', deviceId: device.id, alertId: id, ttlMin: cfg.block_ttl_min, demo: 1 });
      action = `[Demo] Blocked ${a.src_ip} on the simulated device` + (block.expires ? ` for ${cfg.block_ttl_min} min` : '');
    }
    else if (!cfg.auto_block) action = 'Auto-block is off. Review and block manually.';
    else if ((fresh(device).mode || 'live') === 'monitor') {
      action = `Dry run: would have blocked ${a.src_ip}. This device is in monitor-only mode, so nothing was blocked.`;
    }
    else {
      const { block } = addBlock(userId, {
        ip: a.src_ip, reason: a.title, source: 'auto', scope: cfg.block_scope, deviceId: device.id, alertId: id, ttlMin: cfg.block_ttl_min,
      });
      action = !block ? 'Not blocked: the safety brake stopped automatic blocking (too many blocks in the last hour). Review and block by hand if you are sure.'
        : `Blocked ${a.src_ip}` + (cfg.block_scope === 'fleet' ? ' on all your devices' : ` on ${device.name}`) + (block.expires ? ` for ${cfg.block_ttl_min} min` : '');
    }
  }
  if (action) db.prepare('UPDATE alerts SET action=? WHERE id=?').run(action, id);
  const row = db.prepare('SELECT * FROM alerts WHERE id=?').get(id);
  hub.emit(userId, 'alert', publicAlert(row));
  if (a.src_ip && !device.virtual) enrichGeo(userId, id, a.src_ip);
  require('./alertmail').notify(row, device);
  log(userId, device.id, a.severity === 'critical' || a.severity === 'high' ? 'CRIT' : 'WARN', `${device.virtual ? '[Demo] ' : ''}${a.title}${action ? ' | ' + action : ''}`);

  if (cfg.webhook_url && !device.virtual && ['critical', 'high'].includes(a.severity)) {
    sendWebhook(cfg.webhook_url, {
      text: `[NetGuard AI] ${a.severity.toUpperCase()}: ${a.title} on ${device.name}${action ? '. ' + action : ''}`,
      alert: { type: a.type, severity: a.severity, src_ip: a.src_ip || null, device: device.name, action },
    }).catch((e) => log(userId, device.id, 'WARN', 'Webhook failed: ' + e.message));
  }
  return id;
}

const publicAlert = (r) => ({ ...r, detail: json(r.detail) });

// ------------------------------------------------------------------ payload validation
function str(v, max) { return typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').slice(0, max) : ''; }
// Cloaked ports: closed to everyone except addresses the owner unlocked (each unlock lasts 10 minutes; the agent gets seconds left, not a clock time).
function cloakFor(deviceId) {
  const d = db.prepare('SELECT cloak_ports FROM devices WHERE id=?').get(deviceId);
  let ports = []; try { ports = JSON.parse((d && d.cloak_ports) || '[]'); } catch { /* ignore */ }
  const t = Date.now();
  db.prepare('DELETE FROM cloak_unlocks WHERE until<=?').run(t);
  const allow = db.prepare('SELECT ip, until FROM cloak_unlocks WHERE device_id=?').all(deviceId).map((r) => ({ ip: r.ip, secs: Math.max(1, Math.round((r.until - t) / 1000)) }));
  return { ports, allow };
}
function normalize(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const arr = (v, max) => (Array.isArray(v) ? v.slice(0, max) : []);
  const t = {
    pps: clamp(r.pps, 0, 1e8, 0), hostname: str(r.hostname, 100), os: str(r.os, 60), agent_version: str(r.agent_version, 20),
    enforce: !!r.enforce, interval: clamp(r.interval, 1, 60, 2), power: str(r.power, 20),
    decoy_hits: [], decoy_files: null, isolated: typeof r.isolated === 'string' ? r.isolated.slice(0, 20) : '', cloak_state: typeof r.cloak_state === 'string' ? r.cloak_state.slice(0, 12) : '',
    tx_bps: clamp(r.tx_bps, 0, 1e12, 0), rx_bps: clamp(r.rx_bps, 0, 1e12, 0), local_hour: Number.isInteger(r.local_hour) && r.local_hour >= 0 && r.local_hour < 24 ? r.local_hour : null, top_out: str(r.top_out, 40), ghosts: [], persist: [],
    sources: [], connections: [], listening: [], auth_failures: {}, own_ips: [], enforced: [], syn_recv: {}, scans: {}, ot_hits: {}, anomaly: null,
  };
  for (const s of arr(r.sources, 500)) {
    const ip = cleanIp(s && s.ip); if (!ip) continue;
    t.sources.push({
      ip, pkts: clamp(s.pkts, 0, 1e9, 0), syns: clamp(s.syns, 0, 1e9, 0),
      ports: arr(s.ports, 300).map((p) => clamp(p, 0, 65535, 0)).filter(Boolean),
    });
  }
  for (const c of arr(r.connections, 3000)) {
    const ip = cleanIp(c && c.ip); if (!ip) continue;
    t.connections.push({ ip, lport: clamp(c.lport, 0, 65535, 0), state: str(c.state, 16), proc: str(c.proc, 40) });
  }
  for (const g of arr(r.ghosts, 20)) { const ip = cleanIp(g && g.ip); if (ip && g) t.ghosts.push({ ip, proc: str(g.proc, 40), parent: str(g.parent, 40), kind: str(g.kind, 12), port: clamp(g.port, 0, 65535, 0) }); }
  for (const x of arr(r.persist, 20)) if (x && x.where) t.persist.push({ where: str(x.where, 200), change: x.change === 'modified' ? 'modified' : 'new' });
  for (const l of arr(r.listening, 500)) {
    t.listening.push({ port: clamp(l && l.port, 0, 65535, 0), addr: str(l && l.addr, 45), proc: str(l && l.proc, 40) });
  }
  for (const h of arr(r.decoy_hits, 50)) { const ip = cleanIp(h && h.ip); if (ip) t.decoy_hits.push({ ip, port: clamp(h.port, 0, 65535, 0) }); }
  if (r.decoy_files && typeof r.decoy_files === 'object' && Array.isArray(r.decoy_files.changed) && r.decoy_files.changed.length) t.decoy_files = { changed: r.decoy_files.changed.slice(0, 10).map((x) => str(x, 80)), dir: str(r.decoy_files.dir, 120) };
  if (r.auth_failures && typeof r.auth_failures === 'object') {
    for (const [k, v] of Object.entries(r.auth_failures).slice(0, 200)) { const ip = cleanIp(k); if (ip) t.auth_failures[ip] = clamp(v, 0, 1e6, 0); }
  }
  if (r.syn_recv && typeof r.syn_recv === 'object') {
    for (const [k, v] of Object.entries(r.syn_recv).slice(0, 200)) { const ip = cleanIp(k); if (ip) t.syn_recv[ip] = clamp(v, 0, 1e6, 0); }
  }
  if (r.scans && typeof r.scans === 'object') {
    for (const [k, v] of Object.entries(r.scans).slice(0, 100)) {
      const ip = cleanIp(k); if (!ip) continue;
      t.scans[ip] = arr(v, 300).map((p) => clamp(p, 0, 65535, 0)).filter(Boolean);
    }
  }
  if (r.ot_hits && typeof r.ot_hits === 'object') {
    for (const [k, v] of Object.entries(r.ot_hits).slice(0, 100)) { const ip = cleanIp(k); if (ip) t.ot_hits[ip] = arr(v, 20).map((p) => clamp(p, 0, 65535, 0)).filter(Boolean); }
  }
  if (r.anomaly && typeof r.anomaly === 'object') {
    t.anomaly = { metric: str(r.anomaly.metric, 20) || 'pps', rate: clamp(r.anomaly.rate, 0, 1e9, 0), mean: clamp(r.anomaly.mean, 0, 1e9, 0), std: clamp(r.anomaly.std, 0, 1e9, 0), z: clamp(r.anomaly.z, 0, 1e6, 0) };
  }
  for (const k of ['own_ips', 'gateways', 'enforced']) {
    const out = arr(r[k], 200).map(cleanIp).filter(Boolean);
    if (k === 'enforced') t.enforced = out; else t.own_ips.push(...out);
  }
  return t;
}

// ------------------------------------------------------------------ main entry point
function ingest(device, raw, remoteAddr) {
  const t = normalize(raw);
  const userId = device.user_id;
  const cfg = getSettings(userId);
  const st = stateFor(device);
  const ts = now();
  st.virtual = !!device.virtual;
  st.procByIp = new Map();
  for (const c of t.connections) if (c.proc) (st.procByIp.get(c.ip) || st.procByIp.set(c.ip, new Set()).get(c.ip)).add(c.proc);
  if (device.virtual) st.agentIp = null;
  else {
    // keep the last good address; a private proxy hop must not replace a known public one
    const ra = cleanIp(remoteAddr || '');
    if (ra && (!st.agentIp || !isPrivateIp(ra) || isPrivateIp(st.agentIp))) st.agentIp = ra;
  }
  st.protect = new Set(t.own_ips);
  st.enforced = t.enforced;

  const wasStatus = device.status;
  db.prepare('UPDATE devices SET hostname=?, os=?, agent_version=?, enforce=?, status=?, last_seen=? WHERE id=?')
    .run(t.hostname || device.hostname, t.os || device.os, t.agent_version || device.agent_version, t.enforce ? 1 : 0, 'online', ts, device.id);
  if (wasStatus !== 'online') {
    log(userId, device.id, 'OK', `${device.name} is online${t.hostname ? ' (' + t.hostname + ')' : ''}${t.enforce ? ', enforcement ON' : ', monitor-only'}`);
    hub.emit(userId, 'device', { id: device.id, status: 'online', last_seen: ts });
  }

  const x = t.pps;
  st.lastPps = x;
  let anomalous = false;

  // ---- 1. adaptive baseline -------------------------------------------------------------
  if (!st.learned) {
    st.n += 1;
    const d = x - st.mean; st.mean += d / st.n; st.m2 += d * (x - st.mean);
    if (st.n >= AUTO.WARMUP) {
      st.variance = st.m2 / Math.max(1, st.n - 1);
      st.learned = true;
      log(userId, device.id, 'OK', `${device.name}: baseline learned, normal traffic about ${Math.round(st.mean)} pkt/s`);
    }
  } else {
    const std = Math.sqrt(st.variance);
    // never below a realistic floor: a quiet laptop that learned ~20 pkt/s must not alarm at 60-120 pkt/s of normal background traffic
    const thr = Math.max(AUTO.FLOOR_PPS, st.mean + AUTO.SIGMA * std);
    st.thr = thr;
    if (x > thr || x >= AUTO.EXTREME_PPS) { st.over += 1; anomalous = true; } else {
      st.over = 0;
      const a = AUTO.EMA_ALPHA, dv = x - st.mean;
      st.mean += a * dv; st.variance = (1 - a) * (st.variance + a * dv * dv);
    }
    // sudden drop to ~0: link cut, device crashed, emergency shutdown
    if (st.mean >= 20 && x < st.mean * 0.05) st.low += 1; else st.low = 0;

    const top0 = anomalous ? topSource(t, x) : null;
    const synTotal = Object.values(t.syn_recv || {}).reduce((a, b) => a + b, 0);
    // with no identifiable external source and no half-open connections, a high packet rate is just the user's own outbound traffic (browser, video, updates)
    if (anomalous && (st.over >= 2 || x > thr * 3) && (top0 !== null || synTotal >= AUTO.SYN_RECV)) {
      const top = top0;
      raise(device, {
        type: 'flood', severity: 'critical', src_ip: top ? top.ip : null, blockable: !!top,
        title: `Traffic spike: ${Math.round(x)} pkt/s (normal about ${Math.round(st.mean)})` + (top ? ` from ${top.ip}` : ' from many sources'),
        action: top ? null : 'Distributed flood: no single source to block. Rate-limit upstream or enable your provider\'s DDoS protection.',
        detail: { pps: Math.round(x), baseline_mean: Math.round(st.mean), threshold: Math.round(thr), top_source: top },
      });
    }
    // (no 'traffic dropped' alert: an idle laptop is normal, and a quiet link is not an attack)
  }

  // persist the learned baseline so a server restart does not start learning from zero (every 10 samples, or when learning finishes)
  st.sinceSave = (st.sinceSave || 0) + 1;
  if (!device.virtual && (st.sinceSave >= 10 || st.learned !== st.savedLearned)) {
    st.sinceSave = 0; st.savedLearned = st.learned;
    db.prepare('UPDATE devices SET agent_ip=?, base_n=?, base_mean=?, base_m2=?, base_var=?, base_learned=? WHERE id=?')
      .run(st.agentIp, st.n, st.mean, st.m2, st.variance, st.learned ? 1 : 0, device.id);
  }

  // ---- 2. per-source detectors ----------------------------------------------------------
  const ignorable = (ip) => isLoopbackOrSpecial(ip) || st.protect.has(ip) || !!db.prepare('SELECT 1 FROM allowlist WHERE user_id=? AND ip=?').get(userId, ip);

  for (const s of t.sources) {
    if (ignorable(s.ip)) continue;
    if (s.pkts >= AUTO.FLOOR_PPS || s.syns >= AUTO.FLOOR_PPS * 0.6) {
      raise(device, {
        type: 'flood', severity: 'critical', src_ip: s.ip, blockable: true,
        title: `Traffic spike: ${Math.round(Math.max(s.pkts, x))} pkt/s from ${s.ip}`,
        detail: { pkts_per_s: Math.round(s.pkts), syn_per_s: Math.round(s.syns), limit: AUTO.FLOOR_PPS },
      });
    }
    // sniffer ports >= 49152 are dynamic client ports: ignore unless they are our own listening ports or OT ports
    trackScan(st, s.ip, (s.ports || []).filter((p) => p < 49152 || (t.listening || []).some((l) => l.port === p) || OT_PORTS[p]), ts);
  }
  const perIp = new Map();
  const listenSet = new Set((t.listening || []).map((l) => l.port));
  for (const c of t.connections) {
    if (ignorable(c.ip)) continue;
    perIp.set(c.ip, (perIp.get(c.ip) || 0) + 1);
    // only probing states count as scan evidence; normal ESTABLISHED traffic (streaming, downloads) never does
    // ...and only against one of OUR service ports (or a SYN_RECV on a low port). TIME_WAIT/CLOSE_WAIT on ephemeral ports (>= 32768) is normal client traffic.
    if (c.lport && (!c.state || ['SYN_RECV', 'TIME_WAIT', 'CLOSE_WAIT', 'NONE'].includes(c.state) || !t.agent_version)
      && (listenSet.has(c.lport) || (c.lport < 32768 && c.state === 'SYN_RECV') || (!t.agent_version && c.lport < 32768))) trackScan(st, c.ip, [c.lport], ts);
  }
  for (const [ip, n] of perIp) {
    if (n >= AUTO.CONN) {
      raise(device, {
        type: 'conn_flood', severity: 'high', src_ip: ip, blockable: true,
        title: `${n} simultaneous connections from ${ip} (limit ${AUTO.CONN})`, detail: { connections: n, limit: AUTO.CONN },
      });
    }
  }
  for (const [ip, ports] of Object.entries(t.scans)) { if (!ignorable(ip)) trackScan(st, ip, ports, ts); }
  for (const [ip, n] of Object.entries(t.syn_recv)) {
    if (ignorable(ip) || n < AUTO.SYN_RECV) continue;
    raise(device, {
      type: 'syn_flood', severity: 'critical', src_ip: ip, blockable: true,
      title: `SYN flood: ${n} half-open (SYN_RECV) connections from ${ip}`, detail: { syn_recv: n, limit: AUTO.SYN_RECV, state: 'SYN_RECV' },
    });
  }
  for (const [ip, m] of st.scan) {
    for (const [p, at] of m) if (ts - at > 30000) m.delete(p);
    if (!m.size) { st.scan.delete(ip); continue; }
    if (m.size >= (/windows/i.test(device.os || '') ? Math.min(AUTO.SCAN_PORTS, 4) : AUTO.SCAN_PORTS)) {
      raise(device, {
        type: 'port_scan', severity: 'high', src_ip: ip, blockable: true,
        title: `Port scan: ${ip} probed ${m.size} different ports (${[...m.keys()].sort((a, b) => a - b).slice(0, 6).join(', ')}${m.size > 6 ? ', …' : ''}) in 30 s`, detail: { ports: [...m.keys()].sort((a, b) => a - b).slice(0, 60) },
      });
    }
  }
  swarmSweep(device, ts);
  // ---- ghost shell: shells / scripting tools / Office apps / netcat talking to an outside address (even on 80/443)
  for (const g of t.ghosts) {
    if (ignorable(g.ip) || isPrivateIp(g.ip) || !['shell', 'script', 'office', 'netcat', 'webshell'].includes(g.kind)) continue;
    raise(device, { type: 'ghost_shell', severity: g.kind === 'webshell' || g.kind === 'netcat' ? 'critical' : 'high', src_ip: g.ip, blockable: true,
      title: `Ghost shell: ${g.proc}${g.parent ? ' (started by ' + g.parent + ')' : ''} connected out to ${g.ip}:${g.port}`,
      detail: { procs: [g.proc], parent: g.parent, kind: g.kind, port: g.port, direction: 'outbound' },
      action: 'A program that should not talk to the internet did. Isolate this device, then check what started it.' });
  }
  // ---- data theft: sustained upload far above this device's normal, stricter at night (agent's local hour; window 22-06 unless NG_NIGHT says otherwise)
  { const [n0, n1] = String(process.env.NG_NIGHT || '22-06').split('-').map(Number);
    const hr = t.local_hour != null ? t.local_hour : new Date(ts).getUTCHours();
    const night = n0 > n1 ? (hr >= n0 || hr < n1) : (hr >= n0 && hr < n1);
    const tx = t.tx_bps, ex = st.exf || (st.exf = { n: 0, mean: 0, v: 0, run: 0 });
    const thr = Math.max(night ? 250e3 : 1e6, ex.mean + (night ? 3 : 6) * Math.sqrt(ex.v || 0));
    const hot = ex.n >= AUTO.WARMUP && tx > thr && tx > 3 * Math.max(t.rx_bps, 1);
    ex.run = hot ? ex.run + 1 : 0;
    if (!hot) { ex.n += 1; const a = ex.n < 50 ? 1 / ex.n : AUTO.EMA_ALPHA, d = tx - ex.mean; ex.mean += a * d; ex.v = (1 - a) * ((ex.v || 0) + a * d * d); }
    if (ex.run >= (night ? 2 : 4)) {
      raise(device, { type: 'data_exfiltration', severity: night ? 'critical' : 'high', src_ip: null, blockable: false,
        title: `Large upload${night ? ' at night' : ''}: ${(tx / 1e6).toFixed(1)} MB/s going out (normal about ${(ex.mean / 1e6).toFixed(2)} MB/s)${t.top_out ? ', mostly by ' + t.top_out : ''}`,
        detail: { tx_bps: Math.round(tx), rx_bps: Math.round(t.rx_bps), baseline_tx_bps: Math.round(ex.mean), night, hour: hr, procs: t.top_out ? [t.top_out] : [] },
        action: 'Check what is uploading. If this is not expected, isolate the device from the Devices page.' });
    }
  }
  // ---- persistence: something new or changed in a place backdoors hide
  if (t.persist.length) {
    raise(device, { type: 'backdoor_persistence', severity: 'critical', src_ip: null, blockable: false,
      title: `New startup / persistence entry on ${device.name}: ${t.persist[0].where}${t.persist.length > 1 ? ` (+${t.persist.length - 1} more)` : ''}`,
      detail: { entries: t.persist }, action: 'If you did not add this yourself, treat the machine as compromised: isolate it and review the entry.' });
  }
  // Industrial / OT protocols: any outside address touching these ports is suspicious by itself.
  const ot = new Map();
  for (const c of t.connections) if (OT_PORTS[c.lport] && !ignorable(c.ip)) (ot.get(c.ip) || ot.set(c.ip, new Set()).get(c.ip)).add(c.lport);
  for (const [ip, ps] of Object.entries(t.ot_hits)) if (!ignorable(ip)) { const m = ot.get(ip) || ot.set(ip, new Set()).get(ip); ps.forEach((p) => OT_PORTS[p] && m.add(p)); }
  for (const [ip, ps] of ot) {
    const list = [...ps].sort((a, b) => a - b);
    raise(device, {
      type: 'ot_probe', severity: 'high', src_ip: ip, blockable: true,
      title: `Industrial PLC alert: ${ip} tried ${list.map((p) => OT_PORTS[p]).join(', ')}`, detail: { ports: list, protocols: list.map((p) => OT_PORTS[p]), confidence: 'high' },
    });
  }
  // Statistical anomaly reported by the agent (EMA + Z-score): rate far outside its own learned normal
  st.anomRun = t.anomaly && t.anomaly.z > 3.5 ? (st.anomRun || 0) + 1 : 0;
  const topA = t.anomaly && t.anomaly.z > 3.5 ? topSource(t, x) : null;
  // an unattributed spike must be sustained (3 samples in a row) and is only 'medium'; a spike with a named source is 'high' right away
  if (t.anomaly && t.anomaly.z > 3.5 && (topA || st.anomRun >= 3)) {
    const top = topA;
    raise(device, {
      type: 'anomaly', severity: top ? 'high' : 'medium', src_ip: top ? top.ip : null, blockable: !!top,
      title: `Statistical anomaly: ${Math.round(t.anomaly.rate)} ${t.anomaly.metric === 'conn' ? 'connections' : 'pkt/s'} vs normal ${Math.round(t.anomaly.mean)} (z=${t.anomaly.z.toFixed(1)})` + (top ? ` from ${top.ip}` : ''),
      detail: { ...t.anomaly, method: 'Welford + EMA Z-score', top_source: top },
      action: top ? null : 'Traffic burst across multiple or outbound sockets; no single external attacker IP isolated.',
    });
  }
  for (const [ip, n] of Object.entries(t.auth_failures)) {
    if (!n || ignorable(ip)) continue;
    const list = (st.brute.get(ip) || []).filter((e) => ts - e.at < 60000);
    list.push({ at: ts, n }); st.brute.set(ip, list);
    const total = list.reduce((a, e) => a + e.n, 0);
    if (total >= AUTO.AUTH_FAILS) {
      raise(device, {
        type: 'brute_force', severity: 'high', src_ip: ip, blockable: true,
        title: `Brute force: ${total} failed logins from ${ip} in 60 s`, detail: { failed_logins: total, window_s: 60 },
      });
    }
  }
  for (const [ip, list] of st.brute) { if (!list.some((e) => ts - e.at < 60000)) st.brute.delete(ip); }

  // ---- 3. exposure check ----------------------------------------------------------------
  for (const l of t.listening) {
    const wildcard = ['0.0.0.0', '::', '*', ''].includes(l.addr);
    // Windows always listens on SMB (445/139) for file sharing; that alone is not worth an alert on a clean laptop
    if (wildcard && RISKY_PORTS[l.port] && !st.warned.has(l.port) && !(/windows/i.test(t.os || device.os || '') && (l.port === 445 || l.port === 139))) {
      st.warned.add(l.port);
      raise(device, {
        type: 'exposed_service', severity: 'medium',
        title: `${RISKY_PORTS[l.port]} (port ${l.port}) is listening on all interfaces${l.proc ? ' [' + l.proc + ']' : ''}`,
        action: 'Bind it to localhost or restrict it with a firewall.', detail: l,
      });
    }
  }

  // ---- 4. persist + push live -----------------------------------------------------------
  metricQ.push([device.id, ts, x, t.connections.length]);
  // decoy traps: a touch on a fake service or a changed decoy file is a near-certain sign of trouble
  for (const h of t.decoy_hits) {
    if (ignorable(h.ip)) continue;
    raise(device, { type: 'decoy_port', severity: isPrivateIp(h.ip) ? 'high' : 'medium', src_ip: h.ip, blockable: true,
      title: `Decoy trap touched: ${h.ip} connected to the fake service on port ${h.port}`, detail: { ports: [h.port] } });
  }
  if (t.decoy_files) {
    raise(device, { type: 'decoy_file', severity: 'critical', src_ip: null, blockable: false,
      title: `Ransomware tripwire: ${t.decoy_files.changed.length} decoy file(s) changed or deleted on ${device.name}`,
      detail: { files: t.decoy_files.changed, dir: t.decoy_files.dir },
      action: 'Something is changing or encrypting files. Isolate this device now (Devices page), then check what program is running.' });
  }
  if (t.cloak_state && t.cloak_state !== st.cloakState) { st.cloakState = String(t.cloak_state).slice(0, 12); db.prepare('UPDATE devices SET cloak_state=? WHERE id=?').run(st.cloakState, device.id); }
  if (t.isolated && t.isolated !== st.isoState) {
    st.isoState = t.isolated;
    db.prepare('UPDATE devices SET iso_state=? WHERE id=?').run(t.isolated, device.id);
    log(userId, device.id, t.isolated === 'on' ? 'WARN' : 'OK', `${device.name}: network isolation is ${t.isolated}`);
  }
  hub.emit(userId, 'telemetry', {
    device_id: device.id, ts, pps: Math.round(x), conns: t.connections.length, status: statusOf(st, ts),
    baseline: st.learned ? Math.round(st.mean) : null, threshold: st.thr ? Math.round(st.thr) : null,
    learning: st.learned ? 1 : Math.min(1, st.n / AUTO.WARMUP), power: t.power || null, enforce: t.enforce,
  });
  return { ok: true, blocks: desiredBlocks(userId, device.id), interval: t.interval, isolate: !!fresh(device).isolated, cloak: cloakFor(device.id) };
}

function topSource(t, pps) {
  if (t.sources.length) {
    const s = [...t.sources].sort((a, b) => b.pkts - a.pkts)[0];
    if (s.pkts >= 0.35 * pps) return { ip: s.ip, pkts: Math.round(s.pkts) };
  }
  // no packet sniffer (e.g. Windows): the dominant remote address in the socket table
  if (t.connections.length >= 3) {
    const m = new Map();
    for (const c of t.connections) m.set(c.ip, (m.get(c.ip) || 0) + 1);
    const [ip, n] = [...m].sort((a, b) => b[1] - a[1])[0];
    if (n >= 0.3 * t.connections.length && n >= 3) return { ip, connections: n };
  }
  const scanIps = Object.keys(t.scans || {});
  if (scanIps.length === 1) return { ip: scanIps[0], ports: t.scans[scanIps[0]] };
  return null;
}

// 24-hour memory of who touched which port, grouped by /24 (IPv4) or /48 (IPv6) network, to catch slow or spread-out scans.
const SWARM = { WINDOW: 24 * 3600 * 1000, PORTS_MULTI: 8, PORTS_SLOW: 6, SLOW_SPAN: 20 * 60 * 1000, MAX_NETS: 2000 };
const swarmMem = new Map(); // `${userId}|${prefix}` -> { ips: Map(ip -> Map(port -> lastTs)), first, raised }
function subnetOf(ip) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return ip.split('.').slice(0, 3).join('.') + '.0/24';
  const h = ip.toLowerCase().split('::')[0].split(':').slice(0, 3);
  return h.length === 3 ? h.join(':') + '::/48' : null;
}
function swarmFeed(userId, ip, ports, ts) {
  const net = subnetOf(ip); if (!net) return;
  const k = userId + '|' + net; let m = swarmMem.get(k);
  if (!m) { if (swarmMem.size >= SWARM.MAX_NETS) return; m = { ips: new Map(), first: ts, raised: 0 }; swarmMem.set(k, m); }
  let pm = m.ips.get(ip); if (!pm) { if (m.ips.size >= 64) return; pm = new Map(); m.ips.set(ip, pm); }
  for (const p of ports) pm.set(p, ts);
  m.last = ts;
}
function swarmSweep(device, ts) {
  const pre = device.user_id + '|';
  for (const [k, m] of swarmMem) {
    if (!k.startsWith(pre)) continue;
    const ports = new Map(); let top = null, topN = 0, first = Infinity;
    for (const [ip, pm] of m.ips) {
      for (const [p, at] of pm) { if (ts - at > SWARM.WINDOW) pm.delete(p); else { ports.set(p, at); first = Math.min(first, at); } }
      if (!pm.size) m.ips.delete(ip); else if (pm.size > topN) { top = ip; topN = pm.size; }
    }
    if (!m.ips.size) { swarmMem.delete(k); continue; }
    const multi = m.ips.size >= 2 && ports.size >= SWARM.PORTS_MULTI;
    const slow = m.ips.size === 1 && ports.size >= SWARM.PORTS_SLOW && ts - first >= SWARM.SLOW_SPAN;
    if ((multi || slow) && ports.size >= m.raised + 4) {
      m.raised = ports.size;
      const net = k.slice(pre.length);
      raise(device, { type: 'swarm_recon', severity: 'high', src_ip: top, blockable: true,
        title: multi ? `Distributed scan: ${m.ips.size} addresses in ${net} touched ${ports.size} different ports in the last 24 h` : `Slow scan: ${top} probed ${ports.size} different ports over ${Math.round((ts - first) / 60000)} min`,
        detail: { subnet: net, ips: [...m.ips.keys()].slice(0, 20), ports: [...ports.keys()].sort((a, b) => a - b).slice(0, 40), window_h: 24 } });
    }
  }
}
function trackScan(st, ip, ports, ts) {
  if (!ports || !ports.length) return;
  if (st.userId) swarmFeed(st.userId, ip, ports, ts);
  let m = st.scan.get(ip);
  if (!m) { m = new Map(); st.scan.set(ip, m); }
  for (const p of ports) m.set(p, ts);
}

function statusOf(st, ts = now()) {
  if (st.safeUntil > ts) return 'safe_mode';
  if (!st.learned) return 'learning';
  if (st.attackUntil > ts || st.over > 0) return 'under_attack';
  return 'nominal';
}

// Out-of-band events from sensors / PLC gateways, e.g. a physical anomaly (arc, over-temperature).
function ingestEvent(device, ev) {
  const userId = device.user_id;
  const st = stateFor(device);
  const sev = ['critical', 'high', 'medium', 'low', 'info'].includes(ev.severity) ? ev.severity : 'high';
  const ip = cleanIp(ev.src_ip);
  const title = str(ev.title, 200) || 'Sensor event';
  if (ev.action === 'shutdown') st.safeUntil = now() + clamp(ev.hold_s, 1, 3600, 30) * 1000;
  raise(device, {
    type: str(ev.type, 30) || 'sensor_event', severity: sev, title, src_ip: ip, blockable: !!ip && ev.block === true,
    action: ev.action === 'shutdown' ? 'Emergency shutdown: load shed, devices in safe mode. Awaiting operator reset.' : null,
    detail: { ...(ev.detail && typeof ev.detail === 'object' ? json(JSON.stringify(ev.detail).slice(0, 2000)) : {}), sensor: str(ev.sensor, 60) },
  });
  hub.emit(userId, 'telemetry_state', { device_id: device.id, status: statusOf(st) });
  return { ok: true };
}

// ------------------------------------------------------------------ background sweeps
function sweep() {
  const t = now();
  // expire blocks
  for (const b of db.prepare('SELECT * FROM blocks WHERE active=1 AND expires IS NOT NULL AND expires<?').all(t)) {
    db.prepare('UPDATE blocks SET active=0 WHERE id=?').run(b.id);
    hub.emit(b.user_id, 'unblock', { id: b.id, ip: b.ip });
    log(b.user_id, null, 'INFO', `Block expired: ${b.ip}`);
  }
  // offline watchdog (real agents only)
  for (const d of db.prepare("SELECT d.* FROM devices d JOIN users u ON u.id=d.user_id WHERE d.virtual=0 AND u.read_only=0 AND d.status='online'").all()) {
    if (t - (d.last_seen || 0) > 30000) {
      db.prepare("UPDATE devices SET status='offline' WHERE id=?").run(d.id);
      hub.emit(d.user_id, 'device', { id: d.id, status: 'offline', last_seen: d.last_seen });
      raise({ ...d, status: 'offline' }, { type: 'device_offline', severity: 'medium', title: `${d.name} stopped reporting`, action: 'Agent stopped, host is down or the network path is cut.' });
    }
  }
}
// Dead-man switch: an agent that was online and has been silent for more than 3 minutes raises a HIGH alert (once per outage).
function deadman() {
  const t = now();
  for (const d of db.prepare("SELECT d.* FROM devices d JOIN users u ON u.id=d.user_id WHERE d.virtual=0 AND u.read_only=0 AND d.last_seen IS NOT NULL AND d.status IN ('online','offline')").all()) {
    if (t - d.last_seen <= 180000) continue;
    if (db.prepare("SELECT 1 FROM alerts WHERE device_id=? AND type='heartbeat_lost' AND created>=?").get(d.id, d.last_seen)) continue;
    raise({ ...d, status: 'offline' }, { type: 'heartbeat_lost', severity: 'high', title: `Agent heartbeat lost — possible agent termination or host offline (${d.name})`, action: 'Check that the host is on and the NetGuard agent is running. Install it as a service to survive reboots.', detail: { last_seen: d.last_seen, silent_seconds: Math.round((t - d.last_seen) / 1000) } });
  }
}
function prune() {
  const t = now();
  flushMetrics();
  // 1-minute summaries (kept 30 days) are written for every complete minute older than 5 minutes, before raw rows are dropped after 6 h
  const upTo = Math.floor((t - 300000) / 60000) * 60000;
  db.prepare('INSERT OR REPLACE INTO metrics_1m(device_id,b,pps_avg,pps_max,conns_max,n) SELECT device_id, (ts/60000)*60000, AVG(pps), MAX(pps), MAX(conns), COUNT(*) FROM metrics WHERE ts<? GROUP BY device_id, (ts/60000)*60000').run(upTo);
  db.prepare('DELETE FROM metrics_1m WHERE b<?').run(t - 30 * 86400 * 1000);
  db.prepare('DELETE FROM incidents WHERE updated<?').run(t - 90 * 86400 * 1000);
  db.prepare('DELETE FROM metrics WHERE ts<?').run(t - 6 * 3600 * 1000);
  db.prepare('DELETE FROM alerts WHERE created<?').run(t - 90 * 86400 * 1000);
  for (const u of db.prepare('SELECT id FROM users').all()) {
    db.prepare('DELETE FROM logs WHERE user_id=? AND id < (SELECT COALESCE(MAX(id),0) FROM logs WHERE user_id=?) - 2000').run(u.id, u.id);
  }
  db.prepare('DELETE FROM blocks WHERE active=0 AND created<?').run(t - 30 * 86400 * 1000);
}
setInterval(sweep, 10000).unref();
setInterval(() => { try { deadman(); } catch (e) { console.error('deadman:', e.message); } }, 15000).unref();
setInterval(prune, 600000).unref();

// Live stats of the autonomous engine, per user (devices play the role of agents).
function getAgentActivityEngineStats(userId) {
  const rows = db.prepare('SELECT id, name, status, last_seen FROM devices WHERE user_id=? AND virtual=0').all(userId);
  const agents = rows.map((d) => {
    const st = states.get(d.id) || (() => { const r = db.prepare('SELECT base_n, base_mean, base_m2, base_var, base_learned FROM devices WHERE id=?').get(d.id) || {}; return { n: r.base_n || 0, mean: r.base_mean || 0, m2: r.base_m2 || 0, variance: r.base_var || 0, learned: !!r.base_learned }; })();
    const n = st ? st.n : 0, mean = st ? st.mean : 0;
    const sd = st ? Math.sqrt(st.learned ? st.variance : st.m2 / Math.max(1, n - 1)) : 0;
    return { id: d.id, name: d.name, status: d.status, last_seen: d.last_seen, samples: n, mean_pps: Math.round(mean), stddev_pps: Math.round(sd), calibrated: n >= AUTO.WARMUP };
  });
  const live = agents.filter((a) => a.samples > 0);
  const totalSamples = agents.reduce((a, b) => a + b.samples, 0);
  const avg = (k) => (live.length ? Math.round(live.reduce((a, b) => a + b[k], 0) / live.length) : 0);
  const avgMean = avg('mean_pps'), avgStdDev = avg('stddev_pps');
  return {
    engine_mode: 'Autonomous Welford + EMA (alpha = 0.05) Activity Engine', algorithm: 'Welford Online Variance + Exponential Moving Average', autonomous: true,
    warmup_target: AUTO.WARMUP, burst_floor_pps: AUTO.FLOOR_PPS, total_agents: rows.length, calibrated_agents: agents.filter((a) => a.calibrated).length,
    total_samples: totalSamples, learned_mean_pps: avgMean, learned_stddev_pps: avgStdDev,
    adaptive_ceiling_pps: Math.round(avgMean + Math.max(AUTO.SIGMA * avgStdDev, AUTO.FLOOR_PPS)),
    status: totalSamples >= AUTO.WARMUP ? 'CALIBRATED' : 'LEARNING_WARMUP', agents,
  };
}
// Forget what the engine learned for this user's real devices; it relearns from the next heartbeats.
function recalibrateUser(userId) {
  db.prepare('UPDATE devices SET base_n=0, base_mean=0, base_m2=0, base_var=0, base_learned=0 WHERE user_id=? AND virtual=0').run(userId);
  for (const d of db.prepare('SELECT id FROM devices WHERE user_id=? AND virtual=0').all(userId)) {
    const st = states.get(d.id);
    if (st) { st.n = 0; st.mean = 0; st.m2 = 0; st.variance = 0; st.learned = false; st.thr = null; st.over = 0; }
  }
}
function aiEngineStatus(userId) {
  const s = getAgentActivityEngineStats(userId);
  return { ...s, learned_std_pps: s.learned_stddev_pps, adaptive_threshold_pps: s.adaptive_ceiling_pps, calibrated_devices: s.calibrated_agents, total_devices: s.total_agents };
}

module.exports = {
  cloakFor,   plainReason, syncIncident, setIncidentStatus, flushMetrics, prune,
  getAgentActivityEngineStats, aiEngineStatus, recalibrateUser, AUTO,
  ingest, ingestEvent, addBlock, removeBlock, protectedReason, desiredBlocks, appliedCount, publicAlert, forgetDevice,
  log, stateFor, statusOf, states, deadman,
};
