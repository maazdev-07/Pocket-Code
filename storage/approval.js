// Document Approval & Admin Management System
// Enforces 7-day approval window: unapproved docs automatically move to Trash.
// Admin ID verification for approvals, and Super Admin for managing admins.
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { httpError, META } = require('./util');

const APPROVAL_WINDOW_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

// In-memory IP Rate Limiter to prevent brute-force attacks on Admin IDs
class RateLimiter {
  constructor(maxAttempts = 5, windowMs = 5 * 60 * 1000, lockoutMs = 15 * 60 * 1000) {
    this.maxAttempts = maxAttempts;
    this.windowMs = windowMs;
    this.lockoutMs = lockoutMs;
    this.records = new Map(); // ip -> { attempts, firstAttempt, lockedUntil }
  }

  check(ip) {
    if (!ip) return;
    const record = this.records.get(ip);
    if (!record) return;
    const now = Date.now();
    if (record.lockedUntil && record.lockedUntil > now) {
      const remainingSec = Math.ceil((record.lockedUntil - now) / 1000);
      const remainingMin = Math.ceil(remainingSec / 60);
      const err = httpError(429, `Too many failed attempts from this IP. Locked out for ${remainingMin} more minute${remainingMin > 1 ? 's' : ''}.`);
      err.headers = { 'Retry-After': String(remainingSec) };
      throw err;
    }
    if (record.lockedUntil && record.lockedUntil <= now) {
      this.records.delete(ip);
    }
  }

  async recordFailure(ip) {
    if (!ip) return { attemptsLeft: this.maxAttempts - 1 };
    const now = Date.now();
    let record = this.records.get(ip);

    if (!record || (now - record.firstAttempt > this.windowMs)) {
      if (this.records.size > 5000) {
        for (const [k, v] of this.records) {
          if ((v.lockedUntil && v.lockedUntil <= now) || (!v.lockedUntil && now - v.firstAttempt > this.windowMs)) {
            this.records.delete(k);
          }
        }
      }
      record = { attempts: 1, firstAttempt: now, lockedUntil: 0 };
      this.records.set(ip, record);
      // Introduce an artificial delay to defeat automated rapid brute-force attacks
      await new Promise(r => setTimeout(r, 800));
      return { attemptsLeft: this.maxAttempts - 1 };
    }

    record.attempts++;
    await new Promise(r => setTimeout(r, 800));

    if (record.attempts >= this.maxAttempts) {
      record.lockedUntil = now + this.lockoutMs;
      const remainingSec = Math.ceil(this.lockoutMs / 1000);
      const remainingMin = Math.ceil(remainingSec / 60);
      const err = httpError(429, `Too many failed attempts. Your IP has been temporarily locked out for ${remainingMin} minutes.`);
      err.headers = { 'Retry-After': String(remainingSec) };
      throw err;
    }

    return { attemptsLeft: this.maxAttempts - record.attempts };
  }

  recordSuccess(ip) {
    if (!ip) return;
    this.records.delete(ip);
  }
}

// Live reader for .env to detect any credentials/key changes immediately without server restart
function getLiveEnv() {
  const envPath = path.join(__dirname, '..', '.env');
  const env = { ...process.env };
  try {
    if (fs.existsSync(envPath)) {
      const content = fs.readFileSync(envPath, 'utf8');
      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const match = trimmed.match(/^([\w.-]+)\s*=\s*(.*)?$/);
        if (match) {
          let val = (match[2] || '').trim();
          if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
          }
          env[match[1]] = val;
          process.env[match[1]] = val;
        }
      }
    }
  } catch {}
  return env;
}

class ApprovalManager {
  constructor() {
    this.admins = [];
    this.approvals = {};
    this.superAdminKey = 'superadmin';
    this.localMetaDir = null;
    this.initialized = false;
    this.rateLimiter = new RateLimiter();
  }

  async init(storage, env = {}) {
    const live = getLiveEnv();
    this.superAdminKey = (live.SUPER_ADMIN_KEY && String(live.SUPER_ADMIN_KEY).trim()) || (env.SUPER_ADMIN_KEY && String(env.SUPER_ADMIN_KEY).trim()) || 'superadmin';
    const rootDir = live.DATA_DIR || env.DATA_DIR || path.join(__dirname, '..', 'data');
    this.localMetaDir = path.join(rootDir, '.meta');

    try {
      await fsp.mkdir(this.localMetaDir, { recursive: true });
    } catch {}

    // Load Admins
    try {
      let adminsRaw = null;
      if (typeof storage.readText === 'function') {
        try { adminsRaw = await storage.readText([META, 'admins.json']); } catch {}
      }
      if (!adminsRaw) {
        try { adminsRaw = await fsp.readFile(path.join(this.localMetaDir, 'admins.json'), 'utf8'); } catch {}
      }

      if (adminsRaw) {
        this.admins = JSON.parse(adminsRaw);
      } else {
        this.admins = [];
      }

      // If user configured a custom SUPER_ADMIN_KEY (not 'superadmin'), remove the starter placeholder ADM-001
      if (this.superAdminKey !== 'superadmin') {
        const hadDummy = this.admins.some(a => a.id === 'ADM-001' && (a.approvalsCount || 0) === 0);
        if (hadDummy) {
          this.admins = this.admins.filter(a => !(a.id === 'ADM-001' && (a.approvalsCount || 0) === 0));
          await this.saveAdmins(storage);
        }
      }
    } catch (err) {
      console.warn('[Approval] Failed to load admins:', err.message);
      this.admins = [];
    }

    // Load Approvals
    try {
      let approvalsRaw = null;
      if (typeof storage.readText === 'function') {
        try { approvalsRaw = await storage.readText([META, 'approvals.json']); } catch {}
      }
      if (!approvalsRaw) {
        try { approvalsRaw = await fsp.readFile(path.join(this.localMetaDir, 'approvals.json'), 'utf8'); } catch {}
      }

      if (approvalsRaw) {
        this.approvals = JSON.parse(approvalsRaw);
      } else {
        this.approvals = {};
      }
    } catch (err) {
      console.warn('[Approval] Failed to load approvals:', err.message);
      this.approvals = {};
    }

    this.initialized = true;

    // Run initial cleanup of any expired pending documents
    try {
      await this.checkAndTrashExpired(storage);
    } catch (e) {
      console.warn('[Approval] Startup expiry check warning:', e.message);
    }
  }

  async saveAdmins(storage) {
    const json = JSON.stringify(this.admins, null, 2);
    if (this.localMetaDir) {
      try { await fsp.writeFile(path.join(this.localMetaDir, 'admins.json'), json, 'utf8'); } catch {}
    }
    if (storage && typeof storage.writeText === 'function') {
      try { await storage.writeText([META, 'admins.json'], json); } catch (e) {
        console.warn('[Approval] Storage save admins warning:', e.message);
      }
    }
  }

  async saveApprovals(storage) {
    const json = JSON.stringify(this.approvals, null, 2);
    if (this.localMetaDir) {
      try { await fsp.writeFile(path.join(this.localMetaDir, 'approvals.json'), json, 'utf8'); } catch {}
    }
    if (storage && typeof storage.writeText === 'function') {
      try { await storage.writeText([META, 'approvals.json'], json); } catch (e) {
        console.warn('[Approval] Storage save approvals warning:', e.message);
      }
    }
  }

  verifySuperAdmin(key) {
    if (!key || typeof key !== 'string') return false;
    const env = getLiveEnv();
    const currentKey = (env.SUPER_ADMIN_KEY && String(env.SUPER_ADMIN_KEY).trim()) || this.superAdminKey || 'superadmin';
    const a = Buffer.from(String(key).trim());
    const b = Buffer.from(currentKey);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  verifyAdmin(adminId) {
    if (!adminId || typeof adminId !== 'string') return null;
    const trimmedId = adminId.trim();
    if (!trimmedId) return null;
    if (this.verifySuperAdmin(trimmedId)) {
      return { id: 'superadmin', name: 'Super Admin', isSuper: true };
    }
    const env = getLiveEnv();
    const envAdminId = (env.ADMIN_ID && String(env.ADMIN_ID).trim()) || (env.ADMIN_KEY && String(env.ADMIN_KEY).trim()) || '';
    if (envAdminId && trimmedId.toLowerCase() === envAdminId.toLowerCase()) {
      return { id: envAdminId, name: 'Authorized Admin', isSuper: false };
    }
    const admin = this.admins.find(a => a.id.toLowerCase() === trimmedId.toLowerCase());
    if (admin) {
      return { id: admin.id, name: admin.name, isSuper: false };
    }
    return null;
  }

  getDocKey(parts) {
    return Array.isArray(parts) ? parts.join('/') : String(parts);
  }

  getDocStatus(parts, fallbackMtime = Date.now()) {
    const key = this.getDocKey(parts);
    const doc = this.approvals[key];
    const now = Date.now();

    if (doc) {
      if (doc.status === 'pending') {
        const msLeft = Math.max(0, (doc.expiresAt || (doc.uploadedAt + APPROVAL_WINDOW_MS)) - now);
        const daysLeft = Number((msLeft / (24 * 60 * 60 * 1000)).toFixed(1));
        const days = Math.floor(msLeft / (24 * 60 * 60 * 1000));
        const hours = Math.floor((msLeft % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000));
        const mins = Math.floor((msLeft % (60 * 60 * 1000)) / (60 * 1000));
        const timeLeftFormatted = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${mins}m` : `${mins}m left`;

        return {
          status: 'pending',
          uploadedAt: doc.uploadedAt,
          uploadedBy: doc.uploadedBy || 'Anonymous',
          expiresAt: doc.expiresAt,
          daysLeft,
          timeLeftFormatted,
        };
      }
      return {
        status: doc.status,
        uploadedAt: doc.uploadedAt,
        uploadedBy: doc.uploadedBy || 'Anonymous',
        approvedAt: doc.approvedAt,
        approvedBy: doc.approvedBy,
        adminName: doc.adminName || doc.approvedBy || 'Admin',
      };
    }

    // If file existed prior to approval tracking, treat as approved so it's not trashed
    return {
      status: 'approved',
      uploadedAt: fallbackMtime,
      uploadedBy: null,
      approvedAt: fallbackMtime,
      approvedBy: null,
      adminName: null,
    };
  }

  async recordUpload(storage, parts, uploaderName = '') {
    const key = this.getDocKey(parts);
    const now = Date.now();
    const existing = this.approvals[key];
    const uploader = (uploaderName && String(uploaderName).trim()) || existing?.uploadedBy || 'Anonymous';
    this.approvals[key] = {
      path: parts,
      name: parts.at(-1),
      status: 'pending',
      uploadedAt: now,
      expiresAt: now + APPROVAL_WINDOW_MS,
      uploadedBy: uploader,
      approvedAt: null,
      approvedBy: null,
      adminName: null,
    };
    await this.saveApprovals(storage);
  }

  async recordMove(storage, fromParts, toParts) {
    const fromKey = this.getDocKey(fromParts);
    const toKey = this.getDocKey(toParts);
    if (this.approvals[fromKey]) {
      this.approvals[toKey] = {
        ...this.approvals[fromKey],
        path: toParts,
        name: toParts.at(-1),
      };
      delete this.approvals[fromKey];
      await this.saveApprovals(storage);
    }
  }

  async recordDelete(storage, parts) {
    const key = this.getDocKey(parts);
    if (this.approvals[key]) {
      this.approvals[key].status = 'trashed';
      this.approvals[key].trashedAt = Date.now();
      await this.saveApprovals(storage);
    }
  }

  async lookupAdmin(adminId, ip = '') {
    if (ip) {
      this.rateLimiter.check(ip);
    }

    const trimmedId = String(adminId || '').trim();
    if (!trimmedId || trimmedId.length < 3) return { ok: true, found: false };

    // Do NOT expose Super Admin key on public lookup (security against enumeration)
    const env = getLiveEnv();
    const envAdminId = (env.ADMIN_ID && String(env.ADMIN_ID).trim()) || (env.ADMIN_KEY && String(env.ADMIN_KEY).trim()) || '';
    if (envAdminId && trimmedId.toLowerCase() === envAdminId.toLowerCase()) {
      return { ok: true, found: true, name: 'Configured Admin', isSuper: false };
    }

    const admin = this.admins.find(a => a.id.toLowerCase() === trimmedId.toLowerCase());
    if (admin) {
      return { ok: true, found: true, name: admin.name, isSuper: false, id: admin.id };
    }

    if (ip) {
      await this.rateLimiter.recordFailure(ip);
    }
    return { ok: true, found: false };
  }

  async approveDoc(storage, parts, adminId, adminNameOverride = '', isSuperSession = false, ip = '') {
    if (!isSuperSession && ip) {
      this.rateLimiter.check(ip);
    }

    const key = this.getDocKey(parts);
    const now = Date.now();
    const trimmedId = String(adminId || '').trim();

    const env = getLiveEnv();
    const isSuper = isSuperSession || (trimmedId ? this.verifySuperAdmin(trimmedId) : false);

    // Also support optional ADMIN_ID or ADMIN_KEY in .env
    const envAdminId = (env.ADMIN_ID && String(env.ADMIN_ID).trim()) || (env.ADMIN_KEY && String(env.ADMIN_KEY).trim()) || '';
    const isEnvAdmin = envAdminId && trimmedId && trimmedId.toLowerCase() === envAdminId.toLowerCase();

    const admin = trimmedId ? this.admins.find(a => a.id.toLowerCase() === trimmedId.toLowerCase()) : null;

    if (!admin && !isSuper && !isEnvAdmin) {
      if (!isSuperSession && ip) {
        const failInfo = await this.rateLimiter.recordFailure(ip);
        if (!trimmedId) throw httpError(400, 'Admin ID is required');
        const attemptsMsg = failInfo?.attemptsLeft !== undefined ? ` (${failInfo.attemptsLeft} attempt${failInfo.attemptsLeft === 1 ? '' : 's'} remaining)` : '';
        throw httpError(403, `Invalid Admin ID. Only authorized admins can approve documents.${attemptsMsg}`);
      }
      if (!trimmedId) throw httpError(400, 'Admin ID is required');
      throw httpError(403, 'Invalid Admin ID. Only authorized admins can approve documents.');
    }

    if (ip) {
      this.rateLimiter.recordSuccess(ip);
    }

    if (!this.approvals[key]) {
      this.approvals[key] = {
        path: parts,
        name: parts.at(-1),
        uploadedAt: now,
        expiresAt: now + APPROVAL_WINDOW_MS,
        uploadedBy: 'Anonymous',
      };
    }

    const doc = this.approvals[key];
    doc.status = 'approved';
    doc.approvedAt = now;
    doc.approvedBy = isSuper ? 'Super Admin' : (admin ? admin.id : envAdminId);
    doc.adminName = isSuper ? 'Super Admin' : (admin ? admin.name : 'Authorized Admin');

    if (admin) {
      admin.approvalsCount = (admin.approvalsCount || 0) + 1;
      await this.saveAdmins(storage);
    }
    await this.saveApprovals(storage);

    return {
      ok: true,
      approval: {
        status: 'approved',
        uploadedAt: doc.uploadedAt,
        uploadedBy: doc.uploadedBy || 'Anonymous',
        approvedAt: doc.approvedAt,
        approvedBy: doc.approvedBy,
        adminName: doc.adminName,
      },
    };
  }

  async checkAndTrashExpired(storage) {
    const now = Date.now();
    let changed = false;
    const trashed = [];

    for (const [key, doc] of Object.entries(this.approvals)) {
      if (doc.status === 'pending' && doc.expiresAt && doc.expiresAt <= now) {
        try {
          if (Array.isArray(doc.path) && (await storage.fileExists(doc.path))) {
            await storage.trash.put(doc.path);
            trashed.push(doc.path);
          }
        } catch (err) {
          console.warn(`[Approval] Error auto-trashing expired doc ${key}:`, err.message);
        }
        doc.status = 'trashed';
        doc.trashedAt = now;
        doc.trashReason = 'Not approved within 7 days';
        changed = true;
      }
    }

    if (changed) {
      await this.saveApprovals(storage);
    }
    return trashed;
  }

  async checkAndTrashFolder(storage, folderParts) {
    const now = Date.now();
    const prefix = folderParts.length ? `${folderParts.join('/')}/` : '';
    let changed = false;

    for (const [key, doc] of Object.entries(this.approvals)) {
      if (doc.status === 'pending' && (!prefix || key.startsWith(prefix))) {
        if (doc.expiresAt && doc.expiresAt <= now) {
          try {
            if (Array.isArray(doc.path) && (await storage.fileExists(doc.path))) {
              await storage.trash.put(doc.path);
            }
          } catch (err) {
            console.warn(`[Approval] Error auto-trashing doc ${key}:`, err.message);
          }
          doc.status = 'trashed';
          doc.trashedAt = now;
          doc.trashReason = 'Not approved within 7 days';
          changed = true;
        }
      }
    }

    if (changed) {
      await this.saveApprovals(storage);
    }
  }

  listAdmins() {
    const env = getLiveEnv();
    const envAdminId = (env.ADMIN_ID && String(env.ADMIN_ID).trim()) || '';
    const list = this.admins.map(a => ({
      id: a.id,
      name: a.name,
      createdAt: a.createdAt,
      approvalsCount: a.approvalsCount || 0,
    }));
    if (envAdminId && !list.some(a => a.id.toLowerCase() === envAdminId.toLowerCase())) {
      list.unshift({
        id: envAdminId,
        name: 'Admin (.env)',
        createdAt: 0,
        approvalsCount: 0,
        isEnv: true,
      });
    }
    return list;
  }

  async addAdmin(storage, { id, name }) {
    const cleanId = String(id || '').trim();
    const cleanName = String(name || '').trim();

    if (!cleanId || cleanId.length < 2 || cleanId.length > 50) {
      throw httpError(400, 'Admin ID must be between 2 and 50 characters');
    }
    if (!/^[\w\-\.]+$/.test(cleanId)) {
      throw httpError(400, 'Admin ID can only contain letters, numbers, hyphens, and dots');
    }
    if (!cleanName || cleanName.length > 100) {
      throw httpError(400, 'Admin name must be between 1 and 100 characters');
    }

    if (this.admins.some(a => a.id.toLowerCase() === cleanId.toLowerCase())) {
      throw httpError(409, `Admin ID "${cleanId}" already exists`);
    }

    const newAdmin = {
      id: cleanId,
      name: cleanName,
      createdAt: Date.now(),
      approvalsCount: 0,
    };

    this.admins.push(newAdmin);
    await this.saveAdmins(storage);
    return newAdmin;
  }

  async removeAdmin(storage, id) {
    const cleanId = String(id || '').trim().toLowerCase();
    const idx = this.admins.findIndex(a => a.id.toLowerCase() === cleanId);
    if (idx === -1) {
      throw httpError(404, 'Admin not found');
    }
    const removed = this.admins.splice(idx, 1)[0];
    await this.saveAdmins(storage);
    return removed;
  }

  async listPending(storage) {
    await this.checkAndTrashExpired(storage);
    const now = Date.now();
    const list = [];

    for (const [key, doc] of Object.entries(this.approvals)) {
      if (doc.status === 'pending') {
        const msLeft = Math.max(0, (doc.expiresAt || (doc.uploadedAt + APPROVAL_WINDOW_MS)) - now);
        const days = Math.floor(msLeft / (24 * 60 * 60 * 1000));
        const hours = Math.floor((msLeft % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000));
        const mins = Math.floor((msLeft % (60 * 60 * 1000)) / (60 * 1000));
        const timeLeftFormatted = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${mins}m` : `${mins}m left`;

        list.push({
          key,
          path: doc.path,
          name: doc.name || doc.path.at(-1),
          uploadedAt: doc.uploadedAt,
          uploadedBy: doc.uploadedBy || 'Anonymous',
          expiresAt: doc.expiresAt,
          daysLeft: Number((msLeft / (24 * 60 * 60 * 1000)).toFixed(1)),
          timeLeftFormatted,
        });
      }
    }

    return list.sort((a, b) => a.expiresAt - b.expiresAt);
  }

  async approveAll(storage, adminOrSuperId = 'Super Admin', isSuper = true) {
    const pending = await this.listPending(storage);
    const results = [];
    for (const item of pending) {
      try {
        const res = await this.approveDoc(storage, item.path, adminOrSuperId, 'Super Admin', isSuper);
        results.push({ path: item.path, ok: true, res });
      } catch (err) {
        results.push({ path: item.path, ok: false, error: err.message });
      }
    }
    return results;
  }
}

const approvalManager = new ApprovalManager();
module.exports = { approvalManager, RateLimiter, APPROVAL_WINDOW_MS, getLiveEnv };
