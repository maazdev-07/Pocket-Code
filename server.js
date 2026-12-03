// DevLocker — zero-dependency Node server.
// Files are stored in Supabase Storage (if configured) or on local disk.
const http = require('node:http');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { httpError, isReserved, streamToBuffer, encodeRFC5987 } = require('./storage/util');
const { createStorage, TRASH_DAYS } = require('./storage');
const { createZip } = require('./storage/zip');
const { approvalManager, RateLimiter, APPROVAL_WINDOW_MS, getLiveEnv } = require('./storage/approval');
const authRateLimiter = new RateLimiter();

// Load .env if present (Node 20.12+).
try { process.loadEnvFile(path.join(__dirname, '.env')); } catch {}

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD = (Number(process.env.MAX_UPLOAD_MB) || 25) * 1024 * 1024;
const defaultStorageLimitMb = (process.env.B2_BUCKET_NAME || process.env.B2_APPLICATION_KEY_ID || process.env.B2_ACCESS_KEY_ID) ? 10240 : 1024;
const STORAGE_LIMIT = (Number(process.env.STORAGE_LIMIT_MB) || defaultStorageLimitMb) * 1024 * 1024;
const KEEP_ALIVE_HOURS = process.env.KEEP_ALIVE_HOURS !== undefined ? Number(process.env.KEEP_ALIVE_HOURS) : 6;
const getAccessKey = () => (getLiveEnv().ACCESS_KEY && String(getLiveEnv().ACCESS_KEY).trim()) || '';
const PUBLIC_DIR = path.join(__dirname, 'public');

const storage = createStorage(process.env, __dirname);

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon',
  '.pdf': 'application/pdf', '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav', '.txt': 'text/plain; charset=utf-8', '.md': 'text/plain; charset=utf-8',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.doc': 'application/msword', '.csv': 'text/csv; charset=utf-8', '.rtf': 'application/rtf',
};

// Names: no slashes, no control chars, not "." / "..", not reserved, sane length.
function validName(name) {
  return typeof name === 'string' && name.length > 0 && name.length <= 200 &&
    !/[\/\\\x00-\x1f]/.test(name) && name !== '.' && name !== '..' &&
    !isReserved(name) && name.trim() === name;
}

// Blocked executables, malware, scripts, installers and dangerous files
const BLOCKED_EXTS = new Set([
  '.exe', '.dll', '.so', '.dylib', '.com', '.scr', '.pif', '.application', '.gadget',
  '.msi', '.msp', '.cpl', '.msc', '.jar', '.bin', '.sys', '.drv',
  '.bat', '.cmd', '.vbs', '.vbe', '.wsf', '.wsc', '.hta',
  '.ps1', '.ps1xml', '.ps2', '.ps2xml', '.psc1', '.psc2',
  '.reg', '.inf', '.isu',
  '.app', '.pkg', '.dmg', '.deb', '.rpm', '.apk',
  '.lnk', '.url'
]);

function isBlockedExecutable(name) {
  if (!name || typeof name !== 'string') return false;
  const ext = path.extname(name).toLowerCase();
  return BLOCKED_EXTS.has(ext);
}

const MAX_DEPTH = 32;
function checkPath(parts, what) {
  if (parts.length > MAX_DEPTH) throw httpError(400, 'Folder nesting too deep');
  if (!parts.every(validName)) throw httpError(400, `Invalid ${what} name`);
  if (what === 'file' && isBlockedExecutable(parts.at(-1))) {
    throw httpError(400, 'Executable and dangerous files (.exe, etc.) cannot be uploaded');
  }
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'no-referrer',
};

function send(res, status, body, headers = {}) {
  const isJson = typeof body !== 'string' && !Buffer.isBuffer(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': isJson ? 'application/json' : 'text/plain; charset=utf-8',
    ...headers,
  });
  res.end(isJson ? JSON.stringify(body) : body);
}

async function readJson(req) {
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 1e5) throw httpError(413, 'Too large'); }
  try { return JSON.parse(raw || '{}'); } catch { throw httpError(400, 'Bad JSON'); }
}

/* ---------- Keys ---------- */

function cookie(req, name) {
  const c = (req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(`${name}=`));
  return c ? decodeURIComponent(c.slice(name.length + 1)) : '';
}
function keyMatches(given, expected) {
  const a = Buffer.from(String(given || '')), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const canView = (req) => !getAccessKey() || keyMatches(cookie(req, 'key'), getAccessKey());
function setCookie(req, name, value, maxAge) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || req.socket?.encrypted ? '; Secure' : '';
  const maxAgeStr = typeof maxAge === 'number' ? `; Max-Age=${maxAge}` : '';
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax${maxAgeStr}${secure}`;
}

async function handleAuth(req, res) {
  if (req.method === 'DELETE') return send(res, 200, { ok: true }, { 'Set-Cookie': setCookie(req, 'key', '', 0) });
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  const ip = getClientIp(req);
  authRateLimiter.check(ip);
  const { key } = await readJson(req);
  const expected = getAccessKey();
  if (!expected) return send(res, 200, { ok: true });
  if (!keyMatches(key, expected)) {
    await authRateLimiter.recordFailure(ip);
    throw httpError(401, 'Wrong key');
  }
  authRateLimiter.recordSuccess(ip);
  return send(res, 200, { ok: true }, { 'Set-Cookie': setCookie(req, 'key', key, 60 * 60 * 24 * 365) });
}

function getClientIp(req) {
  const trustProxy = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true'
    || Boolean(process.env.NETLIFY || process.env.RENDER || process.env.VERCEL);
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      const first = forwarded.split(',')[0].trim();
      if (first) return first;
    }
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function canSuperAdmin(req) {
  const headerKey = req.headers['x-super-key'];
  const cookieKey = cookie(req, 'skey');
  return approvalManager.verifySuperAdmin(headerKey || cookieKey);
}

function getAdminSession(req) {
  if (canSuperAdmin(req)) {
    return { role: 'superadmin', id: 'superadmin', name: 'Super Admin', isSuper: true };
  }
  const headerId = req.headers['x-admin-id'];
  const cookieId = cookie(req, 'admin_id');
  const adminId = headerId || cookieId;
  if (!adminId) return null;
  const verified = approvalManager.verifyAdmin(adminId);
  if (verified) {
    return { role: verified.isSuper ? 'superadmin' : 'admin', ...verified };
  }
  return null;
}

function canAdmin(req) {
  return Boolean(getAdminSession(req));
}

async function handleAdminAuth(req, res) {
  if (req.method === 'DELETE') {
    return send(res, 200, { ok: true }, {
      'Set-Cookie': [
        setCookie(req, 'admin_id', '', 0),
        setCookie(req, 'skey', '', 0),
      ],
    });
  }
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  const ip = getClientIp(req);
  authRateLimiter.check(ip);
  const { adminId } = await readJson(req);
  if (!adminId) throw httpError(400, 'Admin ID is required');
  const verified = approvalManager.verifyAdmin(adminId);
  if (!verified) {
    const failInfo = await authRateLimiter.recordFailure(ip);
    const attemptsMsg = failInfo?.attemptsLeft !== undefined ? ` (${failInfo.attemptsLeft} attempt${failInfo.attemptsLeft === 1 ? '' : 's'} remaining)` : '';
    throw httpError(401, `Invalid Admin ID. Please check your assigned ID.${attemptsMsg}`);
  }
  authRateLimiter.recordSuccess(ip);
  const role = verified.isSuper ? 'superadmin' : 'admin';
  const cookieVal = verified.isSuper ? adminId : verified.id;
  const headers = {
    'Set-Cookie': setCookie(req, verified.isSuper ? 'skey' : 'admin_id', cookieVal),
  };
  return send(res, 200, {
    ok: true,
    role,
    name: verified.name,
    id: verified.id,
  }, headers);
}

async function handleApproval(req, res, url, parts) {
  const m = req.method;
  const action = parts[0];
  const ip = getClientIp(req);

  if (action === 'approve') {
    if (m !== 'POST') throw httpError(405, 'Method not allowed');
    const { path: filePath, adminId, adminName } = await readJson(req);
    if (!Array.isArray(filePath)) throw httpError(400, 'Invalid file path');
    const session = getAdminSession(req);
    const effectiveId = (adminId && String(adminId).trim()) || session?.id;
    const effectiveName = adminName || session?.name;
    const isSuperSession = Boolean(session?.isSuper);
    const result = await approvalManager.approveDoc(storage, filePath, effectiveId, effectiveName, isSuperSession, ip);
    return send(res, 200, result);
  }

  if (action === 'lookup') {
    if (m !== 'GET') throw httpError(405, 'Method not allowed');
    const id = url.searchParams.get('id');
    const info = await approvalManager.lookupAdmin(id, ip);
    return send(res, 200, info);
  }

  if (action === 'status') {
    if (m !== 'GET') throw httpError(405, 'Method not allowed');
    const fileParam = url.searchParams.get('file');
    if (!fileParam) throw httpError(400, 'Missing file param');
    const filePath = fileParam.split('/').filter(Boolean);
    const status = approvalManager.getDocStatus(filePath);
    return send(res, 200, status);
  }

  throw httpError(404, 'Not found');
}

async function handleSuperAdmin(req, res, url, parts) {
  const m = req.method;
  const action = parts[0];

  if (action === 'login') {
    if (m !== 'POST') throw httpError(405, 'Method not allowed');
    const ip = getClientIp(req);
    authRateLimiter.check(ip);
    const { key } = await readJson(req);
    if (!approvalManager.verifySuperAdmin(key)) {
      await authRateLimiter.recordFailure(ip);
      throw httpError(401, 'Wrong Super Admin key');
    }
    authRateLimiter.recordSuccess(ip);
    return send(res, 200, { ok: true }, {
      'Set-Cookie': setCookie(req, 'skey', key),
    });
  }

  if (action === 'logout') {
    return send(res, 200, { ok: true }, {
      'Set-Cookie': [
        setCookie(req, 'skey', '', 0),
        setCookie(req, 'admin_id', '', 0),
      ],
    });
  }

  if (action === 'lookup') {
    if (m !== 'GET') throw httpError(405, 'Method not allowed');
    const id = url.searchParams.get('id');
    const info = approvalManager.lookupAdmin(id);
    return send(res, 200, info);
  }

  if (action === 'status') {
    return send(res, 200, {
      isSuperAdmin: canSuperAdmin(req),
      adminsCount: approvalManager.admins.length,
    });
  }

  // All subsequent actions require Super Admin authentication
  if (!canSuperAdmin(req)) {
    throw httpError(401, 'Super Admin authorization required');
  }

  if (action === 'admins') {
    if (m === 'GET') {
      return send(res, 200, { ok: true, admins: approvalManager.listAdmins() });
    }
    if (m === 'POST') {
      const { id, name } = await readJson(req);
      const newAdmin = await approvalManager.addAdmin(storage, { id, name });
      return send(res, 201, { ok: true, admin: newAdmin });
    }
    if (m === 'DELETE') {
      const adminId = parts[1];
      if (!adminId) throw httpError(400, 'Admin ID is required');
      const removed = await approvalManager.removeAdmin(storage, adminId);
      return send(res, 200, { ok: true, removed });
    }
  }

  if (action === 'pending') {
    if (m === 'GET') {
      const pending = await approvalManager.listPending(storage);
      return send(res, 200, { ok: true, pending });
    }
  }

  if (action === 'approve') {
    if (m !== 'POST') throw httpError(405, 'Method not allowed');
    const { path: filePath } = await readJson(req);
    if (!Array.isArray(filePath)) throw httpError(400, 'Invalid file path');
    const result = await approvalManager.approveDoc(storage, filePath, 'Super Admin', 'Super Admin', true);
    return send(res, 200, result);
  }

  if (action === 'approve-all') {
    if (m === 'POST') {
      const results = await approvalManager.approveAll(storage, 'Super Admin', true);
      return send(res, 200, { ok: true, results });
    }
  }

  throw httpError(404, 'Not found');
}

/* ---------- Folders & files ----------
   /api/folders/<path...>  GET list · POST create child {name} · PATCH rename {name} · DELETE (to trash)
   /api/files/<path...>    GET content (?download) · PUT upload (?overwrite=1&mkdirs=1) · PATCH rename · DELETE (to trash)
   /api/zip/<path...>      GET folder as .zip
   /api/trash              GET list · DELETE empty
   /api/trash/<id>         POST restore · DELETE forever
   /api/usage              GET storage used */

async function handleFolders(req, res, parts) {
  const m = req.method;
  checkPath(parts, 'folder');
  if (!(await storage.folderExists(parts))) throw httpError(404, 'Folder not found');

  if (m === 'GET') {
    await approvalManager.checkAndTrashFolder(storage, parts);
    const { folders, files } = await storage.list(parts);
    const byName = (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
    const filesWithApproval = (parts.length ? files.sort(byName) : []).map(f => {
      const apprv = approvalManager.getDocStatus([...parts, f.name], f.updated);
      return { ...f, approval: apprv };
    });
    return send(res, 200, {
      folders: folders.sort(byName),
      files: filesWithApproval,
    });
  }
  if (m === 'POST') {
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to create folders');
    const { name } = await readJson(req);
    if (!validName(name)) throw httpError(400, 'Invalid folder name');
    const target = [...parts, name];
    checkPath(target, 'folder');
    if (await storage.exists(target)) throw httpError(409, 'A file or folder with that name already exists');
    await storage.createFolder(target);
    return send(res, 201, { name, count: 0, updated: Date.now() });
  }
  if (!parts.length) throw httpError(405, 'Method not allowed');
  if (m === 'PATCH') {
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to rename or move folders');
    const body = await readJson(req);
    const targetParent = Array.isArray(body.destination) ? body.destination : parts.slice(0, -1);
    const targetName = (body.name && typeof body.name === 'string') ? body.name.trim() : parts.at(-1);
    if (!validName(targetName)) throw httpError(400, 'Invalid folder name');
    const target = [...targetParent, targetName];
    checkPath(target, 'folder');
    if (target.length === parts.length && target.every((p, i) => p === parts[i])) return send(res, 200, { ok: true, path: target });
    if (targetParent.length >= parts.length && parts.every((p, i) => targetParent[i] === p)) {
      throw httpError(400, 'Cannot move a folder into itself or its subfolder');
    }
    if (targetParent.length && !(await storage.folderExists(targetParent))) throw httpError(404, 'Destination folder not found');
    if (await storage.exists(target)) throw httpError(409, 'A file or folder with that name already exists');
    await storage.move(parts, target);
    return send(res, 200, { ok: true, path: target });
  }
  if (m === 'DELETE') {
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to delete folders');
    return send(res, 200, { ok: true, trashId: await storage.trash.put(parts) });
  }
  throw httpError(405, 'Method not allowed');
}

async function handleFiles(req, res, parts, url) {
  const m = req.method;
  checkPath(parts, 'file');
  if (parts.length < 2) throw httpError(400, 'Files must be inside a folder');
  const parent = parts.slice(0, -1), file = parts.at(-1);

  if (m === 'PUT') {
    // ?mkdirs=1 creates missing parent folders (used by folder upload).
    if (url.searchParams.get('mkdirs') !== '1' && !(await storage.folderExists(parent))) throw httpError(404, 'Folder not found');
    if (await storage.folderExists(parts)) throw httpError(409, 'A folder with that name already exists');
    const length = Number(req.headers['content-length'] || 0);
    if (length > MAX_UPLOAD) throw httpError(413, `File too large (max ${Math.round(MAX_UPLOAD / 1048576)} MB)`);
    const { used } = await storage.usage();
    if (used + length > STORAGE_LIMIT) throw httpError(507, 'Storage is full. Empty the trash or delete files to free space.');
    const exists = await storage.fileExists(parts);
    if (exists && !canAdmin(req)) {
      throw httpError(403, 'Admin privileges required to overwrite existing files');
    }
    const size = await storage.writeFile(parts, req, {
      overwrite: url.searchParams.get('overwrite') === '1',
      maxBytes: MAX_UPLOAD,
      length,
    });
    storage.addUsage(size);
    const adminSession = getAdminSession(req);
    const uploader = (adminSession ? (adminSession.name || adminSession.id) : decodeURIComponent(req.headers['x-uploaded-by'] || url.searchParams.get('uploadedBy') || '').trim());
    await approvalManager.recordUpload(storage, parts, uploader);
    if (adminSession) {
      await approvalManager.approveDoc(storage, parts, adminSession.id, adminSession.name, adminSession.isSuper || adminSession.role === 'superadmin', getClientIp(req));
    }
    return send(res, 201, { name: file, size, updated: Date.now() });
  }

  if (!(await storage.fileExists(parts))) throw httpError(404, 'File not found');

  if (m === 'GET') {
    const download = url.searchParams.has('download');
    if (typeof storage.createSignedDownloadUrl === 'function') {
      try {
        const signedUrl = await storage.createSignedDownloadUrl(parts, {
          download: download ? file : false,
          expiresIn: 3600,
        });
        if (signedUrl) {
          res.writeHead(302, {
            'Location': signedUrl,
            'Cache-Control': 'private, no-cache, no-store, max-age=0, must-revalidate',
            'Access-Control-Allow-Origin': '*',
          });
          return res.end();
        }
      } catch (signErr) {
        console.warn('[Storage] Signed URL generation failed, falling back to stream:', signErr.message);
      }
    }

    const { stream, size } = await storage.readFile(parts);
    const type = MIME[path.extname(file).toLowerCase()] || 'application/octet-stream';
    const isServerless = Boolean(process.env.NETLIFY || process.env.AWS_LAMBDA_FUNCTION_NAME);
    if (isServerless && size !== undefined && size > 4.5 * 1024 * 1024) {
      throw httpError(413, `File is too large (${(size / 1048576).toFixed(1)} MB) to stream directly through serverless functions (max ~4.5 MB).`);
    }

    const disp = download ? 'attachment' : 'inline';
    const headers = {
      'Content-Type': type,
      'Content-Disposition': `${disp}; filename*=UTF-8''${encodeRFC5987(file)}`,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-cache',
    };
    if (size !== undefined) headers['Content-Length'] = size;
    // Uploaded files never run scripts on this origin. PDFs are exempt because
    // the browser's PDF viewer refuses to load inside a sandboxed document.
    if (type !== 'application/pdf') headers['Content-Security-Policy'] = "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'";
    res.writeHead(200, headers);
    stream.on('error', () => res.destroy());
    return stream.pipe(res);
  }

  if (m === 'PATCH') {
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to rename or move files');
    const body = await readJson(req);
    const targetParent = Array.isArray(body.destination) ? body.destination : parent;
    const targetName = (body.name && typeof body.name === 'string') ? body.name.trim() : file;
    if (!validName(targetName)) throw httpError(400, 'Invalid file name');
    if (targetParent.length < 1) throw httpError(400, 'Files must be inside a folder');
    const target = [...targetParent, targetName];
    checkPath(target, 'file');
    if (target.length === parts.length && target.every((p, i) => p === parts[i])) return send(res, 200, { ok: true, path: target });
    if (!(await storage.folderExists(targetParent))) throw httpError(404, 'Destination folder not found');
    if (await storage.exists(target)) throw httpError(409, 'A file or folder with that name already exists');
    await storage.move(parts, target);
    await approvalManager.recordMove(storage, parts, target);
    return send(res, 200, { ok: true, path: target });
  }

  if (m === 'DELETE') {
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to delete files');
    const trashId = await storage.trash.put(parts);
    await approvalManager.recordDelete(storage, parts);
    return send(res, 200, { ok: true, trashId });
  }
  throw httpError(405, 'Method not allowed');
}

async function handleUploadSign(req, res) {
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  const body = await readJson(req);
  const { path: parts, overwrite = false, size = 0, mkdirs = false, contentType = '' } = body;
  if (!Array.isArray(parts)) throw httpError(400, 'Invalid path');
  checkPath(parts, 'file');
  if (parts.length < 2) throw httpError(400, 'Files must be inside a folder');
  const parent = parts.slice(0, -1);
  const file = parts.at(-1);
  if (!validName(file)) throw httpError(400, 'Invalid file name');

  if (mkdirs) {
    for (let i = 1; i <= parent.length; i++) {
      const sub = parent.slice(0, i);
      if (!(await storage.folderExists(sub))) {
        await storage.createFolder(sub);
      }
    }
  } else if (!(await storage.folderExists(parent))) {
    throw httpError(404, 'Folder not found');
  }

  if (await storage.folderExists(parts)) throw httpError(409, 'A folder with that name already exists');

  const fileSize = Number(size);
  if (!Number.isFinite(fileSize) || fileSize < 0) {
    throw httpError(400, 'Invalid file size');
  }
  if (fileSize > MAX_UPLOAD) {
    throw httpError(413, `File too large (max ${Math.round(MAX_UPLOAD / 1048576)} MB)`);
  }

  const { used } = await storage.usage();
  if (used + fileSize > STORAGE_LIMIT) {
    throw httpError(507, 'Storage is full. Empty the trash or delete files to free space.');
  }

  const exists = await storage.fileExists(parts);
  if (exists) {
    if (!overwrite) throw httpError(409, 'File already exists');
    if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to overwrite existing files');
  }

  const fileExt = path.extname(file).toLowerCase();
  const fileContentType = (contentType && typeof contentType === 'string' && contentType.trim())
    ? contentType.trim()
    : (MIME[fileExt] || 'application/octet-stream');

  if (typeof storage.createSignedUploadUrl === 'function') {
    const signInfo = await storage.createSignedUploadUrl(parts, {
      upsert: !!overwrite,
      contentType: fileContentType,
    });
    return send(res, 200, {
      direct: true,
      uploadUrl: signInfo.uploadUrl,
      token: signInfo.token,
      contentType: fileContentType,
      path: parts,
    });
  }

  return send(res, 200, { direct: false, path: parts });
}

async function handleUploadComplete(req, res) {
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  const body = await readJson(req);
  const { path: parts, size = 0, uploadedBy = '' } = body;
  if (!Array.isArray(parts)) throw httpError(400, 'Invalid path');
  checkPath(parts, 'file');
  if (parts.length < 2) throw httpError(400, 'Files must be inside a folder');

  const fileSize = Number(size);
  if (!Number.isFinite(fileSize) || fileSize < 0 || fileSize > MAX_UPLOAD) {
    throw httpError(400, 'Invalid file size');
  }
  if (typeof storage.invalidatePath === 'function') {
    await storage.invalidatePath(parts, false);
  }
  if (fileSize > 0) {
    storage.addUsage(fileSize);
  }
  const adminSession = getAdminSession(req) || (body.adminId ? approvalManager.verifyAdmin(body.adminId) : null);
  const uploader = (adminSession ? (adminSession.name || adminSession.id) : (uploadedBy || 'Anonymous'));
  await approvalManager.recordUpload(storage, parts, uploader);
  if (adminSession) {
    await approvalManager.approveDoc(storage, parts, adminSession.id, adminSession.name, adminSession.isSuper || adminSession.role === 'superadmin', getClientIp(req));
  }
  return send(res, 200, { ok: true, path: parts, size, updated: Date.now() });
}

async function handleZip(req, res, parts) {
  if (req.method !== 'GET') throw httpError(405, 'Method not allowed');
  checkPath(parts, 'folder');
  if (!parts.length || !(await storage.folderExists(parts))) throw httpError(404, 'Folder not found');
  const isServerless = Boolean(process.env.NETLIFY || process.env.AWS_LAMBDA_FUNCTION_NAME);
  if (isServerless) {
    const totalBytes = await storage.totalSize(parts);
    if (totalBytes > 4.5 * 1024 * 1024) {
      throw httpError(413, `Folder is too large (${(totalBytes / 1048576).toFixed(1)} MB) to download as a single ZIP on Netlify functions (max 4.5 MB). Download files individually.`);
    }
  }
  const name = parts.at(-1);
  res.writeHead(200, {
    'Content-Type': 'application/zip',
    'Content-Disposition': `attachment; filename*=UTF-8''${encodeRFC5987(`${name}.zip`)}`,
    'Cache-Control': 'no-cache',
  });
  const zip = createZip(res);
  try {
    await zip.add(name, null, Date.now());
    for await (const e of storage.walk(parts)) {
      const entryName = [name, ...e.rel].join('/');
      if (e.type === 'folder') await zip.add(entryName, null, e.updated);
      else await zip.add(entryName, await streamToBuffer((await storage.readFile([...parts, ...e.rel])).stream), e.updated);
    }
    await zip.finish();
    res.end();
  } catch (err) {
    console.error('ZIP failed:', err.message);
    res.destroy();
  }
}

async function handleTrash(req, res, parts) {
  const m = req.method, [id, action] = parts;
  if (!id) {
    if (m === 'GET') return send(res, 200, { days: TRASH_DAYS, items: await storage.trash.list() });
    if (m === 'DELETE') {
      if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to empty trash');
      await storage.trash.empty();
      return send(res, 200, { ok: true });
    }
  } else {
    if (m === 'POST' && action === 'restore') {
      if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to restore items');
      return send(res, 200, { ok: true, path: await storage.trash.restore(id) });
    }
    if (m === 'DELETE' && !action) {
      if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to permanently delete items');
      await storage.trash.remove(id);
      return send(res, 200, { ok: true });
    }
  }
  throw httpError(405, 'Method not allowed');
}

async function handleTree(req, res) {
  if (req.method !== 'GET') throw httpError(405, 'Method not allowed');
  const folders = [{ path: [], name: 'Root', depth: 0 }];
  for await (const e of storage.walk([])) {
    if (e.type === 'folder') {
      folders.push({ path: e.rel, name: e.rel.at(-1), depth: e.rel.length });
    }
  }
  return send(res, 200, { folders });
}

async function handleMove(req, res) {
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to move items');
  const body = await readJson(req);
  const { type, from, to, name } = body;
  if (type !== 'file' && type !== 'folder') throw httpError(400, 'Invalid type');
  if (!Array.isArray(from) || !Array.isArray(to)) throw httpError(400, 'Invalid path');
  checkPath(from, type);
  checkPath(to, 'folder');

  const targetName = (name && typeof name === 'string' && name.trim()) ? name.trim() : from.at(-1);
  if (!validName(targetName)) throw httpError(400, `Invalid ${type} name`);
  const target = [...to, targetName];
  checkPath(target, type);

  if (type === 'file') {
    if (from.length < 2) throw httpError(400, 'Files must be inside a folder');
    if (to.length < 1) throw httpError(400, 'Files must be placed inside a folder');
    if (!(await storage.fileExists(from))) throw httpError(404, 'File not found');
    if (!(await storage.folderExists(to))) throw httpError(404, 'Destination folder not found');
  } else {
    if (from.length < 1) throw httpError(400, 'Cannot move root folder');
    if (!(await storage.folderExists(from))) throw httpError(404, 'Folder not found');
    if (to.length > 0 && !(await storage.folderExists(to))) throw httpError(404, 'Destination folder not found');
    if (to.length >= from.length && from.every((p, i) => to[i] === p)) {
      throw httpError(400, 'Cannot move a folder into itself or its subfolder');
    }
  }

  if (target.length === from.length && target.every((p, i) => p === from[i])) {
    return send(res, 200, { ok: true, path: target, name: targetName });
  }

  if (await storage.exists(target)) throw httpError(409, 'A file or folder with that name already exists in destination');

  await storage.move(from, target);
  await approvalManager.recordMove(storage, from, target);
  return send(res, 200, { ok: true, path: target, name: targetName });
}

async function handleCopy(req, res) {
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to copy items');
  const body = await readJson(req);
  const { type, from, to, name } = body;
  if (type !== 'file' && type !== 'folder') throw httpError(400, 'Invalid type');
  if (!Array.isArray(from) || !Array.isArray(to)) throw httpError(400, 'Invalid path');
  checkPath(from, type);
  checkPath(to, 'folder');

  const targetName = (name && typeof name === 'string' && name.trim()) ? name.trim() : from.at(-1);
  if (!validName(targetName)) throw httpError(400, `Invalid ${type} name`);
  const target = [...to, targetName];
  checkPath(target, type);

  let size = 0;
  if (type === 'file') {
    if (from.length < 2) throw httpError(400, 'Files must be inside a folder');
    if (to.length < 1) throw httpError(400, 'Files must be placed inside a folder');
    if (!(await storage.fileExists(from))) throw httpError(404, 'File not found');
    if (!(await storage.folderExists(to))) throw httpError(404, 'Destination folder not found');

    const parentEntries = await storage.entries(from.slice(0, -1));
    const entry = parentEntries.files.find(f => f.name === from.at(-1));
    size = entry?.size ?? 0;
  } else {
    if (from.length < 1) throw httpError(400, 'Cannot copy root folder');
    if (!(await storage.folderExists(from))) throw httpError(404, 'Folder not found');
    if (to.length > 0 && !(await storage.folderExists(to))) throw httpError(404, 'Destination folder not found');
    if (to.length >= from.length && from.every((p, i) => to[i] === p)) {
      throw httpError(400, 'Cannot copy a folder into itself or its subfolder');
    }
    size = await storage.totalSize(from);
  }

  const { used } = await storage.usage();
  if (used + size > STORAGE_LIMIT) throw httpError(507, 'Storage is full');

  if (await storage.exists(target)) throw httpError(409, 'A file or folder with that name already exists in destination');

  await storage.copy(from, target);
  if (size > 0) storage.addUsage(size);
  return send(res, 201, { ok: true, path: target, name: targetName });
}

async function handleApi(req, res, url) {
  let apiPath = url.pathname;
  if (apiPath.startsWith('/.netlify/functions/api')) {
    apiPath = apiPath.slice('/.netlify/functions/api'.length);
  } else if (apiPath.startsWith('/api')) {
    apiPath = apiPath.slice(4);
  }
  let segs;
  try { segs = apiPath.split('/').filter(Boolean).map(decodeURIComponent); }
  catch { throw httpError(400, 'Bad path'); }
  const [kind, ...parts] = segs;

  if (kind === 'auth') {
    if (parts[0] === 'admin') return handleAdminAuth(req, res);
    return handleAuth(req, res);
  }
  if (kind === 'status') {
    const adminSession = getAdminSession(req);
    return send(res, 200, {
      locked: !!getAccessKey(),
      authorized: canView(req),
      maxUploadMb: Math.round(MAX_UPLOAD / 1048576),
      isSuperAdmin: canSuperAdmin(req),
      adminsCount: approvalManager.admins.length,
      role: adminSession ? adminSession.role : 'user',
      canEdit: Boolean(adminSession),
      adminName: adminSession?.name || null,
      adminId: adminSession?.id || null,
    });
  }
  if (kind === 'keepalive' || kind === 'ping') {
    try {
      const pingRes = await storage.ping();
      return send(res, 200, {
        ok: true,
        message: 'Keep-alive ping sent to Supabase successfully',
        backend: storage.name,
        timestamp: new Date().toISOString(),
        keepAliveHours: KEEP_ALIVE_HOURS,
        ping: pingRes,
      });
    } catch (err) {
      return send(res, 502, { ok: false, error: err.message, timestamp: new Date().toISOString() });
    }
  }
  if (!canView(req)) throw httpError(401, 'Access key required');

  // Approval & Super Admin routes
  if (kind === 'approval') return handleApproval(req, res, url, parts);
  if (kind === 'super') return handleSuperAdmin(req, res, url, parts);

  if (kind === 'usage') return send(res, 200, { ...(await storage.usage()), limit: STORAGE_LIMIT });
  if (kind === 'cache') {
    if (req.method === 'GET') return send(res, 200, storage.cache.status());
    if (req.method === 'DELETE') {
      if (!canAdmin(req)) throw httpError(403, 'Admin privileges required to clear cache');
      await storage.cache.delPattern('*');
      return send(res, 200, { ok: true, message: 'Cache cleared' });
    }
    throw httpError(405, 'Method not allowed');
  }
  if (kind === 'folders') return handleFolders(req, res, parts);
  if (kind === 'files') return handleFiles(req, res, parts, url);
  if (kind === 'upload-sign') return handleUploadSign(req, res);
  if (kind === 'upload-complete') return handleUploadComplete(req, res);
  if (kind === 'tree') return handleTree(req, res);
  if (kind === 'move') return handleMove(req, res);
  if (kind === 'copy') return handleCopy(req, res);
  if (kind === 'zip') return handleZip(req, res, parts);
  if (kind === 'trash') return handleTrash(req, res, parts);
  throw httpError(404, 'Not found');
}

// Static files are kept in memory with pre-compressed copies (brotli/gzip) and
// an ETag, so repeat visits get a tiny 304 and first visits ~4x less data.
// File names aren't content-hashed, so browsers must revalidate (no-cache).
const staticCache = new Map(); // absolute path -> { mtimeMs, type, etag, raw, br, gz }
async function loadStatic(fp) {
  const st = await fsp.stat(fp);
  if (!st.isFile()) throw httpError(404, 'Not found');
  const hit = staticCache.get(fp);
  if (hit && hit.mtimeMs === st.mtimeMs) return hit;
  const raw = await fsp.readFile(fp);
  const type = MIME[path.extname(fp).toLowerCase()] || 'application/octet-stream';
  const entry = { mtimeMs: st.mtimeMs, type, raw, etag: `"${crypto.createHash('sha1').update(raw).digest('base64url').slice(0, 20)}"` };
  if (raw.length > 1024 && /^(text\/|application\/json|image\/svg)/.test(type)) {
    entry.br = zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } });
    entry.gz = zlib.gzipSync(raw, { level: 9 });
  }
  staticCache.set(fp, entry);
  return entry;
}

async function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.slice(1);
  const fp = path.resolve(PUBLIC_DIR, rel);
  if (!fp.startsWith(PUBLIC_DIR + path.sep)) return send(res, 404, 'Not found');
  let file;
  try { file = await loadStatic(fp); }
  catch { file = await loadStatic(path.join(PUBLIC_DIR, 'index.html')); } // SPA fallback

  const headers = { ...SECURITY_HEADERS, 'Content-Type': file.type, ETag: file.etag, 'Cache-Control': 'no-cache', Vary: 'Accept-Encoding' };
  if (req.headers['if-none-match'] === file.etag) { res.writeHead(304, headers); return res.end(); }
  const accept = req.headers['accept-encoding'] || '';
  let body = file.raw;
  if (file.br && /\bbr\b/.test(accept)) { body = file.br; headers['Content-Encoding'] = 'br'; }
  else if (file.gz && /\bgzip\b/.test(accept)) { body = file.gz; headers['Content-Encoding'] = 'gzip'; }
  headers['Content-Length'] = body.length;
  res.writeHead(200, headers);
  res.end(body);
}

async function requestHandler(req, res) {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/.netlify/functions/api')) {
      return await handleApi(req, res, url);
    }
    if (req.method !== 'GET') throw httpError(405, 'Method not allowed');
    return await serveStatic(req, res, url.pathname);
  } catch (err) {
    if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : 'Server error' }, err.headers || {});
    else res.destroy();
    if (!err.status) console.error(err);
  }
}

const server = http.createServer(requestHandler);

async function purgeTrash() {
  try { await storage.trash.purge(); } catch (e) { console.error('Trash cleanup failed:', e.message); }
}

async function keepAlivePing() {
  if (KEEP_ALIVE_HOURS <= 0) return;
  try {
    const res = await storage.ping();
    console.log(`[Keep-Alive] Supabase heartbeat sent (${res.items !== undefined ? `${res.items} items listed` : 'ok'}) — project kept active`);
  } catch (e) {
    console.warn(`[Keep-Alive] Heartbeat ping warning: ${e.message}`);
  }
}

async function startServer() {
  try {
    await storage.init?.();
  } catch (e) {
    console.warn(`[Storage] Startup init warning: ${e.message}`);
  }
  try {
    await approvalManager.init(storage, process.env);
  } catch (e) {
    console.warn(`[Approval] Startup init warning: ${e.message}`);
  }
  server.listen(PORT, () => {
    console.log(`DevLocker running on http://localhost:${PORT}`);
    console.log(`Storing files in ${storage.name}`);
    if (storage.cache) {
      const st = storage.cache.status();
      console.log(`Cache: ${st.provider} active (${st.ttlHours}h TTL — sends DB requests once per ${st.ttlHours}h)`);
    }
    if (KEEP_ALIVE_HOURS > 0) {
      console.log(`Keep-Alive: Auto-request active every ${KEEP_ALIVE_HOURS}h (prevents Supabase from pausing)`);
    }
    if (getAccessKey()) console.log('Access key enabled: the site asks for a key to open.');
    console.log(`Document approval system: Active (7-day auto-trash window; Super Admin & ${approvalManager.admins.length} Admins registered)`);
  });
  purgeTrash();
  setInterval(purgeTrash, 6 * 60 * 60 * 1000).unref();
  setInterval(() => {
    approvalManager.checkAndTrashExpired(storage).catch(e => console.warn('[Approval] Expiry check warning:', e.message));
  }, 15 * 60 * 1000).unref();
  if (KEEP_ALIVE_HOURS > 0) {
    keepAlivePing();
    setInterval(keepAlivePing, KEEP_ALIVE_HOURS * 60 * 60 * 1000).unref();
  }
}

if (require.main === module && !process.env.NETLIFY) {
  startServer().catch((e) => {
    console.error(`Startup failed: ${e.message}`);
    process.exit(1);
  });
}

module.exports = {
  server,
  requestHandler,
  handleApi,
  storage,
  startServer,
};
