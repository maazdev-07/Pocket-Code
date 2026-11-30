#!/usr/bin/env node

/**
 * DevLocker Storage Migration Utility: Supabase Storage -> Backblaze B2
 * 
 * Features:
 * - Recursively discovers all objects (PDFs, docs, code, folders/.keep, .meta, .trash)
 * - Safe & Resumable: Skips objects already migrated with matching sizes
 * - Integrity Verification: Validates byte length and HeadObject on B2 after upload
 * - Non-destructive: Leaves Supabase Storage untouched
 * - Dry-run support: Run with `--dry-run` to preview actions without writing
 */

const path = require('node:path');
const { Readable } = require('node:stream');
const crypto = require('node:crypto');
const { S3Client, HeadObjectCommand, PutObjectCommand } = require('@aws-sdk/client-s3');

// Load environment variables
try {
  process.loadEnvFile(path.join(__dirname, '..', '.env'));
} catch (e) {
  console.warn('[Env] Warning loading .env:', e.message);
}

const isDryRun = process.argv.includes('--dry-run');

const {
  SUPABASE_URL,
  SUPABASE_SERVICE_KEY,
  SUPABASE_BUCKET = 'code-saver',
  B2_ENDPOINT = 'https://s3.eu-central-003.backblazeb2.com',
  B2_REGION = 'eu-central-003',
  B2_BUCKET_NAME = 'DevLocker',
  B2_ACCESS_KEY_ID,
  B2_SECRET_ACCESS_KEY,
} = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY) {
  console.error('❌ Error: Missing SUPABASE_URL or SUPABASE_SERVICE_KEY in .env');
  process.exit(1);
}

if (!B2_ACCESS_KEY_ID || !B2_SECRET_ACCESS_KEY || !B2_BUCKET_NAME) {
  console.error('❌ Error: Missing B2_ACCESS_KEY_ID, B2_SECRET_ACCESS_KEY, or B2_BUCKET_NAME in .env');
  process.exit(1);
}

const b2Client = new S3Client({
  endpoint: B2_ENDPOINT,
  region: B2_REGION,
  credentials: {
    accessKeyId: B2_ACCESS_KEY_ID,
    secretAccessKey: B2_SECRET_ACCESS_KEY,
  },
});

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon',
  '.pdf': 'application/pdf', '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav', '.txt': 'text/plain; charset=utf-8', '.md': 'text/plain; charset=utf-8',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.doc': 'application/msword', '.csv': 'text/csv; charset=utf-8', '.rtf': 'application/rtf',
};

const supabaseBase = `${SUPABASE_URL.replace(/\/+$/, '')}/storage/v1`;
const supabaseHeaders = {
  apikey: SUPABASE_SERVICE_KEY,
  ...(SUPABASE_SERVICE_KEY.startsWith('eyJ') ? { Authorization: `Bearer ${SUPABASE_SERVICE_KEY}` } : {}),
};

const SAFE = /[A-Za-z0-9_\-. ()'&$@=;:+,]/;
const encodeName = (name) => [...name].map(ch => SAFE.test(ch) ? ch
  : Buffer.from(ch).toString('hex').replace(/../g, '!$&')).join('');
const decodeName = (key) => key.replace(/(?:![0-9a-f]{2})+/gi, m => Buffer.from(m.replace(/!/g, ''), 'hex').toString());

async function callSupabase(method, urlPath, { json, raw = false } = {}) {
  const res = await fetch(`${supabaseBase}${urlPath}`, {
    method,
    headers: {
      ...supabaseHeaders,
      ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: json !== undefined ? JSON.stringify(json) : undefined,
  });

  if (raw && res.ok) return res;
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) {
    throw new Error(`Supabase error ${res.status}: ${JSON.stringify(data)}`);
  }
  return data;
}

// Recursively discover all objects in Supabase Storage
async function scanSupabasePrefix(parts = []) {
  const prefix = parts.length ? parts.map(encodeName).join('/') + '/' : '';
  const objects = [];

  for (let offset = 0; ; offset += 1000) {
    const page = await callSupabase('POST', `/object/list/${SUPABASE_BUCKET}`, {
      json: { prefix, limit: 1000, offset, sortBy: { column: 'name', order: 'asc' } },
    });
    if (!Array.isArray(page) || page.length === 0) break;

    for (const item of page) {
      if (item.id) {
        // It's a file
        const decoded = decodeName(item.name);
        objects.push({
          key: [...parts, decoded].join('/'),
          name: decoded,
          size: item.metadata?.size ?? 0,
          updatedAt: item.updated_at || item.created_at,
          supabasePath: [...parts.map(encodeName), item.name].map(encodeURIComponent).join('/'),
        });
      } else {
        // It's a subfolder
        const decodedFolder = decodeName(item.name);
        const subObjects = await scanSupabasePrefix([...parts, decodedFolder]);
        objects.push(...subObjects);
      }
    }

    if (page.length < 1000) break;
  }

  return objects;
}

// Check if object already exists in Backblaze B2 with matching size
async function checkB2Object(key) {
  try {
    const res = await b2Client.send(new HeadObjectCommand({
      Bucket: B2_BUCKET_NAME,
      Key: key,
    }));
    return {
      exists: true,
      size: res.ContentLength ?? 0,
    };
  } catch (err) {
    if (err.name === 'NotFound' || err.$metadata?.httpStatusCode === 404) {
      return { exists: false, size: 0 };
    }
    throw err;
  }
}

async function migrate() {
  console.log('===============================================================');
  console.log('   DevLocker Storage Migration: Supabase Storage -> Backblaze B2');
  console.log('===============================================================');
  console.log(`- Source Bucket:      Supabase [${SUPABASE_BUCKET}]`);
  console.log(`- Destination Bucket: Backblaze B2 [${B2_BUCKET_NAME}] (${B2_REGION})`);
  console.log(`- Mode:               ${isDryRun ? '🔍 DRY RUN (Preview only)' : '🚀 LIVE MIGRATION'}`);
  console.log('---------------------------------------------------------------\n');

  console.log('Scanning Supabase Storage for all objects...');
  const allObjects = await scanSupabasePrefix([]);
  console.log(`Found ${allObjects.length} object(s) in Supabase Storage.\n`);

  if (allObjects.length === 0) {
    console.log('ℹ️ No objects found to migrate.');
    return;
  }

  const pdfCount = allObjects.filter(o => o.name.toLowerCase().endsWith('.pdf')).length;
  console.log(`Summary of objects found:`);
  console.log(`- PDF Documents:   ${pdfCount}`);
  console.log(`- Total Files:     ${allObjects.length}`);
  const totalBytes = allObjects.reduce((acc, o) => acc + o.size, 0);
  console.log(`- Total Size:      ${(totalBytes / (1024 * 1024)).toFixed(2)} MB\n`);

  let migratedCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let bytesTransferred = 0;

  for (let i = 0; i < allObjects.length; i++) {
    const item = allObjects[i];
    const progress = `[${i + 1}/${allObjects.length}]`;
    const ext = path.extname(item.name).toLowerCase();
    const contentType = MIME[ext] || 'application/octet-stream';

    // Check if already in B2
    const b2Status = await checkB2Object(item.key);
    if (b2Status.exists && b2Status.size === item.size) {
      console.log(`${progress} ⏩ Skipped (already in B2): "${item.key}" (${item.size} bytes)`);
      skippedCount++;
      continue;
    }

    if (isDryRun) {
      console.log(`${progress} 📄 Would copy: "${item.key}" (${item.size} bytes, ${contentType})`);
      migratedCount++;
      bytesTransferred += item.size;
      continue;
    }

    console.log(`${progress} 🔄 Migrating: "${item.key}" (${item.size} bytes)...`);

    try {
      // 1. Fetch from Supabase
      const getRes = await callSupabase('GET', `/object/${SUPABASE_BUCKET}/${item.supabasePath}`, { raw: true });
      const arrayBuffer = await getRes.arrayBuffer();
      const buffer = Buffer.from(arrayBuffer);

      if (buffer.length !== item.size && item.size > 0) {
        console.warn(`  ⚠️ Warning: Downloaded size (${buffer.length}) does not match catalog size (${item.size})`);
      }

      // 2. Put to Backblaze B2
      await b2Client.send(new PutObjectCommand({
        Bucket: B2_BUCKET_NAME,
        Key: item.key,
        Body: buffer,
        ContentType: contentType,
        ContentLength: buffer.length,
      }));

      // 3. Verify on B2
      const verified = await checkB2Object(item.key);
      if (!verified.exists || verified.size !== buffer.length) {
        throw new Error(`Integrity check failed: B2 reported size ${verified.size}, expected ${buffer.length}`);
      }

      console.log(`  ✅ Successfully migrated & verified: "${item.key}"`);
      migratedCount++;
      bytesTransferred += buffer.length;
    } catch (err) {
      console.error(`  ❌ Failed migrating "${item.key}":`, err.message);
      failedCount++;
    }
  }

  console.log('\n===============================================================');
  console.log('                    MIGRATION SUMMARY                          ');
  console.log('===============================================================');
  console.log(`- Total Discovered: ${allObjects.length}`);
  console.log(`- Migrated:         ${migratedCount}`);
  console.log(`- Skipped:          ${skippedCount}`);
  console.log(`- Failed:           ${failedCount}`);
  console.log(`- Transferred:      ${(bytesTransferred / (1024 * 1024)).toFixed(2)} MB`);
  console.log('---------------------------------------------------------------');
  if (isDryRun) {
    console.log('ℹ️ DRY RUN complete. Run without `--dry-run` to execute migration.');
  } else if (failedCount === 0) {
    console.log('🎉 ALL OBJECTS MIGRATED AND VERIFIED SUCCESSFULLY IN BACKBLAZE B2!');
    console.log('ℹ️ Supabase Storage files have been kept untouched as requested.');
  } else {
    console.log(`⚠️ Migration completed with ${failedCount} error(s). Review logs above.`);
  }
}

migrate().catch(err => {
  console.error('\nFatal migration error:', err);
  process.exit(1);
});
