// Backblaze B2 Storage backend using AWS SDK v3 (S3-compatible API).
const {
  S3Client,
  HeadBucketCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  CopyObjectCommand,
} = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { Readable } = require('node:stream');
const { httpError, limitStream, streamToBuffer, encodeRFC5987, KEEP, isReserved } = require('./util');

module.exports = function b2Backend({
  endpoint,
  region,
  bucket,
  accessKeyId,
  secretAccessKey,
}) {
  const client = new S3Client({
    endpoint,
    region: region || 'eu-central-003',
    credentials: {
      accessKeyId,
      secretAccessKey,
    },
    // Backblaze B2 S3 API supports standard path and virtual-host addressing
    forcePathStyle: false,
  });

  const toKey = (parts) => parts.join('/');

  // S3 CopySource requires "bucket/key" with URI-encoded components
  const formatCopySource = (key) => `${bucket}/${encodeURIComponent(key).replace(/%2F/g, '/')}`;

  // List all raw objects and common prefixes with given prefix and delimiter
  async function listPage(prefix = '', delimiter = '/', continuationToken) {
    const command = new ListObjectsV2Command({
      Bucket: bucket,
      Prefix: prefix,
      Delimiter: delimiter,
      ContinuationToken: continuationToken,
    });
    return client.send(command);
  }

  // List all objects under a prefix at any depth
  async function allKeysUnder(prefix) {
    const keys = [];
    let continuationToken;
    do {
      const page = await listPage(prefix, undefined, continuationToken);
      if (page.Contents) {
        for (const item of page.Contents) {
          if (item.Key) keys.push(item.Key);
        }
      }
      continuationToken = page.NextContinuationToken;
    } while (continuationToken);
    return keys;
  }

  return {
    name: `Backblaze B2 bucket "${bucket}"`,

    async init() {
      try {
        await client.send(new HeadBucketCommand({ Bucket: bucket }));
        console.log(`Connected to private Backblaze B2 bucket "${bucket}"`);
      } catch (err) {
        console.warn(`[B2] HeadBucket warning: ${err.message}`);
      }
    },

    // Lightweight heartbeat request
    async ping() {
      const res = await client.send(new ListObjectsV2Command({
        Bucket: bucket,
        MaxKeys: 1,
      }));
      return {
        ok: true,
        timestamp: Date.now(),
        items: res.KeyCount || (res.Contents ? res.Contents.length : 0),
      };
    },

    async entries(dir) {
      const prefix = dir.length ? `${toKey(dir)}/` : '';
      const folders = [];
      const files = [];
      let continuationToken;

      do {
        const page = await listPage(prefix, '/', continuationToken);

        if (page.CommonPrefixes) {
          for (const cp of page.CommonPrefixes) {
            if (!cp.Prefix) continue;
            // e.g. "dir/subfolder/" -> "subfolder"
            const sub = cp.Prefix.slice(prefix.length).replace(/\/+$/, '');
            if (sub && !isReserved(sub)) {
              folders.push({ name: sub, updated: 0 });
            }
          }
        }

        if (page.Contents) {
          for (const item of page.Contents) {
            if (!item.Key) continue;
            const name = item.Key.slice(prefix.length);
            // Ignore the folder marker (.keep) or empty names from listings
            if (!name || name === KEEP || isReserved(name)) continue;
            // Also ignore directory placeholders
            if (name.endsWith('/')) continue;
            files.push({
              name,
              size: item.Size ?? 0,
              updated: item.LastModified ? item.LastModified.getTime() : Date.now(),
            });
          }
        }

        continuationToken = page.NextContinuationToken;
      } while (continuationToken);

      return { folders, files };
    },

    async folderExists(dir) {
      if (dir.length === 0) return true;
      const prefix = `${toKey(dir)}/`;
      const res = await client.send(new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: prefix,
        MaxKeys: 1,
      }));
      return Boolean((res.KeyCount && res.KeyCount > 0) || (res.Contents && res.Contents.length > 0) || (res.CommonPrefixes && res.CommonPrefixes.length > 0));
    },

    async fileExists(file) {
      if (file.length === 0) return false;
      const key = toKey(file);
      try {
        await client.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
        return true;
      } catch (err) {
        if (err.name === 'NotFound' || err.$metadata?.httpStatusCode === 404) return false;
        throw err;
      }
    },

    // Idempotent: creates a hidden .keep object inside the folder
    async createFolder(dir) {
      const key = [...dir, KEEP].join('/');
      await client.send(new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: Buffer.alloc(0),
        ContentLength: 0,
        ContentType: 'text/plain',
      }));
    },

    async move(from, to) {
      const isFile = await this.fileExists(from);
      if (isFile) {
        const fromKey = toKey(from);
        const toKeyStr = toKey(to);
        await client.send(new CopyObjectCommand({
          Bucket: bucket,
          CopySource: formatCopySource(fromKey),
          Key: toKeyStr,
        }));
        await client.send(new DeleteObjectCommand({
          Bucket: bucket,
          Key: fromKey,
        }));
        return;
      }

      const isFolder = await this.folderExists(from);
      if (!isFolder) throw httpError(404, 'Not found');

      const fromPrefix = `${toKey(from)}/`;
      const toPrefix = `${toKey(to)}/`;
      const allKeys = await allKeysUnder(fromPrefix);

      for (const k of allKeys) {
        const rel = k.slice(fromPrefix.length);
        const destKey = `${toPrefix}${rel}`;
        await client.send(new CopyObjectCommand({
          Bucket: bucket,
          CopySource: formatCopySource(k),
          Key: destKey,
        }));
        await client.send(new DeleteObjectCommand({
          Bucket: bucket,
          Key: k,
        }));
      }
    },

    async copy(from, to) {
      const isFile = await this.fileExists(from);
      if (isFile) {
        await client.send(new CopyObjectCommand({
          Bucket: bucket,
          CopySource: formatCopySource(toKey(from)),
          Key: toKey(to),
        }));
        return;
      }

      const isFolder = await this.folderExists(from);
      if (!isFolder) throw httpError(404, 'Not found');

      const fromPrefix = `${toKey(from)}/`;
      const toPrefix = `${toKey(to)}/`;
      const allKeys = await allKeysUnder(fromPrefix);

      if (allKeys.length === 0) {
        await this.createFolder(to);
      } else {
        for (const k of allKeys) {
          const rel = k.slice(fromPrefix.length);
          const destKey = `${toPrefix}${rel}`;
          await client.send(new CopyObjectCommand({
            Bucket: bucket,
            CopySource: formatCopySource(k),
            Key: destKey,
          }));
        }
      }
    },

    async deleteFile(file) {
      await client.send(new DeleteObjectCommand({
        Bucket: bucket,
        Key: toKey(file),
      }));
    },

    async deleteFolder(dir) {
      const prefix = `${toKey(dir)}/`;
      const allKeys = await allKeysUnder(prefix);
      if (allKeys.length === 0) return;

      // S3 DeleteObjects accepts at most 1000 keys per request
      for (let i = 0; i < allKeys.length; i += 1000) {
        const batch = allKeys.slice(i, i + 1000).map(k => ({ Key: k }));
        await client.send(new DeleteObjectsCommand({
          Bucket: bucket,
          Delete: { Objects: batch },
        }));
      }
    },

    async createSignedDownloadUrl(parts, { expiresIn = 3600, download = false } = {}) {
      const key = toKey(parts);
      const filename = parts.at(-1) || 'file';
      const dispType = download ? 'attachment' : 'inline';
      const dlName = typeof download === 'string' && download.trim() ? download.trim() : filename;

      const command = new GetObjectCommand({
        Bucket: bucket,
        Key: key,
        ResponseContentDisposition: `${dispType}; filename*=UTF-8''${encodeRFC5987(dlName)}`,
      });

      return getSignedUrl(client, command, { expiresIn });
    },

    async createSignedUploadUrl(parts, { contentType = 'application/octet-stream', expiresIn = 900 } = {}) {
      const key = toKey(parts);
      const command = new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        ContentType: contentType,
      });

      const uploadUrl = await getSignedUrl(client, command, { expiresIn });
      return {
        uploadUrl,
        key,
      };
    },

    async readFile(file) {
      const key = toKey(file);
      try {
        const res = await client.send(new GetObjectCommand({
          Bucket: bucket,
          Key: key,
        }));
        return {
          stream: res.Body,
          size: res.ContentLength,
        };
      } catch (err) {
        if (err.name === 'NoSuchKey' || err.$metadata?.httpStatusCode === 404) {
          throw httpError(404, 'Not found');
        }
        throw err;
      }
    },

    async writeFile(file, input, { overwrite, maxBytes, length, contentType = 'application/octet-stream' } = {}) {
      const counter = limitStream(maxBytes);
      input.on('error', (e) => counter.destroy(e));
      input.pipe(counter);
      const buffer = await streamToBuffer(counter);

      const key = toKey(file);
      await client.send(new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: buffer,
        ContentType: contentType,
        ContentLength: buffer.length,
      }));

      return buffer.length;
    },
  };
};
