const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const { encodeRFC5987, limitStream, isReserved } = require('../storage/util');
const { RateLimiter } = require('../storage/approval');

test('encodeRFC5987 encodes parentheses and special RFC 5987 characters', () => {
  assert.equal(encodeRFC5987('MCES(OBA).pdf'), 'MCES%28OBA%29.pdf');
  assert.equal(encodeRFC5987("a'b*c!.txt"), 'a%27b%2Ac%21.txt');
  assert.equal(encodeRFC5987('hello world.pdf'), 'hello%20world.pdf');
});

test('limitStream allows payloads within maxBytes and rejects larger ones with 413', async () => {
  const ok = limitStream(10);
  const srcOk = Readable.from([Buffer.from('12345')]);
  const chunks = [];
  for await (const c of srcOk.pipe(ok)) chunks.push(c);
  assert.equal(Buffer.concat(chunks).toString(), '12345');

  const tooBig = limitStream(5);
  const srcBig = Readable.from([Buffer.from('123456')]);
  await assert.rejects(
    async () => { for await (const _ of srcBig.pipe(tooBig)) {} },
    (err) => err && err.status === 413
  );
});

test('RateLimiter locks out an IP after maxAttempts and resets on success', async () => {
  const rl = new RateLimiter(3, 60_000, 60_000);
  // Speed up test by bypassing artificial 800ms sleep only? No, 2 failures = 1.6s total, fast enough.
  await rl.recordFailure('1.2.3.4');
  await rl.recordFailure('1.2.3.4');
  await assert.rejects(
    () => rl.recordFailure('1.2.3.4'),
    (err) => Boolean(err && err.status === 429 && err.headers?.['Retry-After'])
  );
  assert.throws(() => rl.check('1.2.3.4'), (err) => err && err.status === 429);

  rl.recordSuccess('1.2.3.4');
  assert.doesNotThrow(() => rl.check('1.2.3.4'));
});

test('isReserved detects internal metadata and upload names', () => {
  assert.equal(isReserved('.keep'), true);
  assert.equal(isReserved('.trash'), true);
  assert.equal(isReserved('.meta'), true);
  assert.equal(isReserved('.upload-123'), true);
  assert.equal(isReserved('notes.md'), false);
});
