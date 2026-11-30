// An object store with the S3 interface (Cloudflare R2, Amazon S3, MinIO and others), as much of it as the content
// service uses: put, get (whole or a range), head, remove and list by prefix. No library: requests are signed here
// (AWS Signature Version 4, header form) and sent with the platform's fetch.
//
// What it is given: the endpoint (for R2, https://ACCOUNT.r2.cloudflarestorage.com), the bucket, the region ("auto"
// for R2), an access key and its secret. The secret is used to sign and is never written anywhere: no error, log line
// or answer of this file carries it or the Authorization header.
//
// The bucket is addressed in the path (ENDPOINT/BUCKET/KEY), which every S3 store accepts. Keys are restricted to
// letters, digits and . _ - / so that a key reads the same in a URL, in a signature and in a list; a part that is
// "." or ".." is refused for the same reason (a URL resolves it, and the request would go to another path than the
// one that was signed).
//
// An answer is believed only when it is what was asked for: a list must be a list (a page of some proxy with status
// 200 is not "nothing there"), and "no such object" is the store's own word for it, not any 404.
//
// The same interface over memory (`createMemoryStore`) serves the tests and a trial on one machine.
import { createHash, createHmac } from 'node:crypto';

const KEY = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
const fail = (message) => { throw new Error(message); };
const dotted = (text) => text.split('/').some((part) => part === '.' || part === '..');
const checkKey = (key) => (typeof key === 'string' && key.length <= 512 && KEY.test(key) && !dotted(key) ? key : fail('A key is letters, digits and . _ - in parts joined by /, and no part is "." or ".."'));
const checkPrefix = (prefix) => (prefix === '' || (typeof prefix === 'string' && prefix.length <= 512 && /^[A-Za-z0-9._/-]*$/.test(prefix) && !prefix.startsWith('/') && !dotted(prefix)) ? prefix : fail('A prefix is letters, digits and . _ - /, and no part is "." or ".."'));
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
const hmac = (key, text) => createHmac('sha256', key).update(text).digest();
/// RFC 3986: everything but letters, digits and - _ . ~ is written as %XX of its UTF-8 bytes.
const encode = (text) => encodeURIComponent(text).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const amzDate = (ms) => new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');

/// The Authorization header of a request (AWS Signature Version 4). `path` is the path as it is sent (already
/// encoded, starting with /), `query` a list of [name, value] pairs not yet encoded, `headers` every header that is
/// signed, with `host`, `x-amz-date` and `x-amz-content-sha256` among them.
export function signV4({ method, path, query = [], headers, accessKeyId, secretAccessKey, region, service = 's3' }) {
  const names = Object.keys(headers).map((name) => name.toLowerCase()).sort();
  const value = (name) => String(headers[Object.keys(headers).find((key) => key.toLowerCase() === name)]).trim().replace(/\s+/g, ' ');
  for (const needed of ['host', 'x-amz-date', 'x-amz-content-sha256']) if (!names.includes(needed)) fail(`A signed request has the header ${needed}`);
  const date = value('x-amz-date'), day = date.slice(0, 8);
  const canonicalQuery = query.map(([name, text]) => [encode(name), encode(text)]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)).map(([name, text]) => `${name}=${text}`).join('&');
  const canonical = [method, path, canonicalQuery, ...names.map((name) => `${name}:${value(name)}`), '', names.join(';'), value('x-amz-content-sha256')].join('\n');
  const scope = `${day}/${region}/${service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', date, scope, sha256Hex(canonical)].join('\n');
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, day), region), service), 'aws4_request');
  const signature = hmac(signingKey, toSign).toString('hex');
  return { authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope},SignedHeaders=${names.join(';')},Signature=${signature}`, signature, canonicalQuery };
}

/// What a store answered when it refused: the HTTP status and the store's own code (NoSuchKey, AccessDenied, ...).
export class StoreError extends Error {
  constructor(message, { status = null, code = null } = {}) { super(message); this.name = 'StoreError'; this.status = status; this.code = code; }
}
const xmlText = (text) => text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&#x([0-9a-fA-F]+);/g, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/g, '&');
const tag = (xml, name) => { const found = new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml); return found ? xmlText(found[1]) : null; };

/// A store over a bucket with the S3 interface. Every key it is given lies under `prefix` in the bucket.
///   get(key, { range: [first, last] })  -> { bytes, size } or null     (size: of the whole object)
///   head(key)                           -> { size } or null
///   put(key, bytes, { type })           -> nothing
///   remove(key)                         -> nothing (also when there was no such object)
///   list(prefix, { after, limit })      -> { entries: [{ key, size }], more }   in the order of the keys
export function createS3Store({ endpoint, bucket, region = 'auto', accessKeyId, secretAccessKey, prefix = '', fetcher = globalThis.fetch, timeoutMs = 20000, retries = 2, now = Date.now, wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }) }) {
  let base;
  try { base = new URL(endpoint); } catch { fail('endpoint is the address of the store, such as https://ACCOUNT.r2.cloudflarestorage.com'); }
  if (!(base.protocol === 'https:' || (base.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname))) || base.username || base.password || base.search || base.hash || base.pathname !== '/') fail('endpoint is an https:// origin with no path (http:// only on this machine)');
  if (typeof bucket !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) fail('bucket is the name of the bucket');
  if (typeof region !== 'string' || !/^[a-z0-9-]{1,32}$/.test(region)) fail('region is the region of the bucket ("auto" for R2)');
  if (typeof accessKeyId !== 'string' || !/^[A-Za-z0-9]{8,128}$/.test(accessKeyId) || typeof secretAccessKey !== 'string' || secretAccessKey.length < 16 || /\s/.test(secretAccessKey)) fail('The store needs an access key and its secret');
  if (prefix !== '') { checkKey(prefix); }
  const under = prefix === '' ? '' : `${prefix}/`;
  const pathOf = (key) => `/${bucket}/${`${under}${key}`.split('/').map(encode).join('/')}`;

  async function send({ method, path, query = [], headers = {}, body = null, expect }) {
    const payloadHash = sha256Hex(body ?? new Uint8Array(0));
    for (let attempt = 0; ; attempt++) {
      const signed = { host: base.host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate(now()), ...headers };
      const { authorization, canonicalQuery } = signV4({ method, path, query, headers: signed, accessKeyId, secretAccessKey, region });
      const { host, ...sent } = signed;
      let response = null, failure = null;
      try {
        response = await fetcher(`${base.origin}${path}${canonicalQuery ? `?${canonicalQuery}` : ''}`, { method, headers: { ...sent, authorization }, body, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
      } catch (error) { failure = error; }
      if (response && expect.includes(response.status)) return response;
      const again = attempt < retries && (failure !== null || [429, 500, 502, 503, 504].includes(response.status));
      let code = null;
      if (response) { const text = await response.text().catch(() => ''); code = tag(text, 'Code'); }
      if (!again) {
        // Neither the address with its query nor a header goes into the message: only what kind of request failed.
        if (failure) throw new StoreError(`The store did not answer (${method}): ${String(failure?.name ?? 'error')}`, {});
        throw new StoreError(`The store refused (${method}): status ${response.status}${code ? `, ${code}` : ''}`, { status: response.status, code });
      }
      await wait(200 * 2 ** attempt);
    }
  }

  return Object.freeze({
    async get(key, { range } = {}) {
      const headers = {};
      if (range !== undefined) {
        const [first, last] = range;
        if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first < 0 || last < first) fail('A range is [first, last], both whole numbers');
        headers.range = `bytes=${first}-${last}`;
      }
      const response = await send({ method: 'GET', path: pathOf(checkKey(key)), headers, expect: [200, 206, 404] });
      if (response.status === 404) {
        // "No such object" only when the store says so itself: a bucket that is gone, or another server's 404, is
        // not an object that is missing.
        const code = tag(await response.text().catch(() => ''), 'Code');
        if (code !== 'NoSuchKey') throw new StoreError(`The store refused (GET): status 404${code ? `, ${code}` : ', with no word of the store'}`, { status: 404, code });
        return null;
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      const total = response.status === 206 ? Number(/\/(\d+)$/.exec(response.headers.get('content-range') ?? '')?.[1]) : bytes.length;
      return { bytes, size: Number.isSafeInteger(total) ? total : bytes.length };
    },
    async head(key) {
      const response = await send({ method: 'HEAD', path: pathOf(checkKey(key)), expect: [200, 404] });
      if (response.status === 404) return null;
      const size = Number(response.headers.get('content-length'));
      return { size: Number.isSafeInteger(size) ? size : null };
    },
    async put(key, bytes, { type = 'application/octet-stream' } = {}) {
      if (!(bytes instanceof Uint8Array)) fail('An object is bytes');
      const response = await send({ method: 'PUT', path: pathOf(checkKey(key)), headers: { 'content-type': type }, body: bytes, expect: [200, 201] });
      await response.body?.cancel().catch(() => {});
    },
    async remove(key) {
      const response = await send({ method: 'DELETE', path: pathOf(checkKey(key)), expect: [200, 204, 404] });
      await response.body?.cancel().catch(() => {});
    },
    async list(keyPrefix = '', { after, limit = 1000 } = {}) {
      checkPrefix(keyPrefix);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) fail('A list holds 1 to 1000 keys');
      const query = [['list-type', '2'], ['max-keys', String(limit)], ['prefix', `${under}${keyPrefix}`]];
      if (after !== undefined) query.push(['start-after', `${under}${checkKey(after)}`]);
      const response = await send({ method: 'GET', path: `/${bucket}`, query, expect: [200] });
      const xml = await response.text();
      // A list is a ListBucketResult that says whether it goes on. Anything else with status 200 (a page of a proxy,
      // an answer cut short) is not an empty list: whoever acts on "nothing there" would delete what is there.
      const truncated = tag(xml, 'IsTruncated');
      if (!/<ListBucketResult[\s>]/.test(xml) || !/<\/ListBucketResult>\s*$/.test(xml) || (truncated !== 'true' && truncated !== 'false')) throw new StoreError('The store answered a list that is not a list', { status: 200 });
      const entries = [];
      for (const found of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
        const key = tag(found[1], 'Key'), size = Number(tag(found[1], 'Size'));
        if (key === null || !key.startsWith(`${under}${keyPrefix}`) || !Number.isSafeInteger(size)) throw new StoreError('The store answered a list this service cannot read', { status: 200 });
        entries.push({ key: key.slice(under.length), size });
      }
      return { entries, more: truncated === 'true' };
    },
  });
}

/// The same interface over memory: for the tests, and for trying the service on one machine. Nothing is kept across a
/// restart.
export function createMemoryStore() {
  const objects = new Map();
  return Object.freeze({
    objects,
    async get(key, { range } = {}) {
      const bytes = objects.get(checkKey(key));
      if (bytes === undefined) return null;
      if (range === undefined) return { bytes: Uint8Array.from(bytes), size: bytes.length };
      const [first, last] = range;
      return { bytes: Uint8Array.from(bytes.subarray(first, Math.min(bytes.length, last + 1))), size: bytes.length };
    },
    async head(key) { const bytes = objects.get(checkKey(key)); return bytes === undefined ? null : { size: bytes.length }; },
    async put(key, bytes) { if (!(bytes instanceof Uint8Array)) fail('An object is bytes'); objects.set(checkKey(key), Uint8Array.from(bytes)); },
    async remove(key) { objects.delete(checkKey(key)); },
    async list(keyPrefix = '', { after, limit = 1000 } = {}) {
      checkPrefix(keyPrefix);
      // The order of the keys' UTF-8 bytes, which for these keys is the order of their characters.
      const keys = [...objects.keys()].filter((key) => key.startsWith(keyPrefix) && (after === undefined || key > after)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return { entries: keys.slice(0, limit).map((key) => ({ key, size: objects.get(key).length })), more: keys.length > limit };
    },
  });
}
