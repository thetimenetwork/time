// A stand-in for an S3 store, for the tests: an HTTP server on this machine that keeps objects in memory and checks
// every request the way a real store does. It recomputes the signature (AWS Signature Version 4) FROM WHAT ARRIVED ON
// THE WIRE (the method, the path and the query as sent, the headers as received, the body's own hash), with its own
// code and not the client's, so a client that signs one thing and sends another is refused here as it would be there.
//
// It answers what s3-store.mjs asks: PUT, GET (whole or a range), HEAD and DELETE of ENDPOINT/BUCKET/KEY, and
// GET ENDPOINT/BUCKET?list-type=2 with prefix, max-keys and start-after.
import http from 'node:http';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

const rfc3986 = (text) => encodeURIComponent(text).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const xml = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export async function startFakeS3({ bucket = 'test-bucket', region = 'auto', accessKeyId = 'TESTACCESSKEY0001', secretAccessKey = 'test-secret-key-0123456789abcdefghij', now = Date.now, port = 0 } = {}) {
  const objects = new Map(), requests = [], failures = [];
  const error = (response, status, code) => { const body = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${code}</Code><Message>${code}</Message></Error>`; response.writeHead(status, { 'Content-Type': 'application/xml', 'Content-Length': Buffer.byteLength(body) }); response.end(body); };

  /// Whether the request carries the signature its own bytes give under the secret.
  function signedRight(request, rawPath, rawQuery, body) {
    const found = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request,\s*SignedHeaders=([a-z0-9;-]+),\s*Signature=([0-9a-f]{64})$/.exec(request.headers.authorization ?? '');
    if (!found || found[1] !== accessKeyId || found[3] !== region) return 'InvalidAccessKeyId';
    const [, , day, , signedHeaders, signature] = found, names = signedHeaders.split(';');
    for (const needed of ['host', 'x-amz-content-sha256', 'x-amz-date']) if (!names.includes(needed)) return 'AccessDenied';
    const date = request.headers['x-amz-date'] ?? '';
    if (!/^\d{8}T\d{6}Z$/.test(date) || date.slice(0, 8) !== day) return 'AccessDenied';
    const sent = Date.UTC(+date.slice(0, 4), +date.slice(4, 6) - 1, +date.slice(6, 8), +date.slice(9, 11), +date.slice(11, 13), +date.slice(13, 15));
    if (Math.abs(now() - sent) > 15 * 60000) return 'RequestTimeTooSkewed';
    if (createHash('sha256').update(body).digest('hex') !== request.headers['x-amz-content-sha256']) return 'XAmzContentSHA256Mismatch';
    const pairs = rawQuery === '' ? [] : rawQuery.split('&').map((part) => { const at = part.indexOf('='); return [decodeURIComponent(at < 0 ? part : part.slice(0, at)), decodeURIComponent(at < 0 ? '' : part.slice(at + 1))]; });
    const query = pairs.map(([name, value]) => `${rfc3986(name)}=${rfc3986(value)}`).sort().join('&');
    const lines = [request.method, rawPath, query];
    for (const name of names) { const value = request.headers[name]; if (value === undefined) return 'AccessDenied'; lines.push(`${name}:${String(value).trim().replace(/\s+/g, ' ')}`); }
    lines.push('', signedHeaders, request.headers['x-amz-content-sha256']);
    const scope = `${day}/${region}/s3/aws4_request`;
    const text = `AWS4-HMAC-SHA256\n${date}\n${scope}\n${createHash('sha256').update(lines.join('\n')).digest('hex')}`;
    let key = Buffer.from(`AWS4${secretAccessKey}`);
    for (const part of [day, region, 's3', 'aws4_request']) key = createHmac('sha256', key).update(part).digest();
    const expected = createHmac('sha256', key).update(text).digest();
    return timingSafeEqual(expected, Buffer.from(signature, 'hex')) ? null : 'SignatureDoesNotMatch';
  }

  const server = http.createServer(async (request, response) => {
    const chunks = []; for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks), at = request.url.indexOf('?');
    const rawPath = at < 0 ? request.url : request.url.slice(0, at), rawQuery = at < 0 ? '' : request.url.slice(at + 1);
    requests.push({ method: request.method, path: rawPath, query: rawQuery, headers: { ...request.headers }, bytes: body.length });
    if (failures.length) { const status = failures.shift(); return error(response, status, status === 503 ? 'SlowDown' : 'InternalError'); }
    const refused = signedRight(request, rawPath, rawQuery, body);
    if (refused) return error(response, 403, refused);
    const parts = rawPath.split('/').map(decodeURIComponent);
    if (parts[1] !== bucket) return error(response, 404, 'NoSuchBucket');
    const key = parts.slice(2).join('/'), params = new URLSearchParams(rawQuery);
    if (key === '') {
      if (request.method !== 'GET' || params.get('list-type') !== '2') return error(response, 400, 'InvalidRequest');
      const prefix = params.get('prefix') ?? '', after = params.get('start-after'), limit = Number(params.get('max-keys') ?? 1000);
      // In the order of the keys' bytes.
      const keys = [...objects.keys()].filter((name) => name.startsWith(prefix) && (after === null || Buffer.compare(Buffer.from(name), Buffer.from(after)) > 0)).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
      const page = keys.slice(0, limit);
      const text = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>${bucket}</Name><Prefix>${xml(prefix)}</Prefix><KeyCount>${page.length}</KeyCount><MaxKeys>${limit}</MaxKeys><IsTruncated>${keys.length > limit}</IsTruncated>${page.map((name) => `<Contents><Key>${xml(name)}</Key><Size>${objects.get(name).bytes.length}</Size><StorageClass>STANDARD</StorageClass></Contents>`).join('')}</ListBucketResult>`;
      response.writeHead(200, { 'Content-Type': 'application/xml', 'Content-Length': Buffer.byteLength(text) });
      return response.end(text);
    }
    const object = objects.get(key);
    if (request.method === 'PUT') { objects.set(key, { bytes: body, type: request.headers['content-type'] ?? null }); response.writeHead(200, { ETag: '"x"', 'Content-Length': 0 }); return response.end(); }
    if (request.method === 'DELETE') { objects.delete(key); response.writeHead(204); return response.end(); }
    if (request.method !== 'GET' && request.method !== 'HEAD') return error(response, 405, 'MethodNotAllowed');
    if (!object) { if (request.method === 'HEAD') { response.writeHead(404); return response.end(); } return error(response, 404, 'NoSuchKey'); }
    const range = /^bytes=(\d+)-(\d+)$/.exec(request.headers.range ?? '');
    if (range && request.method === 'GET') {
      const first = Number(range[1]), last = Math.min(Number(range[2]), object.bytes.length - 1);
      if (first >= object.bytes.length) return error(response, 416, 'InvalidRange');
      response.writeHead(206, { 'Content-Length': last - first + 1, 'Content-Range': `bytes ${first}-${last}/${object.bytes.length}` });
      return response.end(object.bytes.subarray(first, last + 1));
    }
    response.writeHead(200, { 'Content-Length': object.bytes.length, ...(object.type ? { 'Content-Type': object.type } : {}) });
    response.end(request.method === 'HEAD' ? undefined : object.bytes);
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  return {
    endpoint: `http://127.0.0.1:${server.address().port}`, bucket, region, accessKeyId, secretAccessKey, objects, requests,
    /// The next requests are answered with these statuses, one each, before anything else is looked at.
    failNext: (...statuses) => failures.push(...statuses),
    close: () => new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}
