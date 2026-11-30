// The content service (ipfs-service.mjs): what the gateway answers to anyone, what a visitor's browser is allowed
// to do with a file, who may sign in and send files, the operator's routes, and the whole path through a store with
// the S3 interface.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import './time-sdk.js';
import { createMemoryStore, createS3Store } from './s3-store.mjs';
import { startFakeS3 } from './s3-test-kit.mjs';
import { createContentStore } from './ipfs-store.mjs';
import { createIpfsService, createChallenges, rangeOf, CHALLENGE_MS, SESSION_MS } from './ipfs-service.mjs';
import { importFile, readFile, isFile } from './ipfs-unixfs.mjs';
import { readCar } from './ipfs-car.mjs';
import { parseCid, toHex, rawCid, cidOfContentHash } from './ipfs-cid.mjs';

const SDK = globalThis.TimeSDK;
const NETWORK = 'c7'.repeat(32), APP = 'https://dates.example', OTHER_APP = 'https://notes.example', PUBLIC = 'https://ipfs.example';
const SMALL = Object.freeze({ name: 'test', chunkBytes: 1000, maxLinks: 8 });
const LIMIT = Object.freeze({ maxFileBytes: 8000, accountBytes: 12000, accountFiles: 4, totalBytes: 30000 });
const bytes = (text) => new TextEncoder().encode(text);
const pattern = (length, seed = 0) => { const out = new Uint8Array(length); for (let i = 0; i < length; i++) out[i] = (i * 7 + seed) % 251; return out; };
const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...pattern(2600)]);

const ed = () => { const { privateKey, publicKey } = generateKeyPairSync('ed25519'); return { privateKey, publicKey: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex') }; };
const KEYS = { signin: ed(), spend: ed(), sheet: ed(), stranger: ed() };
const device = (k, role) => ({ public_key: k.publicKey, can_manage: role === 'recover', can_spend: role === 'spend' });
const ACCOUNT = { id: '5', name: 'alice', balance: '1000000', nonce: '3', auth_epoch: '2', recovery_policy: null, devices: [device(KEYS.signin, 'signin'), device(KEYS.spend, 'spend'), device(KEYS.sheet, 'recover')].sort((x, y) => (x.public_key < y.public_key ? -1 : 1)) };
const ROW = { account: '5', version: '1', policy: { threshold: '1', daily_limit_micros: '1000', delay_seconds: '60', freeze_seconds: '60' }, allowance_micros: '0', allowance_elapsed_micros: '0', frozen_until_elapsed_micros: '0', freezes: '0', pending_limit: null, pending_payments: [], next_id: '1', pending_root: null };
/// Verified reads of the account, as the SDK's verifying client gives them.
const chainState = (overrides = {}) => async (selection) => ({ verified: true, state: { network_id: NETWORK, height: '10', time_micros: '1000000000', genesis: { genesis_time_micros: '0' }, config: {}, accounts: [{ ...ACCOUNT, ...overrides.account }], recovery_cases: [], ...(selection.include_security ? { security: [{ ...ROW, ...overrides.row }] } : {}) } });

/// One request, with every header as given (the Host and the Origin too).
function call(service, method, route, { headers = {}, body, json } = {}) {
  const target = new URL(service.url);
  const payload = json !== undefined ? Buffer.from(JSON.stringify(json)) : body !== undefined ? Buffer.from(body) : null;
  return new Promise((resolve, reject) => {
    const request = http.request({ host: target.hostname, port: target.port, method, path: route, headers: { ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(payload ? { 'Content-Length': payload.length } : {}), ...headers } }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => { const raw = new Uint8Array(Buffer.concat(chunks)); let parsed = null; try { parsed = JSON.parse(Buffer.from(raw).toString('utf8')); } catch { /* not JSON */ } resolve({ status: response.statusCode, headers: response.headers, bytes: raw, body: parsed }); });
      response.on('error', reject);
    });
    request.on('error', reject);
    request.end(payload ?? undefined);
  });
}
async function lab(run, options = {}) {
  const objects = options.objects ?? createMemoryStore(), logs = [], ctx = { objects, logs, offset: 0 };
  const now = () => 1_800_000_000_000 + ctx.offset;
  const store = createContentStore({ objects, limits: LIMIT, profile: SMALL, now, ...options.store });
  const service = await createIpfsService({ store, networkId: NETWORK, verifiedState: chainState(options.state), origins: [APP, OTHER_APP], publicOrigin: PUBLIC, port: 0, collectMs: 0, now, log: (level, message, fields) => logs.push({ level, message, ...fields }), ...options.service });
  Object.assign(ctx, { store, service, admin: { Authorization: `Bearer ${service.adminToken}` } });
  try { await run(ctx); } finally { await service.close(); }
}
/// What a page of `origin` does: a challenge, the wallet's signature, a session.
async function signIn(service, { origin = APP, key = KEYS.signin, tamper = (message) => message } = {}) {
  const challenge = (await call(service, 'POST', '/v1/challenge', { headers: { Origin: origin } })).body;
  const message = tamper(SDK.loginMessage(challenge, { account: ACCOUNT, publicKey: key.publicKey }));
  const proof = { message, signature: sign(null, SDK.loginBytes(message), key.privateKey).toString('hex') };
  const answer = await call(service, 'POST', '/v1/session', { headers: { Origin: origin }, json: { proof } });
  return { challenge, proof, answer, token: answer.body?.session, auth: { Origin: origin, Authorization: `Bearer ${answer.body?.session}` } };
}
const put = (service, auth, content, cid) => call(service, 'PUT', `/v1/files/${cid}`, { headers: auth, body: content });

test('anyone reads a file by its name: a picture as a picture, with nothing a browser could run or guess', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', PNG);
  const answer = await call(service, 'GET', `/ipfs/${file.cid}`);
  assert.equal(answer.status, 200);
  assert.deepEqual(answer.bytes, PNG);
  assert.ok(await isFile(file.cid, answer.bytes, SMALL), 'what was served is the file its name says');
  const h = answer.headers;
  assert.equal(h['content-type'], 'image/png');
  assert.equal(h['content-length'], String(PNG.length));
  assert.equal(h['content-disposition'], 'inline');
  assert.equal(h['x-content-type-options'], 'nosniff');
  assert.equal(h['content-security-policy'], "default-src 'none'; sandbox; frame-ancestors 'none'");
  assert.equal(h['cache-control'], 'public, max-age=29030400, immutable');
  assert.equal(h.etag, `"${file.cid}"`);
  assert.equal(h['x-ipfs-path'], `/ipfs/${file.cid}`);
  assert.equal(h['x-ipfs-roots'], file.cid);
  assert.equal(h['access-control-allow-origin'], '*');
  assert.equal(h['accept-ranges'], 'bytes');
  assert.equal(h['referrer-policy'], 'no-referrer');
  assert.equal(h['set-cookie'], undefined);
  // The same address gives a block or an archive to whoever asks for one in the Accept header: a cache is told so.
  assert.equal(h.vary, 'Accept');
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Accept: 'application/vnd.ipld.raw' } })).headers.vary, 'Accept');
  // HEAD: the same headers, no body.
  const head = await call(service, 'HEAD', `/ipfs/${file.cid}`);
  assert.equal(head.status, 200); assert.equal(head.bytes.length, 0); assert.equal(head.headers['content-length'], String(PNG.length)); assert.equal(head.headers['content-type'], 'image/png');
  // A copy the browser holds is good for ever: asked again with its tag, nothing is sent.
  const again = await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { 'If-None-Match': `"${file.cid}"` } });
  assert.equal(again.status, 304); assert.equal(again.bytes.length, 0);
  // Asked for as a download, or under a name.
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?download=true`)).headers['content-disposition'], `attachment; filename="${file.cid}"`);
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?filename=my%20day.png`)).headers['content-disposition'], 'inline; filename="my day.png"');
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?filename=${encodeURIComponent('a"\r\nX-Injected: 1')}`)).headers['content-disposition'], 'inline; filename="aX-Injected 1"');
}));

test('parts of a file: any range is the same bytes as that part of the file, across its pieces', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', PNG), size = PNG.length;
  for (const [range, first, last] of [['bytes=0-0', 0, 0], ['bytes=0-999', 0, 999], ['bytes=999-1000', 999, 1000], ['bytes=1500-2607', 1500, 2607], ['bytes=2000-', 2000, size - 1], ['bytes=-5', size - 5, size - 1], ['bytes=10-99999', 10, size - 1], ['bytes=-99999', 0, size - 1]]) {
    const answer = await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Range: range } });
    assert.equal(answer.status, 206, range);
    assert.equal(answer.headers['content-range'], `bytes ${first}-${last}/${size}`, range);
    assert.deepEqual(answer.bytes, PNG.subarray(first, last + 1), range);
    assert.equal(answer.headers['content-type'], 'image/png');
  }
  for (const range of [`bytes=${size}-`, 'bytes=5-2', 'bytes=-0']) {
    const answer = await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Range: range } });
    assert.equal(answer.status, 416, range); assert.equal(answer.headers['content-range'], `bytes */${size}`);
  }
  // A header this service does not follow gets the whole file.
  for (const range of ['bytes=0-1,5-6', 'items=0-1', 'bytes=a-b']) assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Range: range } })).status, 200, range);
  assert.deepEqual(rangeOf('bytes=0-', 10), [0, 9]); assert.equal(rangeOf('bytes=0-', 0), 'none'); assert.equal(rangeOf(undefined, 10), null);
}));

test('the blocks and the archive of a file, as an IPFS node asks for them; whoever receives them checks them', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', PNG), made = await importFile(PNG, SMALL);
  // One block: the root, then a piece.
  const root = await call(service, 'GET', `/ipfs/${file.cid}?format=raw`);
  assert.equal(root.status, 200);
  assert.deepEqual(root.bytes, made.blocks[0].bytes);
  assert.equal(root.headers['content-type'], 'application/vnd.ipld.raw');
  assert.equal(root.headers['content-disposition'], `attachment; filename="${file.cid}.bin"`);
  assert.equal(root.headers.etag, `"${file.cid}.raw"`);
  assert.equal(root.headers['x-content-type-options'], 'nosniff');
  assert.equal(root.headers['content-length'], String(made.blocks[0].bytes.length));
  assert.equal(root.headers['x-ipfs-roots'], file.cid);
  const piece = await call(service, 'GET', `/ipfs/${made.blocks[2].cid}`, { headers: { Accept: 'application/vnd.ipld.raw' } });
  assert.deepEqual(piece.bytes, made.blocks[2].bytes);
  assert.equal(piece.headers['content-location'], `/ipfs/${made.blocks[2].cid}?format=raw`);
  assert.equal((await call(service, 'HEAD', `/ipfs/${made.blocks[2].cid}?format=raw`)).status, 200);
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?format=raw&filename=x.bin`)).headers['content-disposition'], 'attachment; filename="x.bin"');
  // The archive: every block with its name. It is read with every block checked, and gives the file back.
  const car = await call(service, 'GET', `/ipfs/${file.cid}?format=car`);
  assert.equal(car.status, 200);
  assert.equal(car.headers['content-type'], 'application/vnd.ipld.car; version=1; order=dfs; dups=n');
  assert.equal(car.headers['content-disposition'], `attachment; filename="${file.cid}.car"`);
  assert.equal(car.headers['accept-ranges'], 'none');
  assert.equal(car.headers['content-length'], String(car.bytes.length));
  assert.match(car.headers.etag, /^W\/"/);
  const read = await readCar(car.bytes);
  assert.equal(read.root, file.cid);
  assert.deepEqual(read.blocks.map((block) => block.cid), made.blocks.map((block) => block.cid));
  const map = new Map(read.blocks.map((block) => [block.cid, block.bytes]));
  assert.deepEqual(await readFile(read.root, async (cid) => map.get(cid.text) ?? null), PNG);
  assert.equal((await call(service, 'HEAD', `/ipfs/${file.cid}?format=car`)).headers['content-length'], String(car.bytes.length));
  // Only the first block.
  const first = await call(service, 'GET', `/ipfs/${file.cid}?format=car&dag-scope=block`);
  assert.deepEqual((await readCar(first.bytes)).blocks.map((block) => block.cid), [file.cid]);
  assert.notEqual(first.headers.etag, car.headers.etag);
  assert.equal((await readCar((await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Accept: 'application/vnd.ipld.car; version=1' } })).bytes)).blocks.length, 4);
  // The address says the form even when the Accept header says another.
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?format=raw`, { headers: { Accept: 'application/vnd.ipld.car' } })).headers['content-type'], 'application/vnd.ipld.raw');
  // A file of one block as an archive: the header and that block.
  const small = await store.addFile('5', bytes('one block'));
  assert.deepEqual((await readCar((await call(service, 'GET', `/ipfs/${small.cid}?format=car`)).bytes)).blocks.map((block) => block.cid), [small.cid]);
  for (const bad of ['format=dag-json', 'format=car&dag-scope=tree', 'format=car&entity-bytes=0:10']) assert.equal((await call(service, 'GET', `/ipfs/${file.cid}?${bad}`)).status, 400, bad);
  // The address IPFS nodes ask to learn that this is a gateway: 200 and nothing.
  for (const method of ['GET', 'HEAD']) { const probe = await call(service, method, '/ipfs/bafkqaaa?format=raw'); assert.equal(probe.status, 200); assert.equal(probe.bytes.length, 0); assert.equal(probe.headers['content-length'], '0'); }
  const probeCar = await call(service, 'GET', '/ipfs/bafkqaaa?format=car');
  assert.equal(probeCar.status, 200); assert.equal(toHex(probeCar.bytes), '19a265726f6f747381d82a4500015500006776657273696f6e01');
}));

test('what an account sent is never served as a page: a web page reads as text, a file of no known kind is a download', () => lab(async ({ service, store }) => {
  const kinds = [
    ['<!doctype html><html><script>alert(document.domain)</script></html>', 'text/plain; charset=utf-8', 'inline'],
    ['<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>', 'text/plain; charset=utf-8', 'inline'],
    ['{"nonce":"00ff","text":"my day","picture":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}', 'application/json', 'inline'],
    [Uint8Array.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0, 0, 0]), 'application/octet-stream', 'attachment'],
    [Uint8Array.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x00, 0x01]), 'application/octet-stream', 'attachment'],
  ];
  for (const [content, type, disposition] of kinds) {
    const file = await store.addFile('operator', typeof content === 'string' ? bytes(content) : content);
    const answer = await call(service, 'GET', `/ipfs/${file.cid}`);
    assert.equal(answer.headers['content-type'], type);
    assert.ok(answer.headers['content-disposition'].startsWith(disposition), `${type}: ${answer.headers['content-disposition']}`);
    assert.equal(answer.headers['x-content-type-options'], 'nosniff');
    assert.match(answer.headers['content-security-policy'], /sandbox/);
  }
  // A long web page (several pieces) is a download: text is recognised in a file of one block only.
  const long = await store.addFile('operator', bytes(`<html>${'x'.repeat(3000)}</html>`));
  const answer = await call(service, 'GET', `/ipfs/${long.cid}`);
  assert.equal(answer.headers['content-type'], 'application/octet-stream');
  assert.equal(answer.headers['content-disposition'], `attachment; filename="${long.cid}"`);
  // No file is handed to a page as its service worker.
  assert.equal((await call(service, 'GET', `/ipfs/${long.cid}`, { headers: { 'Service-Worker': 'script' } })).status, 400);
  // The empty file.
  const empty = await store.addFile('operator', new Uint8Array(0));
  const nothing = await call(service, 'GET', `/ipfs/${empty.cid}`);
  assert.equal(nothing.status, 200); assert.equal(nothing.bytes.length, 0); assert.equal(nothing.headers['content-length'], '0');
}));

test('what the gateway refuses, and how it says so', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', PNG), unknown = await rawCid(bytes('nobody sent this'));
  for (const [route, status] of [[`/ipfs/${unknown}`, 404], [`/ipfs/${unknown}?format=raw`, 404], [`/ipfs/${unknown}?format=car`, 404], [`/ipfs/${file.cid}/picture.png`, 404], ['/ipfs/', 404], ['/ipfs/not-a-cid', 400],
    ['/ipfs/QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR', 400], [`/ipfs/${file.cid.toUpperCase()}`, 400], ['/ipns/example.org', 404], ['/', 404], [`/ipfs/${file.cid}?${'a'.repeat(400)}`, 400]]) {
    const answer = await call(service, 'GET', route);
    assert.equal(answer.status, status, route);
    assert.equal(typeof answer.body.error, 'string', route);
    assert.equal(answer.headers['x-content-type-options'], 'nosniff');
    assert.equal(answer.headers['cache-control'], 'no-store');
  }
  assert.match((await call(service, 'GET', '/ipfs/QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR')).body.error, /version 0/);
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}/`)).status, 200);
  for (const method of ['POST', 'PUT', 'DELETE']) { const answer = await call(service, method, `/ipfs/${file.cid}`); assert.equal(answer.status, 405, method); assert.equal(answer.headers.allow, 'GET, HEAD, OPTIONS'); }
  // A block is read under the name it was made with and no other: the hash of a piece under the codec of a root
  // names nothing here, as a file or as a block.
  const made = await importFile(PNG, SMALL), asRoot = cidOfContentHash(toHex(parseCid(made.blocks[1].cid).digest), 0x70);
  assert.equal((await call(service, 'GET', `/ipfs/${asRoot}`)).status, 404);
  assert.equal((await call(service, 'GET', `/ipfs/${asRoot}?format=raw`)).status, 404);
  assert.equal((await call(service, 'GET', `/ipfs/${cidOfContentHash(toHex(parseCid(file.cid).digest))}?format=raw`)).status, 404, 'nor the hash of a root under the codec of a block');
  // An address is taken as it is written: one that reads as another once its dots are resolved is refused.
  for (const route of [`//x/ipfs/${file.cid}`, `/a/../ipfs/${file.cid}`, `/ipfs/%2e%2e/v1/info`, `/ipfs/./${file.cid}`]) assert.equal((await call(service, 'GET', route)).status, 400, route);
  // Under another host name the service answers nothing.
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Host: 'wallet.example' } })).status, 421);
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Host: 'ipfs.example' } })).status, 200);
}));

test('bytes in the store that are not what their name says are not served', () => lab(async ({ service, store, objects, logs }) => {
  const file = await store.addFile('5', PNG), made = await importFile(PNG, SMALL), one = await store.addFile('5', bytes('a single block'));
  // Somebody with access to the bucket changes a piece, a root, and a file of one block. (A store that starts
  // afresh, so that nothing is answered from memory.)
  const tamper = (cid, change) => { const key = `b/${cid}`, copy = Uint8Array.from(objects.objects.get(key)); change(copy); objects.objects.set(key, copy); };
  tamper(made.blocks[2].cid, (b) => { b[5] ^= 1; }); tamper(one.cid, (b) => { b[0] ^= 1; });
  await lab(async (fresh) => {
    assert.equal((await call(fresh.service, 'GET', `/ipfs/${one.cid}`)).status, 502);
    assert.equal((await call(fresh.service, 'GET', `/ipfs/${one.cid}?format=raw`)).status, 502);
    assert.equal((await call(fresh.service, 'GET', `/ipfs/${made.blocks[2].cid}?format=raw`)).status, 502);
    // The file whose second piece was changed: the answer has begun when the piece is read, so it is cut off, and
    // what arrived is not the file.
    const cut = await call(fresh.service, 'GET', `/ipfs/${file.cid}`).then((answer) => answer, (error) => ({ failed: error }));
    assert.ok(cut.failed || cut.bytes.length < PNG.length, 'a file with a changed piece is not served whole');
    const range = await call(fresh.service, 'GET', `/ipfs/${file.cid}`, { headers: { Range: 'bytes=0-999' } });
    assert.equal(range.status, 206); assert.deepEqual(range.bytes, PNG.subarray(0, 1000));
    assert.ok(fresh.service.stats.blocks_damaged >= 4);
    assert.ok(fresh.logs.some((entry) => entry.level === 'error' && /does not have the hash in its name/.test(entry.message)));
  }, { objects });
  assert.equal(logs.length, 0);
}));

test('an account signs in from a listed site and sends its files; what it sends is held under its number', () => lab(async ({ service, objects, admin }) => {
  const info = (await call(service, 'GET', '/v1/info')).body;
  assert.deepEqual(info, { network_id: NETWORK, address: PUBLIC, limits: { file_bytes: 8000, account_bytes: 12000, account_files: 4 }, profile: { name: 'test', cid_version: 1, hash: 'sha2-256', raw_leaves: true, chunk_bytes: 1000, max_links: 8 },
    shown_as_themselves: info.shown_as_themselves, sign_in_origins: [APP, OTHER_APP] });
  const { answer, auth, token } = await signIn(service);
  assert.equal(answer.status, 201);
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.deepEqual(answer.body, { session: token, account: '5', name: 'alice', expires_at: new Date(1_800_000_000_000 + SESSION_MS).toISOString(), holds: { bytes: 0, files: 0 }, limits: info.limits });
  assert.equal(answer.headers['access-control-allow-origin'], APP);
  assert.equal(answer.headers['set-cookie'], undefined);
  // A file of several pieces, sent under its name.
  const made = await importFile(PNG, SMALL);
  const sent = await put(service, auth, PNG, made.cid);
  assert.equal(sent.status, 201);
  assert.deepEqual(sent.body, { cid: made.cid, content_hash: toHex(parseCid(made.cid).digest), size: PNG.length, pieces: 3, type: 'image/png', address: `${PUBLIC}/ipfs/${made.cid}`, held: true });
  assert.equal((await put(service, auth, PNG, made.cid)).status, 200);
  // A manifest: one block, whose content hash is its plain SHA-256, the 32 bytes an asset carries on the chain.
  const manifest = bytes(JSON.stringify({ nonce: 'aa'.repeat(16), picture: made.cid, text: 'the day we met' })), manifestCid = await rawCid(manifest);
  const kept = await put(service, auth, manifest, manifestCid);
  assert.equal(kept.body.content_hash, createHash('sha256').update(manifest).digest('hex'));
  assert.equal(kept.body.type, 'application/json'); assert.equal(kept.body.pieces, 1);
  assert.equal(cidOfContentHash(kept.body.content_hash), manifestCid);
  assert.deepEqual((await call(service, 'GET', `/ipfs/${manifestCid}`)).bytes, manifest);
  // Who holds what, to anyone.
  const mine = (await call(service, 'GET', '/v1/accounts/5/files')).body;
  assert.equal(mine.account, '5'); assert.equal(mine.more, false);
  assert.deepEqual(mine.files.map((file) => file.cid).sort(), [made.cid, manifestCid].sort());
  assert.deepEqual(mine.files.find((file) => file.cid === made.cid), { cid: made.cid, size: PNG.length, added: '2027-01-15T08:00:00.000Z', content_hash: toHex(parseCid(made.cid).digest), address: `${PUBLIC}/ipfs/${made.cid}` });
  assert.deepEqual((await call(service, 'GET', `/v1/files/${made.cid}`)).body, { cid: made.cid, content_hash: toHex(parseCid(made.cid).digest), address: `${PUBLIC}/ipfs/${made.cid}`, held_by: ['5'], more: false });
  assert.deepEqual((await call(service, 'GET', '/v1/accounts/6/files')).body, { account: '6', files: [], more: false });
  assert.equal((await call(service, 'GET', `/v1/files/${await rawCid(bytes('nobody'))}`)).status, 404);
  assert.deepEqual((await call(service, 'GET', '/v1/session', { headers: auth })).body.holds, { bytes: PNG.length + manifest.length, files: 2 });
  // The account lets go of the picture.
  const gone = await call(service, 'DELETE', `/v1/files/${made.cid}`, { headers: auth });
  assert.deepEqual(gone.body, { cid: made.cid, held: false, holds: { bytes: manifest.length, files: 1 } });
  assert.equal((await call(service, 'DELETE', `/v1/files/${made.cid}`, { headers: auth })).status, 404);
  assert.equal([...objects.objects.keys()].filter((key) => key.startsWith('b/')).length, 5, 'the blocks stay until the clean-up');
  assert.deepEqual((await call(service, 'POST', '/v1/admin/collect', { headers: admin })).body, { kept: 1, deleted: 4, bytes: PNG.length + made.blocks[0].bytes.length });
  assert.equal((await call(service, 'GET', `/ipfs/${made.cid}`)).status, 404);
  // The end of the session.
  assert.deepEqual((await call(service, 'DELETE', '/v1/session', { headers: auth })).body, { ended: true });
  assert.equal((await call(service, 'GET', '/v1/session', { headers: auth })).status, 401);
}));

test('bytes are taken under their own name only, and within the limits', () => lab(async ({ service, objects }) => {
  const { auth } = await signIn(service);
  const content = pattern(1500), right = (await importFile(content, SMALL)).cid, wrong = (await importFile(pattern(1500, 1), SMALL)).cid;
  const refused = await put(service, auth, content, wrong);
  assert.equal(refused.status, 422); assert.equal(refused.body.cid, right);
  assert.equal(objects.objects.size, 0);
  assert.equal((await put(service, auth, content, 'not-a-cid')).status, 400);
  assert.equal((await put(service, auth, pattern(8001), right)).status, 413);
  for (let i = 0; i < 4; i++) { const body = pattern(100, i); assert.equal((await put(service, auth, body, await rawCid(body))).status, 201); }
  const fifth = pattern(100, 9), full = await put(service, auth, fifth, await rawCid(fifth));
  assert.equal(full.status, 507); assert.match(full.body.error, /at most 4 files/);
}));

test('who may sign in: a listed site, with the account\'s sign-in key, once per challenge', () => lab(async (ctx) => {
  const { service } = ctx;
  // A page of a site that is not listed gets no challenge; nor does a request that names no site.
  assert.equal((await call(service, 'POST', '/v1/challenge', { headers: { Origin: 'https://evil.example' } })).status, 403);
  assert.equal((await call(service, 'POST', '/v1/challenge')).status, 403);
  // A program that is no browser names the site in the body.
  const stated = await call(service, 'POST', '/v1/challenge', { json: { origin: APP } });
  assert.equal(stated.status, 200); assert.equal(stated.body.origin, APP); assert.equal(stated.body.networkId, NETWORK); assert.equal(stated.body.expiresAt - stated.body.issuedAt, CHALLENGE_MS);
  // The spend key, a key that is not the account's, a changed message: refused.
  assert.equal((await signIn(service, { key: KEYS.spend })).answer.status, 403);
  assert.equal((await signIn(service, { key: KEYS.stranger })).answer.status, 403);
  assert.equal((await signIn(service, { tamper: (message) => ({ ...message, accountId: '6' }) })).answer.status, 403);
  // A proof serves once, also when it was good.
  const good = await signIn(service);
  assert.equal(good.answer.status, 201);
  const replay = await call(service, 'POST', '/v1/session', { headers: { Origin: APP }, json: { proof: good.proof } });
  assert.equal(replay.status, 403); assert.match(replay.body.error, /used already/);
  // A proof made for one listed site is not taken from another.
  const challenge = (await call(service, 'POST', '/v1/challenge', { headers: { Origin: APP } })).body;
  const message = SDK.loginMessage(challenge, { account: ACCOUNT, publicKey: KEYS.signin.publicKey });
  const proof = { message, signature: sign(null, SDK.loginBytes(message), KEYS.signin.privateKey).toString('hex') };
  assert.equal((await call(service, 'POST', '/v1/session', { headers: { Origin: OTHER_APP }, json: { proof } })).status, 403);
  // A challenge that ran out.
  const late = (await call(service, 'POST', '/v1/challenge', { headers: { Origin: APP } })).body;
  ctx.offset += CHALLENGE_MS + 1;
  const lateMessage = SDK.loginMessage(late, { account: ACCOUNT, publicKey: KEYS.signin.publicKey });
  assert.equal((await call(service, 'POST', '/v1/session', { headers: { Origin: APP }, json: { proof: { message: lateMessage, signature: sign(null, SDK.loginBytes(lateMessage), KEYS.signin.privateKey).toString('hex') } } })).status, 403);
  // A session is the site's that signed in, and ends by itself.
  const session = await signIn(service);
  assert.equal((await call(service, 'GET', '/v1/session', { headers: { ...session.auth, Origin: OTHER_APP } })).status, 403);
  assert.equal((await call(service, 'GET', '/v1/session', { headers: { ...session.auth, Origin: 'https://evil.example' } })).status, 403);
  assert.equal((await call(service, 'GET', '/v1/session', { headers: session.auth })).status, 200);
  ctx.offset += SESSION_MS + 1;
  assert.equal((await call(service, 'GET', '/v1/session', { headers: session.auth })).status, 401);
  // Without a session nothing is taken and nothing let go.
  const body = pattern(50), cid = await rawCid(body);
  for (const headers of [{}, { Origin: APP }, { Origin: APP, Authorization: 'Bearer nonsense' }, { Origin: APP, Authorization: `Bearer ${'0'.repeat(64)}` }]) {
    assert.equal((await call(service, 'PUT', `/v1/files/${cid}`, { headers, body })).status, 401);
    assert.equal((await call(service, 'DELETE', `/v1/files/${cid}`, { headers })).status, 401);
  }
  assert.equal(ctx.objects.objects.size, 0);
}));

test('an account whose key was replaced, or that is frozen, does not sign in', async () => {
  await lab(async ({ service }) => { assert.equal((await signIn(service)).answer.status, 403); }, { state: { account: { auth_epoch: '3' } } });
  await lab(async ({ service }) => { const answer = (await signIn(service)).answer; assert.equal(answer.status, 403); assert.match(answer.body.error, /not proven/); }, { state: { row: { frozen_until_elapsed_micros: '2000000000' } } });
});

test('which pages may read which answers', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', PNG);
  // The files and the open routes: any page.
  for (const route of [`/ipfs/${file.cid}`, '/v1/info', '/v1/health', `/v1/files/${file.cid}`, '/v1/accounts/5/files']) assert.equal((await call(service, 'GET', route, { headers: { Origin: 'https://anywhere.example' } })).headers['access-control-allow-origin'], '*', route);
  // The routes of the accounts: the listed sites, by name; any other page is refused and told nothing it can read.
  const listed = await call(service, 'OPTIONS', `/v1/files/${file.cid}`, { headers: { Origin: APP, 'Access-Control-Request-Method': 'PUT' } });
  assert.equal(listed.status, 204); assert.equal(listed.headers['access-control-allow-origin'], APP); assert.equal(listed.headers.vary, 'Origin');
  assert.match(listed.headers['access-control-allow-methods'], /PUT/); assert.match(listed.headers['access-control-allow-headers'], /authorization/);
  const foreign = await call(service, 'OPTIONS', '/v1/session', { headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(foreign.headers['access-control-allow-origin'], undefined);
  const refused = await call(service, 'GET', '/v1/session', { headers: { Origin: 'https://evil.example' } });
  assert.equal(refused.status, 403); assert.equal(refused.headers['access-control-allow-origin'], undefined);
  const preflight = await call(service, 'OPTIONS', `/ipfs/${file.cid}`, { headers: { Origin: 'https://anywhere.example', 'Access-Control-Request-Headers': 'range' } });
  assert.equal(preflight.status, 204); assert.equal(preflight.headers['access-control-allow-origin'], '*'); assert.match(preflight.headers['access-control-allow-headers'], /range/);
  assert.equal((await call(service, 'OPTIONS', '/v1/nothing', { headers: { Origin: APP } })).status, 404);
  assert.equal((await call(service, 'GET', '/v1/nothing')).status, 404);
  assert.equal((await call(service, 'POST', '/v1/info')).status, 405);
}));

test('the operator\'s routes answer whoever is on the machine and holds the service\'s token, and nobody else', () => lab(async ({ service, store, admin }) => {
  const { auth } = await signIn(service);
  const body = pattern(1500), cid = (await importFile(body, SMALL)).cid;
  assert.equal((await put(service, auth, body, cid)).status, 201);
  assert.match(service.adminToken, /^[0-9a-f]{64}$/);
  // From this machine without the token (a reverse proxy on it looks the same), with a wrong one, or with an
  // account's session: there is no such route.
  for (const headers of [{}, { Authorization: `Bearer ${'0'.repeat(64)}` }, { Authorization: service.adminToken }, { Authorization: auth.Authorization }]) {
    assert.equal((await call(service, 'POST', '/v1/admin/remove', { headers, json: { cid, reason: 'x' } })).status, 404, JSON.stringify(Object.keys(headers)));
    assert.equal((await call(service, 'POST', '/v1/admin/collect', { headers })).status, 404);
    assert.equal((await call(service, 'PUT', '/v1/admin/files', { headers, body })).status, 404);
  }
  // With the token, but through a proxy, from a page, or under the public name: no such route either.
  for (const headers of [{ 'X-Forwarded-For': '203.0.113.7' }, { Origin: APP }, { Host: 'ipfs.example' }, { Forwarded: 'for=203.0.113.7' }, { 'X-Real-IP': '203.0.113.7' }]) {
    assert.equal((await call(service, 'POST', '/v1/admin/remove', { headers: { ...admin, ...headers }, json: { cid, reason: 'x' } })).status, 404, JSON.stringify(headers));
    assert.equal((await call(service, 'POST', '/v1/admin/collect', { headers: { ...admin, ...headers } })).status, 404);
    assert.equal((await call(service, 'PUT', '/v1/admin/files', { headers: { ...admin, ...headers }, body })).status, 404);
  }
  assert.equal((await call(service, 'GET', `/ipfs/${cid}`)).status, 200, 'nothing was removed');
  assert.deepEqual((await call(service, 'GET', '/v1/health', { headers: { 'X-Forwarded-For': '203.0.113.7' } })).body, { ok: true });
  const health = (await call(service, 'GET', '/v1/health')).body;
  assert.equal(health.ok, true); assert.deepEqual(health.holds, { bytes: 1500, files: 1 }); assert.equal(health.files_taken, 1); assert.equal(health.sign_ins, 1); assert.equal(health.waiting_bytes, 0);
  assert.ok(!JSON.stringify(health).includes(service.adminToken), 'the counts do not carry the token');
  const operator = (method, route, options = {}) => call(service, method, route, { ...options, headers: admin });
  // The operator removes the file: it is served to nobody, held by nobody, and taken from nobody again.
  const removed = await operator('POST', '/v1/admin/remove', { json: { cid, reason: 'reported' } });
  assert.deepEqual(removed.body, { cid, removed: true, accounts: 1, blocks: 3 });
  const gone = await call(service, 'GET', `/ipfs/${cid}`);
  assert.equal(gone.status, 410); assert.match(gone.body.error, /removed/);
  assert.equal((await call(service, 'GET', `/ipfs/${cid}?format=raw`)).status, 410);
  assert.deepEqual((await call(service, 'GET', `/v1/files/${cid}`)).body, { cid, removed: true, removed_at: '2027-01-15T08:00:00.000Z' });
  assert.equal((await put(service, auth, body, cid)).status, 451);
  assert.deepEqual((await call(service, 'GET', '/v1/session', { headers: auth })).body.holds, { bytes: 0, files: 0 });
  assert.equal((await operator('POST', '/v1/admin/remove', { json: { cid: 'nonsense' } })).status, 400);
  // Taken back: the file can be sent again.
  assert.deepEqual((await operator('POST', '/v1/admin/allow', { json: { cid } })).body, { cid, was_removed: true });
  assert.equal((await put(service, auth, body, cid)).status, 201);
  // The operator's own files: taken without a name said first, held as the operator's.
  const own = await operator('PUT', '/v1/admin/files', { body: PNG });
  assert.equal(own.status, 201); assert.equal(own.body.type, 'image/png');
  assert.deepEqual((await store.holdersOf(own.body.cid)).accounts, ['operator']);
  assert.equal((await call(service, 'GET', '/v1/accounts/operator/files')).body.files.length, 1);
}));

test('one address cannot ask without end', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', bytes('small'));
  const statuses = [];
  for (let i = 0; i < 8; i++) statuses.push((await call(service, 'GET', '/v1/info')).status);
  assert.deepEqual(statuses, [200, 200, 200, 200, 200, 429, 429, 429]);
  const limited = await call(service, 'GET', `/ipfs/${file.cid}`);
  assert.equal(limited.status, 429); assert.match(limited.headers['retry-after'], /^\d+$/); assert.equal(limited.headers['access-control-allow-origin'], '*');
}, { service: { rateLimit: { perSecond: 1, burst: 1 } } }));

test('the whole path through a store with the S3 interface: what is sent lies in the bucket under the prefix and comes back checked', async () => {
  const fake = await startFakeS3();
  try {
    const objects = createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, prefix: 'net-c7c7' });
    await lab(async ({ service, admin }) => {
      const { auth } = await signIn(service);
      const made = await importFile(PNG, SMALL);
      assert.equal((await put(service, auth, PNG, made.cid)).status, 201);
      const names = [...fake.objects.keys()].sort();
      assert.ok(names.every((name) => name.startsWith('net-c7c7/')));
      assert.deepEqual(names.filter((name) => name.startsWith('net-c7c7/b/')), made.blocks.map((block) => `net-c7c7/b/${block.cid}`).sort());
      assert.deepEqual(names.filter((name) => !name.startsWith('net-c7c7/b/')), [`net-c7c7/c/${made.cid}/5`, `net-c7c7/p/5/${made.cid}-${PNG.length}-1800000000`]);
      assert.deepEqual((await call(service, 'GET', `/ipfs/${made.cid}`)).bytes, PNG);
      assert.equal((await readCar((await call(service, 'GET', `/ipfs/${made.cid}?format=car`)).bytes)).blocks.length, 4);
      assert.deepEqual((await call(service, 'GET', '/v1/accounts/5/files')).body.files.map((file) => file.cid), [made.cid]);
      assert.equal((await call(service, 'DELETE', `/v1/files/${made.cid}`, { headers: auth })).status, 200);
      assert.equal((await call(service, 'POST', '/v1/admin/collect', { headers: admin })).body.deleted, 4);
      assert.equal(fake.objects.size, 0);
    }, { objects });
    // No request to the store went unsigned or was refused.
    assert.ok(fake.requests.length > 15 && fake.requests.every((request) => /^AWS4-HMAC-SHA256 /.test(request.headers.authorization)));
  } finally { await fake.close(); }
});

test('the challenges of the sign-ins: nothing is kept for one that was given out, and one serves once', () => {
  let at = 1_000_000;
  const challenges = createChallenges({ origin: APP, networkId: NETWORK, now: () => at, maxUsed: 3 });
  const one = challenges.issue();
  assert.deepEqual(Object.keys(one), ['purpose', 'origin', 'networkId', 'nonce', 'issuedAt', 'expiresAt']);
  assert.deepEqual(challenges.take({ ...one }), one);
  assert.throws(() => challenges.take({ ...one }), /used already/);
  // Another service (another key), a changed time, another nonce: not this service's challenge.
  const foreign = createChallenges({ origin: APP, networkId: NETWORK, now: () => at }).issue();
  assert.throws(() => challenges.take(foreign));
  const two = challenges.issue();
  assert.throws(() => challenges.take({ ...two, expiresAt: two.expiresAt + 1 }));
  assert.throws(() => challenges.take({ ...two, nonce: `${'0'.repeat(32)}${two.nonce.slice(32)}` }));
  for (const bad of [null, {}, { nonce: 5 }, { ...two, issuedAt: '1' }]) assert.throws(() => challenges.take(bad));
  // Past the number of used nonces that are remembered (3 here), the one used longest ago is forgotten, and nothing
  // given out at or before it is taken any more: a forgotten challenge cannot serve again. `one` and `two` were given
  // out at the same moment; `one` is used and then forgotten, so `two`, never used, is refused too.
  at += 1;
  const later = [challenges.issue(), challenges.issue(), challenges.issue()];
  for (const item of later) challenges.take(item);
  assert.throws(() => challenges.take({ ...one }), /expired or was used/);
  assert.throws(() => challenges.take({ ...two }), /expired or was used/);
  // One given out after it is taken.
  const fresh = challenges.issue();
  assert.deepEqual(challenges.take({ ...fresh }), fresh);
  // A challenge that ran out.
  const late = challenges.issue();
  at += CHALLENGE_MS;
  assert.throws(() => challenges.take({ ...late }), /expired or was used/);
});

test('a root is read only when this service cut it: one cut another way is a block and no file', () => lab(async ({ service, objects }) => {
  // A well-formed root of two pieces of 700 bytes, where this service cuts pieces of 1000: put into the bucket by
  // hand, under its own name, with its pieces. (No file of the service can have it: the service cuts every file itself.)
  const first = pattern(700, 1), second = pattern(700, 2), cut = { name: 'other', chunkBytes: 700, maxLinks: 8 };
  const whole = new Uint8Array(1400); whole.set(first); whole.set(second, 700);
  const other = await importFile(whole, cut);
  for (const block of other.blocks) objects.objects.set(`b/${block.cid}`, Uint8Array.from(block.bytes));
  const asFile = await call(service, 'GET', `/ipfs/${other.cid}`);
  assert.equal(asFile.status, 422); assert.match(asFile.body.error, /format=raw/);
  assert.ok(!asFile.body.error.includes('700') && !/store/i.test(asFile.body.error.replace('this service', '')), 'the answer says what to do, not what was found');
  assert.equal((await call(service, 'GET', `/ipfs/${other.cid}?format=car`)).status, 422);
  // As blocks they are what their names say, and are served as blocks.
  const root = await call(service, 'GET', `/ipfs/${other.cid}?format=raw`);
  assert.equal(root.status, 200); assert.deepEqual(root.bytes, other.blocks[0].bytes);
}));

test('a file that carries a removed piece is neither taken nor served', () => lab(async ({ service, admin }) => {
  const { auth } = await signIn(service);
  const reported = pattern(1000, 3), carrier = new Uint8Array(2000); carrier.set(pattern(1000, 9)); carrier.set(reported, 1000);
  const reportedCid = await rawCid(reported), carrierCid = (await importFile(carrier, SMALL)).cid;
  // The longer file is held first; then the operator removes the thousand bytes that are its second piece.
  assert.equal((await put(service, auth, carrier, carrierCid)).status, 201);
  assert.equal((await call(service, 'GET', `/ipfs/${carrierCid}`)).status, 200);
  assert.equal((await call(service, 'POST', '/v1/admin/remove', { headers: admin, json: { cid: reportedCid, reason: 'reported' } })).status, 200);
  const served = await call(service, 'GET', `/ipfs/${carrierCid}`);
  assert.equal(served.status, 410); assert.match(served.body.error, /a piece of this file/);
  assert.equal((await call(service, 'GET', `/ipfs/${carrierCid}?format=car`)).status, 410);
  assert.equal((await call(service, 'GET', `/ipfs/${reportedCid}?format=raw`)).status, 410);
  // And it is not taken from another account.
  const other = new Uint8Array(2000); other.set(pattern(1000, 11)); other.set(reported, 1000);
  assert.equal((await put(service, auth, other, (await importFile(other, SMALL)).cid)).status, 451);
}));

test('a file of many pieces costs more of a caller\'s rate than a file of one; a refusal says when to ask again', () => lab(async ({ service, store }) => {
  const big = await store.addFile('5', pattern(8000)), small = await store.addFile('5', pattern(500, 1));
  // 8 pieces: a fifth of a token for the request and a fifth for each piece beyond the first. With 4.5 tokens: two
  // whole reads (1.6 each), then the third is refused; a small file, and one piece of the large one, still pass.
  assert.equal((await call(service, 'GET', `/ipfs/${big.cid}`)).status, 200);
  assert.equal((await call(service, 'GET', `/ipfs/${big.cid}`)).status, 200);
  const third = await call(service, 'GET', `/ipfs/${big.cid}`);
  assert.equal(third.status, 429); assert.match(third.headers['retry-after'], /^[0-9]+$/);
  assert.equal((await call(service, 'GET', `/ipfs/${small.cid}`)).status, 200);
  assert.equal((await call(service, 'GET', `/ipfs/${big.cid}`, { headers: { Range: 'bytes=0-99' } })).status, 206);
  assert.equal((await call(service, 'HEAD', `/ipfs/${big.cid}`)).status, 200, 'asking what a file is costs what a small file costs');
}, { service: { rateLimit: { perSecond: 1, burst: 4.5 } } }));

test('an account sends one file at a time, and has eight sessions at most: its own oldest ends, nobody else\'s', () => lab(async ({ service, objects }) => {
  const first = await signIn(service);
  const tokens = [first.token];
  for (let i = 0; i < 8; i++) tokens.push((await signIn(service)).token);
  assert.equal(new Set(tokens).size, 9);
  const status = async (token) => (await call(service, 'GET', '/v1/session', { headers: { Origin: APP, Authorization: `Bearer ${token}` } })).status;
  assert.deepEqual(await Promise.all(tokens.map(status)), [401, 200, 200, 200, 200, 200, 200, 200, 200]);
  assert.equal(service.sessions.size, 8);
  // Two files of one account at the same moment: the store is made slow, so that the first is still being taken
  // when the second arrives.
  const auth = { Origin: APP, Authorization: `Bearer ${tokens[8]}` };
  const slow = objects.put, gate = Promise.withResolvers();
  objects.put = async (...args) => { await gate.promise; return slow(...args); };
  const one = pattern(300, 1), two = pattern(300, 2);
  const sending = put(service, auth, one, await rawCid(one));
  await new Promise((resolve) => { setTimeout(resolve, 50); });
  const second = await put(service, auth, two, await rawCid(two));
  assert.equal(second.status, 429); assert.match(second.body.error, /one at a time/); assert.match(second.headers['retry-after'], /^[0-9]+$/);
  gate.resolve();
  assert.equal((await sending).status, 201);
  assert.equal((await put(service, auth, two, await rawCid(two))).status, 201);
}, { objects: (() => { const memory = createMemoryStore(); return { ...memory }; })() }));

test('a store that does not answer is said to be that, with nothing of the store\'s own words, and nothing is kept by a cache', () => lab(async ({ service, store, objects }) => {
  const file = await store.addFile('5', PNG), one = await store.addFile('5', bytes('one block'));
  const failing = async () => { throw new Error('The store refused (GET): status 503, SlowDown at https://account.example/secret-path'); };
  // A store that starts afresh, so that nothing is answered from memory.
  await lab(async (fresh) => {
    for (const route of [`/ipfs/${file.cid}`, `/ipfs/${file.cid}?format=raw`, `/ipfs/${file.cid}?format=car`, `/ipfs/${one.cid}`]) {
      const answer = await call(fresh.service, 'GET', route);
      assert.equal(answer.status, 503, route);
      assert.match(answer.headers['retry-after'], /^[0-9]+$/);
      assert.equal(answer.headers['cache-control'], 'no-store');
      assert.ok(!/SlowDown|secret-path|account\.example/.test(JSON.stringify(answer.body)), route);
    }
    assert.equal(fresh.service.stats.blocks_damaged, 0, 'a store that does not answer is not a damaged block');
  }, { objects: { ...objects, get: failing } });
}));
