// Review of the content service (commit 1eae3a7), part 1: the HTTP service (ipfs-service.mjs) as a caller meets it.
//
// EVERY TEST IN THIS FILE FAILED ON THE CODE AS IT WAS AT THAT COMMIT: each one states what the service should do
// and showed that it did not. The store's side is in review-ipfs-2.test.mjs. The defects are corrected since, and the
// tests stay as the reviewer wrote them, except for one line of review 2, which calls an operator's route and now
// sends the token that the correction of review 8 asks for.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import { generateKeyPairSync, sign } from 'node:crypto';
import './time-sdk.js';
import { createMemoryStore, StoreError } from './s3-store.mjs';
import { createContentStore, LIMITS } from './ipfs-store.mjs';
import { createIpfsService } from './ipfs-service.mjs';
import { importFile, encodeFileRoot, PROFILE } from './ipfs-unixfs.mjs';
import { parseCid, rawCid, cidOf, DAG_PB } from './ipfs-cid.mjs';

const SDK = globalThis.TimeSDK;
const NETWORK = 'c7'.repeat(32), APP = 'https://dates.example', PUBLIC = 'https://ipfs.example';
const SMALL = Object.freeze({ name: 'test', chunkBytes: 1000, maxLinks: 8 });
const LIMIT = Object.freeze({ maxFileBytes: 8000, accountBytes: 12000, accountFiles: 4, totalBytes: 30000 });
const pattern = (length, seed = 0) => { const out = new Uint8Array(length); for (let i = 0; i < length; i++) out[i] = (i * 7 + seed) % 251; return out; };
const joined = (...parts) => new Uint8Array(Buffer.concat(parts.map((part) => Buffer.from(part))));
const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
/// Waits until `check()` is true, or for `ms` at most. Returns whether it became true.
async function until(check, ms = 3000) { for (const end = Date.now() + ms; Date.now() < end;) { if (await check()) return true; await sleep(20); } return Boolean(await check()); }

// Two accounts of the network: alice (5), with the three kinds of keys, and bob (6), with one key that does all.
const ed = () => { const { privateKey, publicKey } = generateKeyPairSync('ed25519'); return { privateKey, publicKey: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex') }; };
const KEYS = { signin: ed(), spend: ed(), sheet: ed(), bob: ed() };
const device = (k, role) => ({ public_key: k.publicKey, can_manage: role === 'recover', can_spend: role === 'spend' });
const ALICE = { id: '5', name: 'alice', balance: '1000000', nonce: '3', auth_epoch: '2', recovery_policy: null, devices: [device(KEYS.signin, 'signin'), device(KEYS.spend, 'spend'), device(KEYS.sheet, 'recover')].sort((x, y) => (x.public_key < y.public_key ? -1 : 1)) };
const BOB = { id: '6', name: 'bob', balance: '1000000', nonce: '1', auth_epoch: '1', recovery_policy: null, devices: [{ public_key: KEYS.bob.publicKey, can_manage: true, can_spend: true }] };
const ROW = { account: '5', version: '1', policy: { threshold: '1', daily_limit_micros: '1000', delay_seconds: '60', freeze_seconds: '60' }, allowance_micros: '0', allowance_elapsed_micros: '0', frozen_until_elapsed_micros: '0', freezes: '0', pending_limit: null, pending_payments: [], next_id: '1', pending_root: null };
const chainState = () => async (selection) => ({ verified: true, state: { network_id: NETWORK, height: '10', time_micros: '1000000000', genesis: { genesis_time_micros: '0' }, config: {}, accounts: [ALICE, BOB], recovery_cases: [], ...(selection.include_security ? { security: [ROW] } : {}) } });

/// One request, with every header as given.
function call(service, method, route, { headers = {}, body, json, port } = {}) {
  const target = new URL(service.url);
  const payload = json !== undefined ? Buffer.from(JSON.stringify(json)) : body !== undefined ? Buffer.from(body) : null;
  return new Promise((resolve, reject) => {
    const request = http.request({ host: target.hostname, port: port ?? target.port, method, path: route, headers: { ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(payload ? { 'Content-Length': payload.length } : {}), ...headers } }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => { const raw = new Uint8Array(Buffer.concat(chunks)); let parsed = null; try { parsed = JSON.parse(Buffer.from(raw).toString('utf8')); } catch { /* not JSON */ } resolve({ status: response.statusCode, headers: response.headers, bytes: raw, body: parsed }); });
      response.on('error', reject);
    });
    request.on('error', reject);
    request.end(payload ?? undefined);
  });
}
/// A service over a store in memory. `options.wrapObjects` and `options.wrapStore` put something between the parts.
async function lab(run, options = {}) {
  const memory = createMemoryStore(), objects = options.wrapObjects ? options.wrapObjects(memory) : memory, logs = [], ctx = { memory, objects, logs };
  const now = () => 1_800_000_000_000;
  const inner = createContentStore({ objects, limits: LIMIT, profile: SMALL, now, ...options.store });
  const store = options.wrapStore ? options.wrapStore(inner, ctx) : inner;
  const service = await createIpfsService({ store, networkId: NETWORK, verifiedState: chainState(), origins: [APP], publicOrigin: PUBLIC, port: 0, collectMs: 0, now, log: (level, message, fields) => logs.push({ level, message, ...fields }), ...options.service });
  Object.assign(ctx, { store, service, port: Number(new URL(service.url).port) });
  try { await run(ctx); } finally { await service.close(); }
}
/// What a page of the listed site does for an account: a challenge, the wallet's signature, a session.
async function signIn(service, { account = ALICE, key = KEYS.signin, must = true } = {}) {
  const challenge = (await call(service, 'POST', '/v1/challenge', { headers: { Origin: APP } })).body;
  const message = SDK.loginMessage(challenge, { account, publicKey: key.publicKey });
  const proof = { message, signature: sign(null, SDK.loginBytes(message), key.privateKey).toString('hex') };
  const answer = await call(service, 'POST', '/v1/session', { headers: { Origin: APP }, json: { proof } });
  if (must) assert.equal(answer.status, 201, `sign-in of ${account.name}: ${JSON.stringify(answer.body)}`);
  return { answer, token: answer.body?.session, auth: { Origin: APP, Authorization: `Bearer ${answer.body?.session}` } };
}
const put = (service, auth, content, cid) => call(service, 'PUT', `/v1/files/${cid}`, { headers: auth, body: content });
/// A raw connection that sends one request and reads nothing until told to.
async function rawRequest(port, text) {
  const socket = net.connect(port, '127.0.0.1');
  socket.on('error', () => {});
  await once(socket, 'connect');
  socket.pause();
  socket.write(text);
  return socket;
}

// ---------------------------------------------------------------------------------------------------------------
// 1. A root that an account sent AS A BLOCK is put together and served as a file.
//
// ipfs-service.mjs:231 reads the layout of any dag-pb CID whose block is in the store, with
// `maxBytes: Number.MAX_SAFE_INTEGER`, and the blocks are kept by hash (ipfs-store.mjs:39), so the bytes of a root
// that somebody wrote by hand and sent as an ordinary one-block file (raw codec) ARE the root of the dag-pb CID
// over the same hash. Nothing checks that anybody holds that file, that it is within `file_bytes`, that it has at
// most `max_links` links, or that its pieces are distinct. Here an account that is charged for 1.2 MiB gets the
// service to announce, and send, a file of 4 GiB (and a content archive of 4 GiB, which the service builds one
// freshly allocated megabyte at a time). The same way, a root whose sizes are wrong makes the service log "a block
// in the store does not have the hash in its name" and count a damaged block (:238), the alarm of a bucket that
// was tampered with; and the bytes of a file can be shown again under a new name by sending 50 bytes of root.
// Measured in this review with a script that is not part of the tests: ONE request for the archive of such a root
// of 400 links, from a caller that reads nothing (review 3), made the process hold 398 MiB more (arrayBuffers), for
// an account charged 1 MiB. A root of one block has room for about 20,000 links.
test('review 1: the gateway serves no file above the limit of one file (a hand-written root sent as a block names 4 GiB)', () => lab(async ({ service }) => {
  const { auth } = await signIn(service);
  const info = (await call(service, 'GET', '/v1/info')).body;
  assert.equal(info.limits.file_bytes, 16 * 2 ** 20); assert.equal(info.profile.max_links, 1024);
  // One piece of 1 MiB, sent as the one-block file it is.
  const piece = new Uint8Array(PROFILE.chunkBytes); piece[0] = 7;
  const pieceCid = await rawCid(piece);
  assert.equal((await put(service, auth, piece, pieceCid)).status, 201);
  // A root that lists that one piece 4096 times: 200 KiB, sent as a one-block file too.
  const digest = parseCid(pieceCid).digest;
  const root = encodeFileRoot(Array.from({ length: 4096 }, () => ({ digest, size: piece.length })));
  const rootAsBlock = await rawCid(root);
  // (A corrected service may refuse such a block at the door: then there is nothing left to show.)
  if ((await put(service, auth, root, rootAsBlock)).status !== 201) return;
  const held = (await call(service, 'GET', '/v1/session', { headers: auth })).body.holds;
  assert.deepEqual(held, { bytes: piece.length + root.length, files: 2 });
  // The same hash under the other codec: the address of a "file" nobody sent and nobody holds.
  const asFile = cidOf(DAG_PB, parseCid(rootAsBlock).digest);
  assert.equal((await call(service, 'GET', `/v1/files/${asFile}`)).status, 404, 'nobody holds that file');
  const file = await call(service, 'HEAD', `/ipfs/${asFile}`);
  assert.ok(!(file.status === 200 && Number(file.headers['content-length']) > info.limits.file_bytes),
    `HEAD /ipfs/${asFile} answered ${file.status} with Content-Length ${file.headers['content-length']}: a file of ${4096 * piece.length} bytes and 4096 links, where one file is at most ${info.limits.file_bytes} bytes and a root has at most ${info.profile.max_links} links; the account is charged ${held.bytes} bytes`);
  const archive = await call(service, 'HEAD', `/ipfs/${asFile}?format=car`);
  assert.ok(!(archive.status === 200 && Number(archive.headers['content-length']) > 2 * info.limits.file_bytes), `the archive is announced with ${archive.headers['content-length']} bytes`);
}, { store: { limits: LIMITS, profile: PROFILE } }));

// ---------------------------------------------------------------------------------------------------------------
// 2. A removal is kept by the CID's text; the blocks are kept by the hash.
//
// `store.removed(cid.text)` (ipfs-service.mjs:207, ipfs-store.mjs:116) knows one spelling. The same 32 bytes of hash
// under the other codec are another text, and name the same block (ipfs-store.mjs:39). So the bytes of a removed
// one-block file are taken again as soon as they arrive as a piece of a longer file, and are then served, alone
// and whole, at /ipfs/<the same hash, dag-pb codec>?format=raw. The README says of a removed file: "served to
// nobody, taken from nobody again".
test('review 2: the bytes of a removed file are not served again under the same hash with the other codec', () => lab(async ({ service }) => {
  const { auth } = await signIn(service);
  const reported = pattern(700, 3), reportedCid = await rawCid(reported);
  assert.equal((await put(service, auth, reported, reportedCid)).status, 201);
  // (Since the fix of review 8 the operator's routes take the service's own token.)
  assert.equal((await call(service, 'POST', '/v1/admin/remove', { headers: { Authorization: `Bearer ${service.adminToken}` }, json: { cid: reportedCid, reason: 'reported' } })).status, 200);
  assert.equal((await call(service, 'GET', `/ipfs/${reportedCid}`)).status, 410);
  assert.equal((await put(service, auth, reported, reportedCid)).status, 451, 'the removed file is not taken again under its name');
  // The same bytes as the second piece of a longer file: taken.
  const carrier = joined(pattern(1000, 9), reported), carrierCid = (await importFile(carrier, SMALL)).cid;
  // (A corrected service may refuse a file that carries removed bytes: then there is nothing left to show.)
  if ((await put(service, auth, carrier, carrierCid)).status !== 201) return;
  const twin = cidOf(DAG_PB, parseCid(reportedCid).digest);
  const again = await call(service, 'GET', `/ipfs/${twin}?format=raw`);
  assert.ok(!(again.status === 200 && Buffer.compare(Buffer.from(again.bytes), Buffer.from(reported)) === 0),
    `GET /ipfs/${twin}?format=raw answered 200 with exactly the ${reported.length} bytes of the file the operator removed (${reportedCid})`);
}));

// ---------------------------------------------------------------------------------------------------------------
// 3. The gateway writes a whole file into the answer without looking at the connection.
//
// ipfs-service.mjs:275-281 (the file) and :256-258 (the archive) call `response.write` for every piece in a loop
// and never wait for 'drain' nor look at whether the caller is still there. For a caller that reads slowly or not
// at all, every piece is read from the store, hashed and queued in memory: one request (a fifth of a token) holds a
// whole file in memory, `file_bytes` at a time, for as long as the connection stays open (nothing ends a connection
// whose answer is not being read). A caller that hung up is still served to the end.
const WIDE = Object.freeze({ name: 'wide', chunkBytes: 262144, maxLinks: 1024 });
const WIDE_LIMIT = Object.freeze({ maxFileBytes: 64 * 2 ** 20, accountBytes: 128 * 2 ** 20, accountFiles: 10, totalBytes: 2 ** 30 });
/// Counts the blocks the service reads from its store, and can make each read take a while.
const countingStore = (delayMs = 0) => (store, ctx) => { ctx.reads = 0; return { ...store, block: async (cid) => { ctx.reads += 1; if (delayMs) await sleep(delayMs); return store.block(cid); } }; };

test('review 3a: a caller that does not read does not make the service read a whole file into memory', () => lab(async (ctx) => {
  // 32 MiB in 128 pieces (all the same block here, so that the test itself stays small).
  const file = await ctx.store.addFile('5', new Uint8Array(32 * 2 ** 20));
  assert.equal(file.pieces, 128);
  ctx.reads = 0;
  const socket = await rawRequest(ctx.port, `GET /ipfs/${file.cid} HTTP/1.1\r\nHost: 127.0.0.1:${ctx.port}\r\n\r\n`);
  try {
    // The caller reads nothing. Wait until the service stops reading blocks.
    let last = -1;
    await until(async () => { const before = ctx.reads; await sleep(300); last = ctx.reads; return before === last && last > 0; }, 8000);
    // 129 reads are the root and the 128 pieces.
    assert.ok(last < 129, `the caller took nothing, and the service read the root and all ${last - 1} pieces (32 MiB) from its store and queued them for it; a loop that waits for the connection stops after the few pieces the system's buffers take (4 of 128 on the machine of this review)`);
  } finally { socket.destroy(); }
}, { store: { limits: WIDE_LIMIT, profile: WIDE }, wrapStore: countingStore() }));

test('review 3b: a caller that hung up is not read for: the pieces of a file are not fetched and hashed for nobody', () => lab(async (ctx) => {
  const file = await ctx.store.addFile('5', new Uint8Array(32 * 2 ** 20));
  ctx.reads = 0;
  // Each block takes 10 ms to come from the store, as from a bucket. The caller hangs up at the first bytes.
  const socket = await rawRequest(ctx.port, `GET /ipfs/${file.cid} HTTP/1.1\r\nHost: 127.0.0.1:${ctx.port}\r\n\r\n`);
  socket.once('data', () => socket.destroy());
  socket.resume();
  await once(socket, 'close');
  const atHangUp = ctx.reads;
  await sleep(600);
  const later = ctx.reads;
  assert.ok(later <= atHangUp + 3, `the caller hung up after ${atHangUp} pieces were read; 0.6 s later the service had read ${later} and was still going (128 in the end)`);
}, { store: { limits: WIDE_LIMIT, profile: WIDE }, wrapStore: countingStore(10) }));

// ---------------------------------------------------------------------------------------------------------------
// 4. One address, three answers, kept "for ever" by any cache, with nothing that says the answer depends on Accept.
//
// ipfs-service.mjs:106-111 lets the Accept header choose the block or the archive at the plain address /ipfs/CID,
// and :210 sends `Cache-Control: public, max-age=29030400, immutable` with no `Vary`. A cache between the service
// and its visitors (the README invites one: "A content network may keep what /ipfs/ answers for as long as it
// likes"), or the browser's own, keeps the first answer under the address: whoever asks once with
// `Accept: application/vnd.ipld.raw` makes the picture at that address a download of a block for everyone after.
test('review 4: an answer that the Accept header chose says so (Vary: Accept), so that no cache hands it to who asks for the file', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', joined(Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a), pattern(2600)));
  for (const accept of ['application/vnd.ipld.raw', 'application/vnd.ipld.car']) {
    const answer = await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Accept: accept } });
    const varies = String(answer.headers.vary ?? '').toLowerCase().split(',').map((part) => part.trim()).includes('accept');
    const kept = /public|max-age=[1-9]/.test(answer.headers['cache-control'] ?? '') && !/no-store|private/.test(answer.headers['cache-control'] ?? '');
    assert.ok(varies || !kept, `GET /ipfs/CID with Accept: ${accept} is answered as ${answer.headers['content-type']} with Cache-Control "${answer.headers['cache-control']}" and Vary "${answer.headers.vary ?? ''}": a cache hands this to the next visitor who asks for the picture`);
  }
  // The picture itself must say it too: it is one of several answers of the address.
  const picture = await call(service, 'GET', `/ipfs/${file.cid}`);
  assert.equal(picture.headers['content-type'], 'image/png');
  assert.ok(/accept/i.test(String(picture.headers.vary ?? '')) || /no-store|private/.test(picture.headers['cache-control'] ?? ''), 'the file at the plain address does not say that its answer depends on Accept');
}));

// ---------------------------------------------------------------------------------------------------------------
// 5. "Range not satisfiable" is marked as content that never changes.
//
// ipfs-service.mjs:271 answers 416 with `...common`, which carries `Cache-Control: public, max-age=29030400,
// immutable` (:210). Every other refusal of the service is `no-store`. A cache that keeps answers by address may
// keep this refusal for 336 days.
test('review 5: a refusal of a range is not marked as content to keep for ever', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', pattern(2500));
  const answer = await call(service, 'GET', `/ipfs/${file.cid}`, { headers: { Range: 'bytes=999999-' } });
  assert.equal(answer.status, 416);
  assert.ok(!/immutable|max-age=[1-9]/.test(answer.headers['cache-control'] ?? ''), `the 416 carries Cache-Control "${answer.headers['cache-control']}"`);
}));

// ---------------------------------------------------------------------------------------------------------------
// 6. One account ends everybody's session.
//
// ipfs-service.mjs:336: past `maxSessions` the oldest session of ANYBODY is dropped, and nothing bounds how many one
// account opens. An account (they are free on a test network) that signs in again and again pushes every other
// account's session out of the table. With the defaults (20,000 sessions of 30 minutes; a sign-in with its
// challenge is 4 tokens, so 5 a second from one address) it takes three addresses to fill the table, and with N
// addresses a session of anybody else lasts 4000/N seconds. An IPv6 /64 counts as one address here.
test('review 6: an account that signs in again and again does not end the sessions of others', () => lab(async ({ service }) => {
  const alice = await signIn(service);
  assert.equal((await call(service, 'GET', '/v1/session', { headers: alice.auth })).status, 200);
  for (let i = 0; i < 20; i++) await signIn(service, { account: BOB, key: KEYS.bob, must: false });
  const after = await call(service, 'GET', '/v1/session', { headers: alice.auth });
  assert.equal(after.status, 200, `after 20 sign-ins of account 6, the session of account 5 answers ${after.status}: ${JSON.stringify(after.body)}`);
}, { service: { maxSessions: 20 } }));

// ---------------------------------------------------------------------------------------------------------------
// 7. One account keeps everybody from sending a file.
//
// ipfs-service.mjs:286: `maxUploads` (4) bodies are read at once, for the whole service, and :289 reads a body for as
// long as it comes (up to the 120 s of the request timeout, then the caller starts again). Four connections of one
// account that send their bodies slowly hold the four places: every other account, and the operator's own
// `admin.mjs add`, is answered 503 for as long as that account likes. It costs 20 tokens.
test('review 7: an account that sends four files slowly does not keep the others from sending theirs', () => lab(async ({ service, port }) => {
  const alice = await signIn(service), bob = await signIn(service, { account: BOB, key: KEYS.bob });
  const slow = [];
  try {
    for (let i = 0; i < 4; i++) {
      const body = pattern(4000, i), cid = (await importFile(body, SMALL)).cid;
      // The headers and the first 10 bytes; the rest never comes.
      const socket = await rawRequest(port, `PUT /v1/files/${cid} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: ${APP}\r\nAuthorization: ${bob.auth.Authorization}\r\nContent-Length: ${body.length}\r\n\r\n`);
      socket.write(body.subarray(0, 10));
      slow.push(socket);
    }
    // Until the four bodies are being read (a corrected service may not read four of one account: a moment, then).
    await until(async () => (await call(service, 'GET', '/v1/health')).body.uploading === 4, 1500);
    const mine = pattern(100, 50);
    const sent = await put(service, alice.auth, mine, await rawCid(mine));
    assert.equal(sent.status, 201, `account 5 sends 100 bytes while account 6 holds four connections open: ${sent.status} ${JSON.stringify(sent.body)}`);
  } finally { for (const socket of slow) socket.destroy(); }
}));

// ---------------------------------------------------------------------------------------------------------------
// 8. The operator's routes through a proxy that adds nothing.
//
// ipfs-service.mjs:149-153 takes a request for the operator's when it comes from 127.0.0.1, names the loopback host
// and carries none of four headers. That is exactly what a reverse proxy on the same machine sends when it is not
// told otherwise: nginx's `proxy_pass http://127.0.0.1:8960;` alone sets `Host: 127.0.0.1:8960` and adds no
// X-Forwarded-For. (The README's own nginx example sets both headers, and with those lines the routes are closed. But
// the README also says, without condition: "The service answers them to nobody else: not through a proxy".) With
// the two `proxy_set_header` lines forgotten, the site works as before and anyone on the internet removes any file,
// runs the clean-up and stores files as the operator, outside every account's limit.
test('review 8: a request that came through a proxy on this machine is not the operator\'s, whatever the proxy forgot to add', () => lab(async ({ service, store, port }) => {
  const file = await store.addFile('5', pattern(2500));
  // What `location / { proxy_pass http://127.0.0.1:PORT; }` does: the upstream's own name as Host, nothing added.
  const proxy = http.createServer((request, response) => {
    const { host, connection, ...passed } = request.headers;
    const upstream = http.request({ host: '127.0.0.1', port, method: request.method, path: request.url, headers: { ...passed, Host: `127.0.0.1:${port}`, Connection: 'close' } }, (answer) => { response.writeHead(answer.statusCode, answer.headers); answer.pipe(response); });
    upstream.on('error', () => response.destroy());
    request.pipe(upstream);
  });
  await new Promise((resolve) => { proxy.listen(0, '127.0.0.1', resolve); });
  try {
    const through = { port: proxy.address().port, headers: { Host: 'ipfs.example' } };
    assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, through)).status, 200, 'the public site works through this proxy');
    const removed = await call(service, 'POST', '/v1/admin/remove', { ...through, json: { cid: file.cid, reason: 'by a stranger' } });
    assert.ok(removed.status >= 400, `a visitor's POST /v1/admin/remove through the proxy answered ${removed.status} ${JSON.stringify(removed.body)}`);
    assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`, through)).status, 200, 'the file is still served');
  } finally { await new Promise((resolve) => { proxy.close(() => resolve()); proxy.closeAllConnections?.(); }); }
}));

// ---------------------------------------------------------------------------------------------------------------
// 9. A store that does not answer is reported as "this is a block, not a file".
//
// ipfs-service.mjs:231-235: every error of `fileLayout` that is neither BLOCK_MISSING nor BLOCK_DAMAGED becomes 422
// "This is a block, not a file this service can put together: ask for it with ?format=raw", with the first 120
// characters of the error in it. An error of the store (a time-out, a 503 of the bucket) is one of them: a file
// that IS a file is said, to pages and to IPFS nodes, not to be one, and the store's own words go to the visitor.
test('review 9: a store that fails is answered as a failure of the service (5xx), not as "this is not a file"', () => lab(async ({ service, store }) => {
  const file = await store.addFile('5', pattern(2500));
  assert.equal((await call(service, 'GET', `/ipfs/${file.cid}`)).status, 200);
  store.failing = true;
  const answer = await call(service, 'GET', `/ipfs/${file.cid}`);
  assert.ok(answer.status >= 500, `the store answered 503 SlowDown, and the gateway said ${answer.status}: ${JSON.stringify(answer.body)}`);
}, { wrapStore: (store) => { const wrapped = { ...store, failing: false, block: async (cid) => { if (wrapped.failing) throw new StoreError('The store refused (GET): status 503, SlowDown', { status: 503, code: 'SlowDown' }); return store.block(cid); } }; return wrapped; } }));
