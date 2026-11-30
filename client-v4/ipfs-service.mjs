// The content service: files named by their IPFS CID, kept in an object store, served to anyone, taken from accounts.
//
// IT HOLDS NO KEY OF ANY ACCOUNT AND SIGNS NOTHING ON THE CHAIN. It reads the chain to know who an account is.
//
// What it is for. The chain keeps a hash, never the content (spec/assets.md): a picture, a voice, a text live off the
// chain. This service is where they live, under a name anyone can check: the CID of a file is computed from its bytes
// (ipfs-unixfs.mjs), the 32 bytes of hash inside the CID are what the chain holds (ipfs-cid.mjs), and a page that
// fetches a file cuts it again and compares. So nobody has to believe this service: it can lose a file or refuse to
// serve one, but it cannot pass off other bytes under a name.
//
// To anyone, with no account (`/ipfs/` as an IPFS gateway answers it):
//   GET /ipfs/CID                 the file. A picture, a sound, text or JSON as itself; anything else as a download.
//   GET /ipfs/CID?format=raw      one block as it is kept (application/vnd.ipld.raw)
//   GET /ipfs/CID?format=car      the file as a content archive, every block with its name (application/vnd.ipld.car),
//                                 which any IPFS node imports; `dag-scope=block` gives the first block only
//   GET /v1/info                  the network, the limits, how files are cut, which sites may sign in
//   GET /v1/files/CID             who holds a file
//   GET /v1/accounts/ID/files     the files an account holds
//
// To an account that signed in (the wallet signs a challenge for the page's own origin, as for any website: the
// login proof of server-auth.mjs, checked against a VERIFIED state of the chain):
//   POST /v1/challenge            a challenge
//   POST /v1/session              { proof } -> a session, sent back as "Authorization: Bearer ..."
//   PUT /v1/files/CID             the bytes of a file. They must be the file that CID names, or they are refused.
//   DELETE /v1/files/CID          the account lets go of the file
//   GET, DELETE /v1/session       the session, with what the account holds; the end of the session
//
// Only pages of the origins the operator lists may sign accounts in (`origins`). A session is kept in memory: a
// restart ends every session, and the accounts sign in again.
//
// WHAT A VISITOR CAN BE SERVED. Whatever an account sent, under an address of this service. So: a file is served as
// a picture, sound, text or JSON only when its own bytes say it is one (ipfs-media.mjs), and as a download otherwise;
// every answer forbids the browser to guess a kind or to run anything in it (nosniff, a sandboxing content security
// policy); and the service sets no cookie, so nothing of a visitor is within reach of a file.
//
// A FILE IS WHAT THIS SERVICE CUT. It puts together only a root that it made itself: a block is kept under the CID
// it was made with and read under no other, so bytes that somebody sent as a file of one block are never read as the
// root of a file, and a root is read only when it is cut as this service cuts.
//
// For the operator, to whoever is on this machine AND holds the service's own token (`adminToken`, which the process
// writes to a file of its own user): a request from the loopback address is not enough, because a reverse proxy on
// the same machine comes from there too.
//   POST /v1/admin/remove { cid, reason }   remove a file: served to nobody, taken from nobody again, blocks deleted
//   POST /v1/admin/allow { cid }            take a removal back
//   POST /v1/admin/collect                  delete the blocks no held file needs (also done every hour)
//   PUT /v1/admin/files                     take a file as the operator's own
import http from 'node:http';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { verifyLogin } from './server-auth.mjs';
import { createRateLimiter, clientKey, normalIp } from './api.mjs';
import { parseCid, matches, contentHashOf, RAW } from './ipfs-cid.mjs';
import { fileLayout, readPart } from './ipfs-unixfs.mjs';
import { carHeader, carBlock } from './ipfs-car.mjs';
import { mediaTypeOf, OCTET_STREAM, SHOWN } from './ipfs-media.mjs';
import { Refusal, HOLDER } from './ipfs-store.mjs';

export const CHALLENGE_MS = 180000, SESSION_MS = 30 * 60000, MAX_USED_NONCES = 20000, MAX_SESSIONS = 20000, MAX_JSON_BYTES = 8 * 1024;
/// One account has at most this many sessions: a ninth sign-in ends its own oldest one, nobody else's.
export const MAX_SESSIONS_PER_ACCOUNT = 8;
const LOOPBACK = new Set(['127.0.0.1', '0:0:0:0:0:0:0:1']);
/// The content under a CID never changes: the value the gateway specification of IPFS gives for it (336 days).
const FOREVER = 'public, max-age=29030400, immutable';
/// The CID of nothing, with the hash written out in the name itself. IPFS nodes ask a gateway for it to learn that it
/// is one (the "probe" of the trustless gateway specification): the answer is 200 and empty.
const PROBE = 'bafkqaaa';
/// A content archive whose root is the probe and which holds no block: its header alone.
const PROBE_CAR = Uint8Array.from(Buffer.from('19a265726f6f747381d82a4500015500006776657273696f6e01', 'hex'));
/// On every answer: nothing guesses a kind, nothing is run or framed, and no referrer leaves with a link.
const SAFE = Object.freeze({ 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox; frame-ancestors 'none'", 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Resource-Policy': 'cross-origin' });
/// What a page of another origin may read of an answer.
const EXPOSED = 'Content-Length, Content-Range, Accept-Ranges, Etag, X-Ipfs-Path, X-Ipfs-Roots, Retry-After';
/// What one request for a file costs of the caller's rate, for each piece beyond the first that is read for it.
const PIECE_COST = 0.2;

/// The challenges of the sign-ins of one origin. Nothing is kept for a challenge that was given out: its nonce is 16
/// random bytes and a tag of 16, an HMAC under a key made at start over the random bytes, the two times, the origin
/// and the network. What is kept is the nonces that were used, until they expire, so that a challenge serves once;
/// past `maxUsed` the one used longest ago is forgotten and no challenge given out at or before it is taken.
export function createChallenges({ origin, networkId, ttlMs = CHALLENGE_MS, maxUsed = MAX_USED_NONCES, now = Date.now, key = randomBytes(32) }) {
  const used = new Map();
  let floor = -Infinity;
  const tagOf = (random, issuedAt, expiresAt) => createHmac('sha256', key).update(JSON.stringify(['time-content-challenge-1', origin, networkId, random, issuedAt, expiresAt])).digest().subarray(0, 16);
  const refuse = () => { throw new Refusal(403, 'This challenge expired or was used already: ask for a new one'); };
  return {
    issue() {
      const random = randomBytes(16).toString('hex'), issuedAt = now(), expiresAt = issuedAt + ttlMs;
      return { purpose: 'login', origin, networkId, nonce: random + tagOf(random, issuedAt, expiresAt).toString('hex'), issuedAt, expiresAt };
    },
    /// The challenge a proof's message names, if this service made it, it has not expired and was not used; marked
    /// used before anything else of the proof is checked.
    take(message) {
      const nonce = message?.nonce, issuedAt = message?.issuedAt, expiresAt = message?.expiresAt;
      if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce) || !Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt)) refuse();
      if (!timingSafeEqual(Buffer.from(nonce.slice(32), 'hex'), tagOf(nonce.slice(0, 32), issuedAt, expiresAt))) refuse();
      const at = now();
      if (expiresAt - issuedAt !== ttlMs || expiresAt <= at || issuedAt <= floor || used.has(nonce)) refuse();
      for (const [n, entry] of used) { if (entry.expiresAt > at) break; used.delete(n); }
      while (used.size >= maxUsed) { const [oldest, entry] = used.entries().next().value; used.delete(oldest); if (entry.issuedAt > floor) floor = entry.issuedAt; }
      used.set(nonce, { issuedAt, expiresAt });
      return { purpose: 'login', origin, networkId, nonce, issuedAt, expiresAt };
    },
  };
}

/// One range of a Range header against a file of `size` bytes: [first, last], null for a header this service does
/// not follow (the whole file is sent then), or 'none' when the range lies outside the file.
export function rangeOf(header, size) {
  const found = /^bytes=(\d{0,15})-(\d{0,15})$/.exec(String(header ?? '').trim());
  if (!found || (found[1] === '' && found[2] === '')) return null;
  if (found[1] === '') { const suffix = Number(found[2]); return suffix === 0 || size === 0 ? 'none' : [Math.max(0, size - suffix), size - 1]; }
  const first = Number(found[1]), last = found[2] === '' ? size - 1 : Math.min(Number(found[2]), size - 1);
  return first >= size || last < first ? 'none' : [first, last];
}

/// What an Accept header asks of the gateway: 'raw', 'car' or null.
function formatOf(url, accept) {
  const asked = url.searchParams.get('format');
  if (asked !== null) { if (asked === 'raw' || asked === 'car') return asked; throw new Refusal(400, 'format is raw or car'); }
  const kinds = String(accept ?? '').split(',').map((part) => part.split(';')[0].trim().toLowerCase());
  return kinds.includes('application/vnd.ipld.raw') ? 'raw' : kinds.includes('application/vnd.ipld.car') ? 'car' : null;
}
/// A file name for Content-Disposition, from what a visitor asked: letters, digits and a few marks, 100 at most.
const fileName = (text, fallback) => { const clean = String(text ?? '').replace(/[^A-Za-z0-9._ -]/g, '').trim().slice(0, 100); return clean || fallback; };
/// How many bytes the varint of `value` takes.
function varintLength(value) { let length = 1; for (let rest = value; rest >= 128; rest = Math.floor(rest / 128)) length += 1; return length; }
/// Writes to an answer and waits while the caller does not take it. False when the caller is gone: nothing more is
/// read or written for it.
async function send(response, bytes) {
  if (response.destroyed || response.writableEnded) return false;
  if (response.write(bytes)) return true;
  await new Promise((resolve) => { const done = () => { response.off('drain', done); response.off('close', done); resolve(); }; response.once('drain', done); response.once('close', done); });
  return !response.destroyed;
}

/// Starts the service.
/// - `store`: the content store (ipfs-store.mjs, createContentStore);
/// - `networkId`, `verifiedState`: the network and a reader of its VERIFIED state, for the sign-ins;
/// - `origins`: the origins whose pages may sign accounts in;
/// - `publicOrigin`: this service's own public address; `hosts`: more Host values it answers under;
/// - `host`, `port`, `trustedProxies`, `rateLimit` { perSecond, burst };
/// - `adminToken`: 64 hexadecimal characters that open the operator's routes; made at random when not given (the
///   service that was started has it as `adminToken`);
/// - `sessionMs`, `maxUploads` (files read at once, one of an account at a time: each is held in memory),
///   `collectMs` (the clean-up's period; 0 for none), `log`, `now`.
export async function createIpfsService({
  store, networkId, verifiedState, origins = [], publicOrigin, hosts = [], host = '127.0.0.1', port = 8970, trustedProxies = [], rateLimit = {}, adminToken = randomBytes(32).toString('hex'),
  sessionMs = SESSION_MS, maxSessions = MAX_SESSIONS, maxUploads = 8, collectMs = 3600000, log = () => {}, now = Date.now,
}) {
  if (!/^[0-9a-f]{64}$/.test(networkId ?? '') || typeof verifiedState !== 'function') throw new Error('The service needs the network id and a reader of the verified state');
  if (typeof publicOrigin !== 'string' || new URL(publicOrigin).origin !== publicOrigin) throw new Error('publicOrigin is this service\'s public origin');
  if (!Array.isArray(origins) || !origins.every((origin) => typeof origin === 'string' && new URL(origin).origin === origin)) throw new Error('origins lists the origins whose pages may sign accounts in');
  if (typeof adminToken !== 'string' || !/^[0-9a-f]{64}$/.test(adminToken)) throw new Error('adminToken is 64 hexadecimal characters');
  const ownHosts = new Set([new URL(publicOrigin).host, ...hosts].map((name) => name.toLowerCase()));
  const proxies = new Set(trustedProxies.map(normalIp).filter(Boolean));
  const limiter = createRateLimiter({ perSecond: 20, burst: 200, ...rateLimit, now });
  const challenges = new Map(origins.map((origin) => [origin, createChallenges({ origin, networkId, now })]));
  const sessions = new Map(); // token -> { account, name, origin, expiresAt }
  const sending = new Map(); // account -> how many files of it are being read
  const stats = { files_served: 0, blocks_served: 0, archives_served: 0, files_taken: 0, bytes_taken: 0, files_let_go: 0, sign_ins: 0, blocks_damaged: 0, collected: 0 };
  const largest = store.profile.chunkBytes * store.profile.maxLinks;
  let uploading = 0, proving = 0, stopped = false, collector = null;
  await store.load();

  // ---- who asks
  function clientOf(request) {
    const peer = normalIp(request.socket.remoteAddress);
    if (peer === null || !proxies.has(peer)) return clientKey(peer);
    const entries = String(request.headers['x-forwarded-for'] || '').split(',');
    for (let i = entries.length - 1; i >= 0; i--) { const ip = normalIp(entries[i]); if (ip === null) break; if (!proxies.has(ip)) return clientKey(ip); }
    return clientKey(peer);
  }
  /// A request made straight to the service on this machine: from the loopback address, under the loopback host name,
  /// with none of the headers a proxy adds, and not from a page (a page names its origin). This alone opens the
  /// counts of the health answer. It does not open the operator's routes: a proxy on this machine that adds nothing
  /// looks the same.
  function fromThisMachine(request) {
    const bound = server.address()?.port, asked = String(request.headers.host || '').toLowerCase();
    return LOOPBACK.has(normalIp(request.socket.remoteAddress)) && [`127.0.0.1:${bound}`, `localhost:${bound}`].includes(asked)
      && !['x-forwarded-for', 'forwarded', 'x-real-ip', 'origin'].some((name) => request.headers[name] !== undefined);
  }
  /// The operator: on this machine, with the service's own token.
  function fromOperator(request) {
    const given = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.authorization ?? '');
    return fromThisMachine(request) && given !== null && timingSafeEqual(Buffer.from(given[1]), Buffer.from(adminToken));
  }
  /// The body of a request, at most `limit` bytes. A body that says its length is read into bytes of that length;
  /// one that does not is collected as it comes.
  async function readBody(request, limit) {
    const declared = request.headers['content-length'];
    if (declared !== undefined && (!/^\d{1,15}$/.test(declared) || Number(declared) > limit)) throw new Refusal(413, `The body is at most ${limit} bytes`);
    if (declared !== undefined) {
      const out = new Uint8Array(Number(declared)); let at = 0;
      for await (const chunk of request) { if (at + chunk.length > out.length) throw new Refusal(400, 'The body is longer than it said'); out.set(chunk, at); at += chunk.length; }
      if (at !== out.length) throw new Refusal(400, 'The body is shorter than it said');
      return out;
    }
    const chunks = []; let size = 0;
    for await (const chunk of request) { size += chunk.length; if (size > limit) throw new Refusal(413, `The body is at most ${limit} bytes`); chunks.push(chunk); }
    const whole = Buffer.concat(chunks);
    return new Uint8Array(whole.buffer, whole.byteOffset, whole.byteLength);
  }
  async function readJson(request) {
    if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] || '')) throw new Refusal(415, 'Send JSON');
    try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await readBody(request, MAX_JSON_BYTES))); } catch (error) { if (error instanceof Refusal) throw error; throw new Refusal(400, 'The body is not JSON'); }
  }
  const only = (body, keys) => { if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).sort().join(',') !== [...keys].sort().join(',')) throw new Refusal(400, `The body is {${keys.join(', ')}}`); };
  const cidOr400 = (text) => { try { return parseCid(text); } catch (error) { throw new Refusal(400, error.message); } };

  // ---- sessions
  function prune() { const at = now(); for (const [token, session] of sessions) { if (session.expiresAt > at) break; sessions.delete(token); } }
  /// The origin a sign-in is for: the page's own, which a browser names; a program that is no browser says it in the
  /// body. Either way it must be one the operator listed.
  function signInOrigin(request, body) {
    const origin = request.headers.origin ?? body?.origin;
    if (typeof origin !== 'string' || !challenges.has(origin)) throw new Refusal(403, 'Pages of this origin do not sign accounts in here');
    return origin;
  }
  function sessionOf(request) {
    const found = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.authorization ?? '');
    prune();
    const session = found ? sessions.get(found[1]) : undefined;
    if (!session) throw new Refusal(401, 'Sign in first: this needs a session');
    // A session belongs to the pages of the origin that signed in.
    if (request.headers.origin !== undefined && request.headers.origin !== session.origin) throw new Refusal(403, 'This session belongs to another site');
    return { token: found[1], ...session };
  }
  const answerOf = async (session) => ({ account: session.account, name: session.name, expires_at: new Date(session.expiresAt).toISOString(), holds: await store.usageOf(session.account), limits: limitsOf() });
  const limitsOf = () => ({ file_bytes: store.limits.maxFileBytes, account_bytes: store.limits.accountBytes, account_files: store.limits.accountFiles });
  const addressOf = (cid) => `${publicOrigin}/ipfs/${cid}`;

  // ---- the gateway
  /// A block as the store has it. A store that does not answer is said to be that: not "no such block", and not in
  /// the store's own words.
  const getBlock = async (cid) => { try { return await store.block(cid); } catch { throw Object.assign(new Error('the store does not answer'), { code: 'STORE_FAILED' }); } };
  const storeFailed = () => new Refusal(503, 'The store of this service does not answer just now: try again in a moment', { wait: 5 });
  const damaged = (cid) => { stats.blocks_damaged += 1; log('error', 'a block in the store does not have the hash in its name', { cid }); return new Refusal(502, 'The store holds other bytes under this name; they are not served'); };
  /// A block of the store, checked against its name; a block that is not what its name says is not served, and said.
  async function checked(cid) {
    let bytes; try { bytes = await getBlock(cid); } catch { throw storeFailed(); }
    if (bytes === null) return null;
    if (!(await matches(cid, bytes))) throw damaged(cid.text);
    return bytes;
  }
  async function gateway(request, response, url, charge) {
    const found = /^\/ipfs\/([^/]+)(\/.*)?$/.exec(url.pathname);
    if (!found) throw new Refusal(404, 'An address of a file is /ipfs/CID');
    // A page that asks for a file as its service worker would run it with the rights of this address: never.
    if (request.headers['service-worker'] !== undefined) throw new Refusal(400, 'No file of this service is a service worker');
    const format = formatOf(url, request.headers.accept), head = request.method === 'HEAD';
    const probe = found[1] === PROBE, cid = probe ? { text: PROBE } : cidOr400(found[1]);
    if (found[2] !== undefined && found[2] !== '/') throw new Refusal(404, 'This service keeps single files: there is nothing under a CID');
    if (store.removed(cid.text)) throw new Refusal(410, 'The operator of this service removed this file');
    // Said when the Accept header chose the form: the address that gives the same answer by itself.
    const located = format !== null && url.searchParams.get('format') === null ? { 'Content-Location': `/ipfs/${cid.text}?format=${format}` } : {};
    const open = { ...SAFE, 'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': EXPOSED };
    // `Vary: Accept`: the same address gives the file, a block or an archive by what the Accept header asks, and a
    // cache that kept one of them for ever must not hand it to whoever asks for another.
    const common = { ...open, 'Cache-Control': FOREVER, Vary: 'Accept', 'X-Ipfs-Path': `/ipfs/${cid.text}`, 'X-Ipfs-Roots': cid.text, ...located };
    const unchanged = (etag) => { if (String(request.headers['if-none-match'] ?? '').split(',').map((part) => part.trim()).includes(etag)) { response.writeHead(304, { ...common, Etag: etag }); response.end(); return true; } return false; };
    const asked = url.searchParams.get('filename');
    if (probe) {
      const body = format === 'car' ? PROBE_CAR : new Uint8Array(0);
      response.writeHead(200, { ...common, Etag: `"${PROBE}.${format ?? 'file'}"`, 'Content-Type': format === 'car' ? 'application/vnd.ipld.car; version=1; order=dfs; dups=n' : format === 'raw' ? 'application/vnd.ipld.raw' : OCTET_STREAM, 'Content-Length': body.length, 'Content-Disposition': `attachment; filename="${PROBE}.${format === 'car' ? 'car' : 'bin'}"` });
      response.end(head ? undefined : body);
      return;
    }

    if (format === 'raw') {
      const etag = `"${cid.text}.raw"`;
      if (unchanged(etag)) return;
      const bytes = await checked(cid);
      if (bytes === null) throw new Refusal(404, 'This service does not hold that block');
      response.writeHead(200, { ...common, Etag: etag, 'Content-Type': 'application/vnd.ipld.raw', 'Content-Length': bytes.length, 'Content-Disposition': `attachment; filename="${fileName(asked, `${cid.text}.bin`)}"` });
      response.end(head ? undefined : bytes); stats.blocks_served += 1;
      return;
    }
    // Both other answers begin with the first block: the file itself, or the root that lists its pieces. A root is
    // read only when it is cut as this service cuts files.
    let layout;
    try { layout = await fileLayout(cid, getBlock, { maxBytes: largest, profile: store.profile }); } catch (error) {
      if (error.code === 'STORE_FAILED') throw storeFailed();
      if (error.code === 'BLOCK_MISSING') throw new Refusal(404, 'This service does not hold that file');
      if (error.code === 'BLOCK_DAMAGED') throw damaged(error.cid);
      throw new Refusal(422, 'This is a block, not a file this service can put together: ask for it with ?format=raw');
    }
    // A file one of whose pieces the operator removed is served to nobody either.
    if (layout.parts.some((part) => store.removed(part.cid))) throw new Refusal(410, 'The operator of this service removed a piece of this file');
    /// A piece of the file. Before the answer has begun, a piece that cannot be had is said; after, the answer is cut.
    const piece = async (index) => {
      try { return await readPart(layout, index, getBlock); } catch (error) {
        if (error.code === 'STORE_FAILED') throw storeFailed();
        if (error.code === 'BLOCK_DAMAGED') throw damaged(error.cid);
        if (error.code === 'BLOCK_MISSING') { log('error', 'a piece of a file is not in the store', { cid: error.cid, file: cid.text }); throw new Refusal(502, 'A piece of this file is missing from the store'); }
        throw error;
      }
    };

    if (format === 'car') {
      const scope = url.searchParams.get('dag-scope') ?? 'all';
      if (!['block', 'entity', 'all'].includes(scope)) throw new Refusal(400, 'dag-scope is block, entity or all');
      if (url.searchParams.has('entity-bytes')) throw new Refusal(400, 'This service sends whole files: entity-bytes is not followed');
      const whole = scope !== 'block' && layout.root !== null;
      const etag = `W/"${cid.text}.car.${whole || layout.root === null ? 'all' : 'block'}"`;
      if (unchanged(etag)) return;
      if (whole && !head) charge(PIECE_COST * layout.parts.length);
      const first = layout.root ?? layout.first, start = [carHeader(cid), carBlock(cid, first)];
      // The length is known before a piece is read: each piece adds its name, its size and the length of both.
      let length = start[0].length + start[1].length;
      if (whole) for (const part of layout.parts) length += varintLength(36 + part.size) + 36 + part.size;
      response.writeHead(200, { ...common, Etag: etag, 'Content-Type': 'application/vnd.ipld.car; version=1; order=dfs; dups=n', 'Content-Length': length, 'Accept-Ranges': 'none', 'Content-Disposition': `attachment; filename="${fileName(asked, `${cid.text}.car`)}"` });
      if (head) { response.end(); return; }
      if (!(await send(response, start[0])) || !(await send(response, start[1]))) return;
      // One piece at a time, and the next only once the caller has taken this one.
      if (whole) for (let i = 0; i < layout.parts.length; i++) { if (response.destroyed) return; if (!(await send(response, carBlock(layout.parts[i].cid, await piece(i))))) return; }
      response.end(); stats.archives_served += 1;
      return;
    }

    // The file itself. Its kind is read from how it begins.
    const etag = `"${cid.text}"`;
    if (unchanged(etag)) return;
    const range = request.headers.range === undefined ? null : rangeOf(request.headers.range, layout.size);
    // A refusal is never kept by a cache: it says nothing of the file that holds for ever.
    if (range === 'none') { response.writeHead(416, { ...open, 'Cache-Control': 'no-store', 'Content-Range': `bytes */${layout.size}`, 'Content-Length': 0 }); response.end(); return; }
    const [first, last] = range ?? [0, layout.size - 1];
    const wanted = layout.parts.map((part, index) => ({ part, index })).filter(({ part }) => part.offset + part.size - 1 >= first && part.offset <= last);
    if (!head && wanted.length > 1) charge(PIECE_COST * (wanted.length - 1));
    const firstPiece = layout.size === 0 ? new Uint8Array(0) : await piece(0);
    const type = mediaTypeOf(layout.root === null ? firstPiece : firstPiece.subarray(0, 64), { whole: layout.root === null });
    const shown = SHOWN.includes(type) && url.searchParams.get('download') !== 'true';
    const disposition = `${shown ? 'inline' : 'attachment'}${asked !== null || !shown ? `; filename="${fileName(asked, cid.text)}"` : ''}`;
    const headers = { ...common, Etag: etag, 'Content-Type': type, 'Content-Disposition': disposition, 'Accept-Ranges': 'bytes' };
    response.writeHead(range ? 206 : 200, { ...headers, 'Content-Length': layout.size === 0 ? 0 : last - first + 1, ...(range ? { 'Content-Range': `bytes ${first}-${last}/${layout.size}` } : {}) });
    if (head || layout.size === 0) { response.end(); return; }
    // One piece at a time, and the next only once the caller has taken this one: a caller that reads slowly, or not
    // at all, or that hung up, has no more read from the store for it than it takes.
    for (const { part, index } of wanted) {
      if (response.destroyed) return;
      const bytes = index === 0 ? firstPiece : await piece(index);
      if (!(await send(response, bytes.subarray(Math.max(0, first - part.offset), Math.min(part.size, last - part.offset + 1))))) return;
    }
    response.end(); stats.files_served += 1;
  }

  // ---- taking a file
  /// Reads a file that is being sent and takes it. One of an account at a time, and `maxUploads` in all: each is held
  /// in memory, and a body that comes slowly holds its place only, never another account's.
  async function take(account, request, expected) {
    const mine = sending.get(account) ?? 0;
    if (account !== 'operator' && mine >= 1) throw new Refusal(429, 'This account is sending a file already: one at a time', { wait: 2 });
    if (uploading >= maxUploads) throw new Refusal(503, 'Too many files are being sent: try again in a moment', { wait: 2 });
    uploading += 1; sending.set(account, mine + 1);
    try {
      const bytes = await readBody(request, store.limits.maxFileBytes);
      const result = await store.addFile(account, bytes, { expected });
      if (result.added) { stats.files_taken += 1; stats.bytes_taken += result.size; log('info', 'a file was taken', { account, cid: result.cid, bytes: result.size }); }
      const head = bytes.subarray(0, result.pieces > 1 ? 64 : bytes.length);
      return { status: result.added ? 201 : 200, body: { cid: result.cid, content_hash: contentHashOf(result.cid), size: result.size, pieces: result.pieces, type: mediaTypeOf(head, { whole: result.pieces === 1 && parseCid(result.cid).codec === RAW }), address: addressOf(result.cid), held: true } };
    } finally { uploading -= 1; if (mine === 0) sending.delete(account); else sending.set(account, mine); }
  }

  // ---- the routes under /v1/
  /// Each returns { status, body } or a body (status 200). `open` routes answer any page; the others, the pages of
  /// the listed origins; `admin` routes, the operator.
  const ROUTES = [
    { method: 'GET', path: /^\/v1\/health$/, open: true, cost: 0.2, run: (request) => (fromThisMachine(request)
      ? { ok: !stopped, network_id: networkId, sessions: sessions.size, uploading, holds: store.total(), waiting_bytes: store.waiting(), ...stats }
      : { ok: true }) },
    { method: 'GET', path: /^\/v1\/info$/, open: true, cost: 0.2, run: () => ({ network_id: networkId, address: publicOrigin, limits: limitsOf(), profile: { name: store.profile.name, cid_version: 1, hash: 'sha2-256', raw_leaves: true, chunk_bytes: store.profile.chunkBytes, max_links: store.profile.maxLinks }, shown_as_themselves: SHOWN, sign_in_origins: [...challenges.keys()] }) },
    { method: 'GET', path: /^\/v1\/files\/([^/]+)$/, open: true, run: async (request, [text]) => {
      const cid = cidOr400(text), removed = store.removed(cid.text);
      if (removed) return { status: 410, body: { cid: cid.text, removed: true, removed_at: removed.at } };
      const holders = await store.holdersOf(cid.text);
      if (!holders.accounts.length) throw new Refusal(404, 'Nobody holds that file here');
      return { cid: cid.text, content_hash: contentHashOf(cid), address: addressOf(cid.text), held_by: holders.accounts, more: holders.more };
    } },
    { method: 'GET', path: /^\/v1\/accounts\/([^/]+)\/files$/, open: true, run: async (request, [account], url) => {
      if (!HOLDER.test(account)) throw new Refusal(400, 'An account is named by its number');
      const after = url.searchParams.get('after') ?? undefined;
      if (after !== undefined) cidOr400(after);
      const page = await store.filesOf(account, { after });
      return { account, files: page.files.map((file) => ({ ...file, content_hash: contentHashOf(file.cid), address: addressOf(file.cid) })), more: page.more };
    } },
    { method: 'POST', path: /^\/v1\/challenge$/, run: async (request) => {
      const body = request.headers['content-length'] === '0' || request.headers['content-type'] === undefined ? {} : await readJson(request);
      return challenges.get(signInOrigin(request, body)).issue();
    } },
    { method: 'POST', path: /^\/v1\/session$/, cost: 3, run: async (request) => {
      const body = await readJson(request);
      if (request.headers.origin === undefined) only(body, ['origin', 'proof']); else only(body, ['proof']);
      const origin = signInOrigin(request, body);
      // The challenge is taken (marked used) before anything else of the proof is checked, as server-auth.mjs does.
      const challenge = challenges.get(origin).take(body.proof?.message);
      if (proving >= 8) throw new Refusal(503, 'Too many sign-ins are being checked: try again in a moment', { wait: 2 });
      proving += 1;
      let login;
      try { login = await verifyLogin({ verifiedState, networkId, origin, challenge, proof: body.proof, now }); } catch (error) {
        throw new Refusal(403, `The account was not proven: ${String(error?.message ?? error).slice(0, 160)}`);
      } finally { proving -= 1; }
      prune();
      const account = String(login.account.id);
      // An account that signs in again and again ends its own oldest sessions, never another account's: the table is
      // filled only by as many accounts as it has places for eight sessions each.
      const own = [...sessions].filter(([, value]) => value.account === account).map(([key]) => key);
      for (const key of own.slice(0, Math.max(0, own.length - MAX_SESSIONS_PER_ACCOUNT + 1))) sessions.delete(key);
      while (sessions.size >= maxSessions) sessions.delete(sessions.keys().next().value);
      const token = randomBytes(32).toString('hex'), session = { account, name: login.account.name ?? null, origin, expiresAt: now() + sessionMs };
      sessions.set(token, session); stats.sign_ins += 1;
      return { status: 201, body: { session: token, ...(await answerOf(session)) } };
    } },
    { method: 'GET', path: /^\/v1\/session$/, run: async (request) => answerOf(sessionOf(request)) },
    { method: 'DELETE', path: /^\/v1\/session$/, run: (request) => { sessions.delete(sessionOf(request).token); return { ended: true }; } },
    { method: 'PUT', path: /^\/v1\/files\/([^/]+)$/, cost: 5, run: async (request, [text]) => {
      const session = sessionOf(request), cid = cidOr400(text);
      return take(session.account, request, cid.text);
    } },
    { method: 'DELETE', path: /^\/v1\/files\/([^/]+)$/, run: async (request, [text]) => {
      const session = sessionOf(request), cid = cidOr400(text);
      const held = await store.letGo(session.account, cid.text);
      if (!held) throw new Refusal(404, 'This account does not hold that file');
      stats.files_let_go += 1;
      return { cid: cid.text, held: false, holds: await store.usageOf(session.account) };
    } },
    // The operator's.
    { method: 'POST', path: /^\/v1\/admin\/remove$/, admin: true, run: async (request) => { const body = await readJson(request); if (body && body.reason === undefined) body.reason = ''; only(body, ['cid', 'reason']); const cid = cidOr400(body.cid); const done = await store.removeFile(cid.text, body.reason); log('info', 'the operator removed a file', { cid: cid.text, ...done }); return { cid: cid.text, removed: true, ...done }; } },
    { method: 'POST', path: /^\/v1\/admin\/allow$/, admin: true, run: async (request) => { const body = await readJson(request); only(body, ['cid']); const cid = cidOr400(body.cid); return { cid: cid.text, was_removed: await store.allowAgain(cid.text) }; } },
    { method: 'POST', path: /^\/v1\/admin\/collect$/, admin: true, run: async () => { const done = await store.collect(); stats.collected += done.deleted; return done; } },
    { method: 'PUT', path: /^\/v1\/admin\/files$/, admin: true, run: (request) => take('operator', request, undefined) },
  ];

  async function handle(request, response) {
    let cors = { 'Access-Control-Allow-Origin': '*' };
    const reply = (status, body, extra = {}) => { const text = JSON.stringify(body); response.writeHead(status, { ...SAFE, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(text), ...cors, 'Access-Control-Expose-Headers': EXPOSED, ...extra }); response.end(text); };
    try {
      if (request.rawHeaders.filter((name, i) => i % 2 === 0 && name.toLowerCase() === 'host').length > 1) throw new Refusal(400, 'A request names its host once');
      const bound = server.address()?.port, asked = String(request.headers.host || '').toLowerCase();
      if (!ownHosts.has(asked) && ![`127.0.0.1:${bound}`, `localhost:${bound}`].includes(asked)) throw new Refusal(421, 'This service does not answer under that host name');
      let url;
      try { url = new URL(String(request.url || ''), 'http://service.invalid'); } catch { throw new Refusal(400, 'Not an address'); }
      // An address is taken as it is written: one that reads as another once its dots are resolved is not one.
      if (!String(request.url).startsWith('/') || url.pathname !== String(request.url).split('?')[0] || url.pathname.length > 300 || url.search.length > 300) throw new Refusal(400, 'Not an address of this service');
      const isGateway = url.pathname.startsWith('/ipfs/'), origin = request.headers.origin;
      // A browser that asks first (OPTIONS) says which method it means to use: the answer is that route's.
      const method = request.method === 'OPTIONS' ? String(request.headers['access-control-request-method'] ?? 'GET').toUpperCase() : request.method;
      const route = isGateway ? null : ROUTES.find((entry) => entry.path.test(url.pathname) && entry.method === method);
      // Which pages may read the answer: any page for the files and the open routes; for the rest, the listed origins.
      if (!isGateway && !(route?.open)) cors = origin !== undefined && challenges.has(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};
      const caller = clientOf(request);
      const charge = (cost) => { const wait = limiter.take(caller, cost); if (wait) throw new Refusal(429, 'Too many requests from this address', { wait }); };
      charge(isGateway ? 0.2 : route?.cost ?? 1);
      if (request.method === 'OPTIONS') {
        if (!isGateway && !route) throw new Refusal(404, 'No such route');
        response.writeHead(204, { ...cors, 'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, DELETE, OPTIONS', 'Access-Control-Allow-Headers': 'authorization, content-type, range, if-none-match', 'Access-Control-Max-Age': '600', 'Content-Length': 0 });
        response.end(); return;
      }
      if (isGateway) {
        if (request.method !== 'GET' && request.method !== 'HEAD') throw new Refusal(405, 'A file is read with GET or HEAD', { allow: 'GET, HEAD, OPTIONS' });
        await gateway(request, response, url, charge); return;
      }
      if (!route) throw new Refusal(ROUTES.some((entry) => entry.path.test(url.pathname)) ? 405 : 404, 'No such route');
      if (route.admin && !fromOperator(request)) throw new Refusal(404, 'No such route');
      // A page of an origin that is not listed gets nothing from the routes of the accounts.
      if (!route.open && !route.admin && origin !== undefined && !challenges.has(origin)) throw new Refusal(403, 'Pages of this origin are not served here');
      const result = await route.run(request, route.path.exec(url.pathname).slice(1), url);
      if (result && typeof result === 'object' && Number.isInteger(result.status) && result.body !== undefined) reply(result.status, result.body); else reply(200, result);
    } catch (error) {
      if (response.headersSent) { response.destroy(); return; }
      if (error instanceof Refusal) {
        const extra = error.status === 429 || error.status === 503 ? { 'Retry-After': String(Math.min(30, error.wait ?? 5)) } : error.status === 413 ? { Connection: 'close' } : error.status === 405 && error.allow ? { Allow: error.allow } : {};
        reply(error.status, { error: error.message, ...(error.cid ? { cid: error.cid } : {}) }, extra); return;
      }
      log('error', 'a request failed', { error: String(error?.message ?? error).slice(0, 160) });
      reply(500, { error: 'The request could not be answered' });
    }
  }
  const server = http.createServer((request, response) => { handle(request, response); });
  // Sending a file of the largest size over a slow line takes time; the headers must come at once. A connection on
  // which nothing moves for two minutes (a caller that asked for a file and takes none of it) is ended.
  server.requestTimeout = 120000; server.headersTimeout = 5000; server.keepAliveTimeout = 5000; server.timeout = 120000; server.maxConnections = 1024;
  server.on('clientError', (error, socket) => { socket.destroy(); });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, () => { server.removeListener('error', reject); resolve(); }); });
  if (collectMs > 0) {
    const round = () => store.collect().then((done) => { stats.collected += done.deleted; if (done.deleted) log('info', 'blocks no held file needs were deleted', done); }, (error) => log('warn', 'the clean-up failed; it is tried again', { error: String(error?.message ?? error).slice(0, 160) }));
    // One at start, so that what a service that stopped left behind is put right before the first file is sent.
    round();
    collector = setInterval(round, collectMs);
    collector.unref?.();
  }
  const address = server.address();
  let closing = null;
  return {
    url: `http://${address.family === 'IPv6' ? `[${address.address}]` : address.address}:${address.port}`,
    stats, sessions, adminToken,
    close: () => closing ??= (async () => {
      stopped = true; clearInterval(collector);
      await new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); });
      await store.settled().catch(() => {});
    })(),
  };
}
