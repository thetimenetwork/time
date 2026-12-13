// Website-side login and order verification. No passwords or private signing keys.
import { createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';
import './time-sdk.js';
import { securityOf, signInRefusal } from './account-security.mjs';
import { createOwnNode, OwnNodeRefusal, OWN_NODE_UNAVAILABLE, OWN_NODE_MISMATCH } from './own-node.mjs';

const sdk = globalThis.TimeSDK;
const keyPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const equal = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const fail = message => { throw new Error(message); };
const token = () => randomBytes(32).toString('hex');
function frozen(state, accountId) {
  const cases = state.recovery_cases || []; if (!cases.length) return false;
  const elapsed = BigInt(state.time_micros) - BigInt(state.genesis.genesis_time_micros);
  return cases.some(value => String(value.target) === accountId && value.ready_elapsed_micros != null && BigInt(value.expires_elapsed_micros) >= elapsed);
}

const elapsedOf = state => BigInt(state.time_micros) - BigInt(state.genesis.genesis_time_micros);
// The clock the login rule reads a freeze on: the one of the account security rules (TimeSDK.securityNow). On a
// network whose waits survive a stop that is the chain's time minus the total of its stops, both of which come
// with every verified state; read on the chain's time, a freeze would look over before the chain ends it.
const securityNowOf = state => (state.config === undefined && state.stopped_micros === undefined ? elapsedOf(state) : BigInt(sdk.securityNow(state)));
// What decides a sign-in: the account row and, if the account can have adopted the security
// rules, its security row. Only an account none of whose keys holds both powers can have one;
// for such an account the state is read again with the row (or the proof that there is none).
// A protocol-4 account, which has a key with both powers, costs one read, as before.
async function authority(verifiedState, networkId, accountId, publicKey) {
  const read = async query => {
    const result = await verifiedState(query);
    if (result?.verified !== true || result.state?.network_id !== networkId) fail('Chain authority verification unavailable');
    // A reader that verifies with the installed verifier has already refused a protocol version
    // this build does not implement, with UPGRADE_REQUIRED, and that error passes through here
    // unchanged. A state of a later version from any other reader is refused the same way.
    if (result.state.protocol_version !== undefined) sdk.requireKnownVersion(result.state);
    const account = result.state.accounts.find(value => String(value.id) === accountId);
    return { state: result.state, account: account?.devices.some(device => device.public_key === publicKey) ? account : null };
  };
  const plain = await read({ ids: [accountId] });
  if (!plain.account || plain.account.devices.some(device => device.can_manage && device.can_spend)) return { ...plain, rules: null };
  const full = await read({ ids: [accountId], include_security: true });
  if (!Array.isArray(full.state.security)) fail('Account security state unavailable');
  return { ...full, rules: full.account ? securityOf(full.state, accountId) : null };
}

// Only omitting pqLoginPin selects the original login service. A configured
// service requires a locally provisioned pin on every account. Switching
// modes requires a new service, with fresh challenges and an empty session map.
function loginPolicy(options) {
  if (!('pqLoginPin' in options)) return null;
  const { pqLoginPin, origin, networkId } = options;
  if (typeof pqLoginPin !== 'function') fail('Invalid PQ login policy');
  return ({ accountId, publicKey, authEpoch }) => {
    try {
      const pin = pqLoginPin({ origin, networkId, accountId, publicKey, authEpoch });
      return typeof pin === 'string' && /^[0-9a-f]{128}$/.test(pin) ? pin : null;
    } catch {
      // An unavailable pin denies a new login and revokes an open session.
      return null;
    }
  };
}

/// The check of a signed login against the challenge it answers, apart from where that challenge is kept. The
/// message is exactly the challenge's, for `origin` and `networkId`, and not expired at `now()`; the key is a key of
/// the account in a VERIFIED state (`verifiedState`), at the account's authority epoch; the login rule of the wallet
/// library lets that key sign in now (on an account with security rules: a sign-in key, and not while frozen); no
/// guardian recovery freezes the account; and the signature is that key's over TimeSDK.loginBytes(message).
/// Returns { account, state, message }; throws with a sentence on anything else. The website login below and the
/// alert service (alert-push.mjs), which asks the same proof of whoever subscribes a browser to an account, use it.
export async function verifyLogin(options) {
  const { account, state, message } = await checkLogin(options, loginPolicy(options));
  return { account, state, message };
}
async function checkLogin({ verifiedState, networkId, origin, challenge, proof, now = Date.now }, lookupPin) {
  const message = proof?.message;
  if (!message || Object.keys(message).join(',') !== 'purpose,origin,networkId,accountId,authEpoch,publicKey,nonce,issuedAt,expiresAt') fail('Noncanonical login message');
  for (const field of ['purpose', 'origin', 'networkId', 'nonce', 'issuedAt', 'expiresAt']) if (message[field] !== challenge[field]) fail('Login challenge binding mismatch');
  if (message.purpose !== 'login' || message.origin !== origin || message.networkId !== networkId || message.expiresAt <= now()) fail('Invalid or expired login scope');
  sdk.decimal(message.accountId); sdk.decimal(message.authEpoch); sdk.hexToBytes(message.publicKey, 32); sdk.hexToBytes(proof.signature, 64);
  const { state, account, rules } = await authority(verifiedState, networkId, message.accountId, message.publicKey);
  if (!account || String(account.auth_epoch) !== message.authEpoch) fail('Device authority changed or revoked');
  const refusal = signInRefusal({ account, security: rules, publicKey: message.publicKey, nowElapsedMicros: securityNowOf(state) });
  if (refusal) fail(refusal);
  if (frozen(state, message.accountId)) fail('Account login is frozen by a guardian recovery quorum');
  const publicKey = createPublicKey({ key: Buffer.concat([keyPrefix, Buffer.from(message.publicKey, 'hex')]), format: 'der', type: 'spki' });
  const bytes = sdk.loginBytes(message);
  if (!verify(null, bytes, publicKey, Buffer.from(proof.signature, 'hex'))) fail('Invalid login signature');
  let pin = null;
  if (lookupPin) {
    const { verifyPqLogin } = await import('./pqc-lab.mjs');
    pin = lookupPin(message);
    if (!pin) fail('No trusted PQ login pin');
    if (verifyPqLogin(bytes, proof.pq, pin) !== true) fail('Invalid PQ login proof');
  }
  // Authority reads and signature validation can outlast the challenge.
  if (message.expiresAt <= now()) fail('Login challenge expired during verification');
  return { account, state, message, pin };
}
export function createLoginService(options) {
  const { origin, networkId, verifiedState, now = Date.now, ttlMs = 180000, sessionMs = 3600000, generateNonce = token } = options;
  const lookupPin = loginPolicy(options);
  if (new URL(origin).origin !== origin || !/^[0-9a-f]{64}$/.test(networkId) || typeof verifiedState !== 'function') fail('Invalid login service configuration');
  // A challenge is kept by nobody here: it travels in the prelogin cookie, its nonce and times with a MAC under a key
  // made at start (a restart only makes the sign-ins under way start again). Handing one out costs no memory, so no
  // number of requests can fill a table of them (until 24 November 2026 a table of 1000 was full after 6 requests a
  // second, and every sign-in was refused). A nonce is remembered once a proof for it is checked: while it is checked,
  // so that no second proof for it is checked at the same time, and, after a sign-in succeeded with it, until it
  // expires; so what is remembered is bounded by the sign-ins under way and those of the last three minutes.
  const key = randomBytes(32), checking = new Set(), used = new Map(), sessions = new Map();
  const mac = (nonce, issuedAt, expiresAt) => createHmac('sha256', key).update(`time-prelogin-v1|${origin}|${networkId}|${nonce}|${issuedAt}|${expiresAt}`).digest('hex');
  function prune() { const time = now(); for (const [nonce, expiresAt] of used) if (expiresAt <= time) used.delete(nonce); for (const [id, { session }] of sessions) if (session.expiresAt <= time) sessions.delete(id); }
  function issue() {
    const nonce = generateNonce(), issuedAt = now(), expiresAt = issuedAt + ttlMs;
    if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce)) fail('Invalid login nonce');
    const challenge = { purpose: 'login', origin, networkId, nonce, issuedAt, expiresAt };
    return { cookie: `${nonce}.${issuedAt}.${expiresAt}.${mac(nonce, issuedAt, expiresAt)}`, challenge };
  }
  // The challenge a prelogin cookie carries: one this service made, unexpired, and neither used nor being checked.
  function challengeOf(cookie) {
    const match = /^([0-9a-f]{64})\.(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})\.([0-9a-f]{64})$/.exec(typeof cookie === 'string' ? cookie : '');
    if (!match) return null;
    const [, nonce, issued, expires, given] = match, issuedAt = Number(issued), expiresAt = Number(expires);
    if (!equal(given, mac(nonce, issuedAt, expiresAt)) || expiresAt - issuedAt !== ttlMs || expiresAt <= now() || used.has(nonce) || checking.has(nonce)) return null;
    return { purpose: 'login', origin, networkId, nonce, issuedAt, expiresAt };
  }
  async function finish(cookie, proof) {
    prune(); const challenge = challengeOf(cookie); if (!challenge) fail('Login challenge expired or already consumed');
    // A challenge is consumed before parsing/verification: no second proof for it is checked while this one is, and
    // once a sign-in succeeded with it, it is never taken again. A proof that was refused is refused again.
    checking.add(challenge.nonce);
    try {
      const { account, message, pin } = await checkLogin({ verifiedState, networkId, origin, challenge, proof, now }, lookupPin);
      used.set(challenge.nonce, challenge.expiresAt);
      const id = token(); const session = { accountId: String(account.id), publicKey: message.publicKey, authEpoch: String(account.auth_epoch), name: account.name, csrf: token(), expiresAt: now() + sessionMs };
      sessions.set(id, { session, pin }); return { cookie: id, session };
    } finally { checking.delete(challenge.nonce); }
  }
  // The session of a cookie as it is kept, without reading the chain: for signing out, which must work when the chain
  // cannot be read.
  function session(cookie) {
    prune();
    const entry = sessions.get(cookie);
    if (!entry) return null;
    if (lookupPin && lookupPin(entry.session) !== entry.pin) {
      sessions.delete(cookie);
      return null;
    }
    return entry.session;
  }
  async function current(cookie) {
    prune(); const active = sessions.get(cookie)?.session; if (!active) return null;
    const { state, account, rules } = await authority(verifiedState, networkId, active.accountId, active.publicKey);
    // Recheck local policy after the asynchronous chain read, including a rotation during the read.
    if (session(cookie) !== active || !account || String(account.auth_epoch) !== active.authEpoch
      || signInRefusal({ account, security: rules, publicKey: active.publicKey, nowElapsedMicros: securityNowOf(state) })
      || frozen(state, active.accountId)) { sessions.delete(cookie); return null; }
    return { session: active, account, height: String(state.height) };
  }
  function logout(cookie) { sessions.delete(cookie); }
  function checkCsrf(session, csrf) { if (!equal(session.csrf, csrf)) fail('Invalid session CSRF token'); }
  return { issue, finish, current, session, logout, checkCsrf };
}

// onAlert receives events a person should look at (an own node that contradicts the light
// client); by default they are written to the error log.
export function createOrderService({ networkId, recipient, verifiedReceipt, protocolVersion='4',verifiedState,now = Date.now, initialState, persist, repository, ownNode, maxOpenPerAccount = 3, onAlert = event => console.error(JSON.stringify(event)) }) {
  if (!repository && typeof persist !== 'function') fail('A durable order persistence callback is required');
  if (typeof onAlert !== 'function') fail('onAlert must be a function');
  if (!Number.isSafeInteger(maxOpenPerAccount) || maxOpenPerAccount < 1) fail('maxOpenPerAccount is a whole number of orders, at least 1');
  if(protocolVersion!=='4'||protocolVersion==='4'&&typeof verifiedState!=='function')fail('V4 orders require a fresh independently verifying account client');
  sdk.decimal(recipient); const orders = new Map(); let queue = Promise.resolve();
  // Optional: the merchant's own full node, a second witness for large orders (own-node.mjs).
  const own = ownNode === undefined ? null : createOwnNode(ownNode);
  if (repository&&initialState?.orders?.length)fail('Import historical orders explicitly before switching merchant stores');
  if (initialState) {
    if (initialState.networkId !== networkId || initialState.recipient !== recipient || !Array.isArray(initialState.orders) || initialState.orders.length > 1000) fail('Invalid persistent merchant order scope');
    const used = new Set();
    for (const order of initialState.orders) {
      // An order records the fee of the network it was issued on: any fee a network can have.
      if (!order || !/^[a-f0-9]{64}$/.test(order.orderId) || orders.has(order.orderId) || order.networkId !== networkId || order.to !== recipient || !sdk.isFee(order.fee) || !Number.isSafeInteger(order.expiresAt) || typeof order.fulfilled !== 'boolean') fail('Invalid persistent merchant order');
      sdk.decimal(order.accountId); sdk.decimal(order.amount); if (BigInt(order.amount) === 0n) fail('Invalid persistent amount');
      if(protocolVersion==='4'){
        sdk.decimal(order.reservedNonce);sdk.decimal(order.expiresElapsedMicros);const quote=sdk.decodeOrderReference(order.orderId);
        if(quote.nonce!==order.reservedNonce||quote.expiresElapsedMicros!==order.expiresElapsedMicros)fail('Persistent order reference differs from its reserved nonce/expiry');
      }
      if (order.fulfilled) { if (!/^[A-F0-9]{64}$/.test(order.hash) || used.has(order.hash)) fail('Invalid/reused persistent receipt'); sdk.decimal(order.height); used.add(order.hash); }
      orders.set(order.orderId, { ...order });
    }
  }
  function locked(operation) { const task = queue.then(operation); queue = task.catch(() => {}); return task; }
  function snapshot(replacement) { const values = [...orders.values()].filter(value => value.orderId !== replacement.orderId); values.push(replacement); return { networkId, recipient, orders: values }; }
  // Orders that wait for their payment: at most maxOpenPerAccount (3) of one account at once. An account that asks
  // again for the same amount while one of its open orders still reserves its next nonce, with a minute left before the
  // chain would refuse its payment, gets that order back. An order nobody paid is deleted KEEP_UNSETTLED_MS after it expired (the
  // chain takes no payment for it after its expiry; one already made can still settle it until then).
  const REUSE_LEFT_MICROS = 60_000_000n, KEEP_UNSETTLED_MS = 86_400_000; let purgedAt = -Infinity;
  const tooMany = count => Object.assign(new Error(`This account has ${count} orders waiting for their payment, the most at once. Pay one of them, or ask again once they have expired, three minutes after they were made.`), { httpStatus: 429 });
  async function openOrders(accountId, time) {
    if (repository) return repository.open(accountId, time);
    return [...orders.values()].filter(value => value.accountId === accountId && !value.fulfilled && value.expiresAt > time);
  }
  async function purge(time) {
    if (time - purgedAt < 60000) return; purgedAt = time;
    if (repository) { repository.purge(time - KEEP_UNSETTLED_MS); return; }
    for (const [orderId, value] of orders) if (!value.fulfilled && value.expiresAt < time - KEEP_UNSETTLED_MS) orders.delete(orderId);
  }
  function issue(accountId, amount) { return locked(async () => {
    sdk.decimal(accountId); sdk.decimal(amount); if (BigInt(amount) <= 0n) fail('Payment amount must be positive');
    await purge(now());
    if (!repository && orders.size >= 1000) fail('Laboratory order limit reached; retain settlement history');
    let reservation={};let orderId=token();let fee;
    if(protocolVersion==='4'){
      const checked=await verifiedState({ids:[accountId]});
      if(checked?.verified!==true||checked.state?.network_id!==networkId||!sdk.sinceFirstVersion(checked.state.protocol_version))fail('Fresh V4 account authority is unavailable');
      // The version in force is the one of the state just verified (`protocolVersion` above is the
      // network's first version and never changes). An order is a promise under rules this build
      // implements: at a later version it issues none and says UPGRADE_REQUIRED, like every
      // program that meets a version it does not know.
      sdk.requireKnownVersion(checked.state);
      // The fee the payer will be charged: the setting of this network, from the state just verified.
      fee=sdk.networkFee(checked.state);
      const account=checked.state.accounts.find(a=>a.id===accountId);if(!account||frozen(checked.state,accountId))fail('Payer account unavailable or frozen');
      const nonce=(BigInt(account.nonce)+1n).toString();sdk.decimal(nonce);
      const elapsed=BigInt(checked.state.time_micros)-BigInt(checked.state.genesis.genesis_time_micros);
      const open=await openOrders(accountId,now());
      const again=open.find(value=>value.amount===amount&&value.reservedNonce===nonce&&String(value.fee)===String(fee)&&BigInt(value.expiresElapsedMicros)>=elapsed+REUSE_LEFT_MICROS);
      if(again)return {...again};
      if(open.length>=maxOpenPerAccount)throw tooMany(open.length);
      const expires=(elapsed+180000000n).toString();sdk.decimal(expires);
      orderId=sdk.orderReference({nonce,expiresElapsedMicros:expires,randomHex:randomBytes(16).toString('hex')});
      reservation={reservedNonce:nonce,expiresElapsedMicros:expires};
    }
    if (!sdk.isFee(fee)) fail('The network fee is unavailable');
    const order = { orderId, networkId, to: recipient, amount, fee, accountId,...reservation,expiresAt: now() + 180000, fulfilled: false };
    if(repository)await repository.insert(order);else{await persist(snapshot(order));orders.set(order.orderId,order);} return { ...order };
  }); }
  // A payment is checked outside the order queue: the light-client proof and, for a large order,
  // the own node can take seconds, and other orders must not wait for them. Requests for the same
  // order and hash share one check; at most MAX_CHECKS checks run at once, later ones wait their
  // turn. After the own node could not confirm a payment, the same order and hash are refused at
  // once for ownNode.retryAfterMs. Only storing the result is queued, and the order is read again
  // there, so a check that finished late cannot settle an order twice.
  const MAX_CHECKS = 32, checks = new Map(), backoff = new Map(), waiting = []; let running = 0;
  const read = async orderId => repository ? await repository.get(orderId) : orders.get(orderId);
  const usedElsewhere = async (hash, orderId) => repository ? ((await repository.usedHash(hash)) ?? orderId) !== orderId : [...orders.values()].some(value => value.hash === hash && value.orderId !== orderId);
  async function verify(order, hash) {
    if (running >= MAX_CHECKS) await new Promise(resolve => waiting.push(resolve)); else running++;
    try {
      const receipt = await verifiedReceipt(hash);
      if (!receipt?.verified || Number(receipt.code) !== 0 || receipt.networkId !== networkId) fail('Payment is not independently finalized');
      const action = receipt.action;
      if (!action || (action.kind !== 10 && action.kind !== 'merchant_payment') || String(action.from) !== order.accountId || String(action.payload?.to) !== order.to || String(action.payload?.amount) !== order.amount || action.payload?.reference !== order.orderId) fail('Finalized merchant payment does not match exact order reference');
      if(protocolVersion==='4'&&String(action.nonce)!==order.reservedNonce)fail('Finalized merchant payment differs from reserved order nonce');
      // From ownNode.aboveMicros on, the merchant's own full node must also report this payment
      // committed. Its refusal throws here, before the order is settled: it stays unsettled.
      const confirmedBy = ['light-client'];
      if (own?.requiredFor(order.amount)) { await own.confirm({ hash, rawHex: receipt.rawHex, height: String(receipt.height) }); confirmedBy.push('own-node'); }
      return { height: String(receipt.height), confirmedBy };
    } finally { const next = waiting.shift(); if (next) next(); else running--; }
  }
  // The own node contradicted the light client. Reported with the order, the payment and the node,
  // and kept on the order: a later settlement keeps the record too.
  async function noteMismatch(orderId, hash, error) {
    try { onAlert({ event: 'OWN_NODE_MISMATCH', orderId, hash, node: own.endpoint, reason: error.reason }); } catch {}
    try {
      await locked(async () => {
        const order = await read(orderId); if (!order || order.fulfilled) return;
        const noted = { ...order, ownNodeMismatches: [...(order.ownNodeMismatches ?? []).slice(-9), { hash, reason: error.reason, at: now() }] };
        if (repository) { if (typeof repository.note !== 'function') fail('the order store keeps no notes'); await repository.note(noted); } else { await persist(snapshot(noted)); orders.set(orderId, noted); }
      });
    } catch (failure) { try { onAlert({ event: 'OWN_NODE_MISMATCH_NOT_RECORDED', orderId, hash, reason: String(failure?.message ?? failure) }); } catch {} }
  }
  async function fulfill(accountId, orderId, hash) {
    if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash)) fail('Invalid payment transaction hash'); hash = hash.toUpperCase();
    // An order is named by its reference: anything else is no order (and never reaches the store as a query).
    if (typeof orderId !== 'string' || !/^[a-f0-9]{64}$/.test(orderId)) fail('Unknown payment order');
    const order = await read(orderId); if (!order || order.accountId !== accountId) fail('Unknown payment order');
    if (order.fulfilled) { if (order.hash !== hash) fail('Order already settled with a different transaction'); return { ...order }; }
    if (await usedElsewhere(hash, orderId)) fail('Transaction already used for another order');
    const key = `${orderId}:${hash}`;
    let check = checks.get(key);
    if (!check) {
      const pause = backoff.get(key); if (pause && performance.now() < pause.until) throw pause.error;
      check = verify(order, hash).catch(async error => {
        if (error instanceof OwnNodeRefusal && error.code === OWN_NODE_UNAVAILABLE && own.retryAfterMs) {
          const time = performance.now(); for (const [k, value] of backoff) if (value.until <= time) backoff.delete(k);
          if (backoff.size >= 4096) backoff.delete(backoff.keys().next().value);
          backoff.set(key, { until: time + own.retryAfterMs, error });
        }
        if (error instanceof OwnNodeRefusal && error.code === OWN_NODE_MISMATCH) await noteMismatch(orderId, hash, error);
        throw error;
      }).finally(() => checks.delete(key));
      checks.set(key, check);
    }
    const { height, confirmedBy } = await check;
    return locked(async () => {
      const current = await read(orderId); if (!current || current.accountId !== accountId) fail('Unknown payment order');
      if (current.fulfilled) { if (current.hash !== hash) fail('Order already settled with a different transaction'); return { ...current }; }
      if (await usedElsewhere(hash, orderId)) fail('Transaction already used for another order');
      const settled = { ...current, fulfilled: true, hash, height, lateReconciliation: now() >= current.expiresAt, confirmedBy: [...confirmedBy] };
      if(repository)await repository.settle(settled);else{await persist(snapshot(settled));orders.set(orderId,settled);} return { ...settled };
    });
  }
  return { issue, fulfill };
}
