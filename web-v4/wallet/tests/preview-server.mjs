// A preview of the wallet's screens without a network: the real files of web-v4/wallet, served on 127.0.0.1 with the
// gateway's own Content-Security-Policy (client-v4/server.mjs), in front of a mock chain, and a mock faucet with a
// sample website on a second origin. For looking at the pages in a browser only.
//
// It proves nothing about the wallet's checks: a stand-in for the compiled verifier takes the mock chain's state as
// proven. The mock chain applies transfers, and for the protected account what its Protection card signs (a freeze and
// its end, a change of the daily limit, a pause and its end, a payment that waits and its cancellation) by
// mock-security-chain.mjs, which is a reading of the engine's rules and not the engine. No registration, no
// protection of an account, no staking.
//
//   node web-v4/wallet/tests/preview-server.mjs [--port 8977]
//   wallet:        http://127.0.0.1:8977/  (and /approve)
//   faucet, shop:  http://127.0.0.1:8978/v1/faucet, http://127.0.0.1:8978/shop
//
// Two people can be opened, password "correct horse battery staple 41": alice, with one key, and carol, a protected
// account (payment password "quiet harbour lanterns at dawn 77"). Their encrypted keys are put into a browser with
// GET /__seed?s=single or ?s=protected, which answers the localStorage entries to write. GET /__faucet?mode=MODE sets
// the faucet's next answers: ok, account_limit, odd (a refusal this wallet has no sentence for), not_giving, down.
// GET /__papers answers carol's recovery sheet, her recovery words and her Recovery Kit, and the words of erin, an account
// that is words only (nobody's browser holds her keys), made at start for this preview only, and GET /__reset puts her account back as it was at start. GET /__protect?on=1 makes the mock network one that takes accounts protected from
// their first block (protected_registration), so that "Create an account" shows its form and the step of the Recovery
// Kit; ?on=0 puts it back. The mock chain registers nothing: "Create my account" fails there.
// GET /__break?file=app.js makes that one file of the wallet answer 404, as a connection that drops would leave it,
// so that the page that never starts can be seen (boot-check.js); GET /__break?file= puts it back. GET /__seed?s=words-only
// answers the marker by which this browser knows carol's recovery as words only, and GET /__rich?on=1 gives her more
// than an hour of seconds (?on=0 puts back what she had): together, the quiet line of Keys that offers a Recovery Kit.
// The Alerts panel (alerts-ui.mjs): GET /v1/touches?account=N is the API's hint as the test network's proxy serves it
// under the wallet's address, a `touch` for every action of the mock chain that names the account (GET /__touches?on=0
// takes the route away, as on a lab gateway). GET /__alerts-state?s=none|payment|takeover puts carol's security row in
// that state (nothing, a payment that waits, a replacement of her keys asked with her recovery words) and touches her
// account, as another browser's action would. GET /__alerts?mode=offered makes /alerts/v1/ an alert service that gives
// its key and takes what it is sent (mode=off: no such service, as on a lab gateway).
// The market of seconds against bitcoin (market-ui.mjs): GET /__market?on=1 gives the mock network the `market` setting,
// with a book, recorded trades and a purchase someone prepared for carol (tests/mock-market-chain.mjs: a reading of
// spec/market.md, not the engine); the trading API's lists are then served under /v1/market and /v1/accounts/N/market, made
// of the same rows. GET /__market-pay?fill=N&sats=S does what an accepted proof of a payment does (the prover's part);
// /__market-index?consistent=0&tape=0&lag=40&lie=ORDER:PRICE makes the lists unclean, late or untrue;
// /__market-bitcoin?best=H&halted=1&fresh=0 moves the Bitcoin header chain.
//
// A busy network (web-v4/wallet/busy.mjs): GET /__busy?status=429|503&seconds=S (or &count=N)&route=R&retry=T refuses
// requests for load for S seconds (or the next N), as the test network's proxy and gateway do: a 429 in plain text, a 503
// with the gateway's JSON, each with Retry-After: T (default 2; retry=none sends none). R is one path of the wallet's
// address (/api/submit, /app.js, /trust-manifest.json...), `faucet` for the mock faucet, or every /api/ route when not
// given. GET /__busy?status= ends it; its answer says how many requests were refused.
// preview-drive.mjs drives Chrome through the screens with it.
import http from 'node:http';
import { startLocalVault } from '../../../client-v4/vault-host.mjs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const argument = (name, fallback) => { const at = process.argv.indexOf(name); return at < 0 ? fallback : process.argv[at + 1]; };
const WALLET_PORT = Number(argument('--port', '8977')), FAUCET_PORT = WALLET_PORT + 1;
if (WALLET_PORT === 8780) await startLocalVault(root);
const previewSites = hostname => ({
  walletOrigin: 'http://' + hostname + ':' + WALLET_PORT,
  faucetOrigin: 'http://' + hostname + ':' + FAUCET_PORT,
});
const { walletOrigin, faucetOrigin } = previewSites(WALLET_PORT === 8780 ? 'localhost' : '127.0.0.1');
function requestSites(request, port) {
  for (const hostname of ['localhost', '127.0.0.1']) {
    if (request.headers.host === hostname + ':' + port) return previewSites(hostname);
  }
  return null;
}
await import(pathToFileURL(path.join(root, 'client-v4/time-sdk.js')).href);
const SDK = globalThis.TimeSDK;
const { newDevice, hex } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/vault.mjs')).href);
const { sealLegacy } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/tests/legacy-vault.mjs')).href);
const security = await import(pathToFileURL(path.join(root, 'client-v4/account-security.mjs')).href);
const { newSheetSeed, encodeSheet, keyFromSeed, generatePassphrase, passphraseKey, recoveryWordsSecondKey } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/security-flows.mjs')).href);
const { sealRecoveryKit } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/recovery-file.mjs')).href);
const { createSecurityChain, level: allowanceLeft, settle: settleRow, frozen: rowFrozen } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/tests/mock-security-chain.mjs')).href);
const { createMarketChain } = await import(pathToFileURL(path.join(root, 'web-v4/wallet/tests/mock-market-chain.mjs')).href);
const umdSource = await readFile(path.join(root, 'web-v4/wallet/vendor/argon2-4.12.0.umd.min.js'), 'utf8'), umd = { exports: {} };
new Function('module', 'exports', umdSource)(umd, umd.exports);
const argon2id = umd.exports.argon2id;

const networkId = 'c6'.repeat(32), chainId = 'time-devnet-v4-preview', GENESIS = 1763000000000000n, DAY = 86400000000n, FEE = 1000n;
const PASSWORD = 'correct horse battery staple 41', PAYMENT = 'quiet harbour lanterns at dawn 77';
const trust = { app_version: '4', network_id: networkId, chain_id: chainId };
// The stand-in verifier, served as /sdk/proof-verifier.js: whatever the mock chain says is "proven".
const VERIFIER = `export const verifyTrust = async () => ({});
export const verifyLightUpdate = async (block) => ({ verified: true, status: 'VERIFIED', checkpoint: { height: block.signed_header.header.height, block_hash: '${'cd'.repeat(32)}', block } });
export const verifyViewProof = async (proof) => ({ verified: true, completeAccountSet: false, state: proof.state });
export const verifyReceipt = async (proof) => ({ verified: true, executionVerified: true, hash: proof.hash, rawHex: proof.rawHex, height: proof.height });
export const verifyFastReceipt = verifyReceipt;
`;
const candidate = owner => ({ owner: String(owner), consensus_key: '11'.repeat(32), jailed: false, archived: false, self_bond: '86400000000', pool_shares: '1000000', pool_assets: '1000000', commission_bps: 500, last_active_end: '0' });
const faucetKey = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const faucetPublic = Buffer.from(await crypto.subtle.exportKey('raw', faucetKey.publicKey)).toString('hex');
const chain = { height: 1200, now: 120n * DAY, security: {}, included: new Map(), recovery: [], faucetMode: 'ok', protect: false, touches: true, alerts: 'off',
  accounts: [
    { id: '1', name: 'faucet', balance: '900000000', nonce: '0', auth_epoch: '0', recovery_policy: null, devices: [{ public_key: faucetPublic, can_manage: true, can_spend: true }] },
    { id: '2', name: 'bob', balance: '3000000', nonce: '0', auth_epoch: '0', recovery_policy: null, devices: [{ public_key: '2'.repeat(64), can_manage: true, can_spend: true }] },
  ],
  candidates: Object.fromEntries([3, 4, 6].map(id => [String(id), candidate(id)])), active: [3, 4, 6].map(owner => ({ owner: String(owner), consensus_key: '11'.repeat(32), power: '1000' })) };
for (const [id, name] of [[3, 'val_one'], [4, 'val_two'], [6, 'val_three']]) chain.accounts.push({ id: String(id), name, balance: '1000000', nonce: '0', auth_epoch: '0', recovery_policy: null, devices: [{ public_key: String(id).repeat(64), can_manage: true, can_spend: true }] });

const seeds = {}, papers = {};
let resetProtected = () => {};
{
  const alice = await newDevice();
  chain.accounts.push({ id: '5', name: 'alice', balance: '12500000', nonce: '2', auth_epoch: '0', recovery_policy: null, devices: [{ public_key: alice.publicKey, can_manage: true, can_spend: true }] });
  seeds.single = { [`timecurrency.vault.v1:${networkId}:alice`]: JSON.stringify(await sealLegacy({ ...alice.secret, nameSalt: hex(crypto.getRandomValues(new Uint8Array(32))), intent: 'device' }, PASSWORD, { networkId, name: 'alice', publicKey: alice.publicKey }, argon2id)) };
  // carol as "Protect my account" leaves an account: a login key here, a payment key here under the payment password, two recovery keys elsewhere.
  // Her recovery sheet is one the wallet could have made: the preview's driver types it where a recovery paper is asked for.
  // Her recovery words and her Recovery Kit too ("words and a Recovery Kit"): the driver recovers with them, up to the review.
  papers.words = generatePassphrase();
  const login = await newDevice(), spend = await newDevice(), phrase = await passphraseKey({ passphrase: papers.words, networkId, accountId: '7', argon2id }), sheetSeed = newSheetSeed(), sheet = await keyFromSeed(sheetSeed);
  papers.sheet = await encodeSheet(sheetSeed);
  papers.kit = await sealRecoveryKit({ networkId, name: 'carol', sheetText: papers.sheet, words: papers.words, argon2id });
  const devices = [{ public_key: login.publicKey, can_manage: false, can_spend: false }, { public_key: spend.publicKey, can_manage: false, can_spend: true },
    { public_key: sheet.publicKey, can_manage: true, can_spend: false }, { public_key: phrase.publicKey, can_manage: true, can_spend: false }].sort((a, b) => (a.public_key < b.public_key ? -1 : 1));
  chain.accounts.push({ id: '7', name: 'carol', balance: '48250000', nonce: '9', auth_epoch: '3', recovery_policy: null, devices });
  seeds['words-only'] = { [`timecurrency.recovery-kind.v1:${networkId}:carol`]: JSON.stringify({ kind: 'words', keys: [sheet.publicKey, phrase.publicKey].sort() }) };
  const firstRow = () => ({ account: '7', version: '1', policy: { threshold: '2', daily_limit_micros: '30000000', delay_seconds: '172800', freeze_seconds: '172800' }, allowance_micros: '30000000', allowance_elapsed_micros: '0', frozen_until_elapsed_micros: '0', freezes: '0', pending_limit: null, pending_payments: [], next_id: '1', pending_root: null });
  chain.security['7'] = firstRow();
  resetProtected = () => { chain.security['7'] = firstRow(); };
  // erin is "words only": both her recovery keys come from her words. Nothing of her is in any browser: the driver
  // recovers her with her name and her words, up to the review.
  papers.erinWords = generatePassphrase();
  const erinLogin = await newDevice(), erinSpend = await newDevice();
  const erinKeys = [await passphraseKey({ passphrase: papers.erinWords, networkId, accountId: '8', argon2id }), await recoveryWordsSecondKey({ passphrase: papers.erinWords, networkId, accountId: '8', argon2id })];
  chain.accounts.push({ id: '8', name: 'erin', balance: '5000000', nonce: '4', auth_epoch: '1', recovery_policy: null, devices: [{ public_key: erinLogin.publicKey, can_manage: false, can_spend: false }, { public_key: erinSpend.publicKey, can_manage: false, can_spend: true }, ...erinKeys.map(key => ({ public_key: key.publicKey, can_manage: true, can_spend: false }))].sort((a, b) => (a.public_key < b.public_key ? -1 : 1)) });
  chain.security['8'] = { ...firstRow(), account: '8' };
  seeds.protected = {
    [`timecurrency.vault.v1:${networkId}:carol`]: JSON.stringify(await sealLegacy({ ...login.secret, nameSalt: hex(crypto.getRandomValues(new Uint8Array(32))), intent: 'device' }, PASSWORD, { networkId, name: 'carol', publicKey: login.publicKey }, argon2id)),
    [`timecurrency.spend-vault.v1:${networkId}:carol`]: JSON.stringify(await sealLegacy({ pkcs8: spend.secret.pkcs8 }, PAYMENT, { networkId, name: 'carol', publicKey: spend.publicKey }, argon2id, globalThis.crypto, 'spend')),
  };
}

const block = height => ({ signed_header: { header: { height: String(height) } } });
function stateFor(q) {
  const ids = q.ids || [], names = q.names || [], keys = q.public_keys || [];
  const accounts = chain.accounts.filter(a => ids.includes(a.id) || names.includes(a.name) || a.devices.some(d => keys.includes(d.public_key)));
  const state = { protocol_version: '4', network_id: networkId, height: String(chain.height), time_micros: (GENESIS + chain.now).toString(), genesis: { genesis_time_micros: GENESIS.toString() },
    config: { recovery_min_delay_micros: '30000000', all_new_time_to_validators: true, ...(chain.protect ? { protected_registration: true } : {}) }, bank: '0', auction_epoch: '1', earning_epochs: {}, earning_bids: {}, stake_owners: {}, name_commits: [],
    accounts: structuredClone(accounts), recovery_cases: chain.recovery, candidates: Object.fromEntries((q.candidates || []).map(id => [id, chain.candidates[id] ?? null])) };
  if (q.include_security) state.security = accounts.map(a => chain.security[a.id]).filter(Boolean);
  if (q.include_pos) state.pos = { profile: 'production', candidate_ids: Object.keys(chain.candidates), active: chain.active, scheduled: [], safety_hold: false, bootstrap_ended: true };
  if (q.include_upgrade) state.upgrade = null;
  // A network with the market: its setting, the header chain it follows, and the rows a selection names.
  if (chain.marketOn) { Object.assign(state.config, market.config()); state.stopped_micros = '0'; state.market_micros = market.held(); state.bitcoin = market.bitcoinRow(); state.market = market.select(q); }
  return state;
}
const secured = createSecurityChain({ sdk: SDK, security, networkId, accounts: chain.accounts, rows: chain.security, fee: FEE });
// The market (tests/mock-market-chain.mjs). What an action counts is charged to a protected account's daily limit, and a
// frozen account is refused, as the security rows say.
const market = createMarketChain({ sdk: SDK, accounts: chain.accounts, genesis: GENESIS, profile: 'production', fee: FEE, bitcoin: { network: 'testnet3', best: 4200000, halted: false, fresh: true },
  spend: (account, count, now) => { const row = chain.security[account.id]; if (!row) return; settleRow(row, now); const left = allowanceLeft(row, now); if (count > left) throw new Error('over the daily limit of this account'); row.allowance_micros = (left - count).toString(); row.allowance_elapsed_micros = now.toString(); },
  frozen: (account, now) => Boolean(chain.security[account.id]) && rowFrozen(chain.security[account.id], now) });
const WPKH = byte => `0014${byte.repeat(20)}`;
/// A book, some recorded trades over a few hours of the chain, and a purchase that bob prepared for carol.
function seedMarket() {
  market.learn(4200000, chain.now);
  for (const id of ['2', '3', '4', '6']) chain.accounts.find(a => a.id === id).balance = '9000000000';
  const act = (from, kind, payload) => { const account = chain.accounts.find(a => a.id === from); market.apply({ kind, from, nonce: (BigInt(account.nonce) + 1n).toString(), publicKey: account.devices[0].public_key, payload }, chain.now, chain.height); };
  const sell = (from, amount, price, scripts, extra = {}) => act(from, 50, SDK.marketSellOrder({ amountMicros: amount, price, scripts, confirmations: '3', payBlocks: '6', minSats: '1000', depositPpm: '50000', minDepositMicros: '0', ...extra }));
  // Recorded trades: one small order an hour at a price that moves, taken and paid in full, over the last ten hours.
  const prices = ['240000000', '246000000', '251000000', '248000000', '255000000', '262000000', '258000000', '250000000', '253000000', '250000000'];
  prices.forEach((price, index) => {
    const order = String(index + 1), back = BigInt(prices.length - index) * 3600000000n, script = WPKH((0x40 + index).toString(16));
    sell('4', '20000000', price, [script]); act('6', 52, SDK.marketTake({ order, amountMicros: '20000000', price, to: '6' }));
    market.pay(String(index + 1), SDK.marketSats('20000000', price), chain.now - back, chain.height);
  });
  sell('2', '900000000', '250000000', ['b1', 'b2', 'b3', 'b4', 'b5', 'b6', 'b7', 'b8', 'b9', 'ba', 'bb', 'bc'].map(WPKH));
  sell('3', '300000000', '262500000', [WPKH('c1'), WPKH('c2')]);
  sell('4', '2000000000', '300000000', [WPKH('d1')], { minSats: '50000' });
  act('6', 50, SDK.marketBuyOrder({ amountMicros: '400000000', price: '240000000', forms: ['p2wpkh', 'p2tr'], confirmations: '6', payBlocks: '6', minSats: '1000', depositPpm: '50000' }));
  act('2', 50, SDK.marketBuyOrder({ amountMicros: '100000000', price: '230000000', forms: ['p2wpkh'], confirmations: '3', payBlocks: '6', minSats: '1000', depositPpm: '30000' }));
  // bob takes the dearest sell order for carol: a purchase prepared for her by someone else (spec/market.md, 10.8).
  sell('3', '40000000', '420000000', [WPKH('e1')]);
  act('2', 52, SDK.marketTake({ order: String(prices.length + 6), amountMicros: '40000000', price: '420000000', to: '7' }));
}
let marketSeeded = false;
async function include(tx) {
  const action = SDK.decodeAction(tx), from = chain.accounts.find(a => a.id === action.from);
  if (!from) throw new Error('unknown account');
  // An action of the market, on a network that has it.
  if (chain.marketOn && market.takes(action)) market.apply(action, chain.now, chain.height);
  else
  // A protected account: its payments count against its daily limit, and its Protection card's actions are applied.
  if (secured.takes(action)) await secured.apply(action, chain.now);
  else {
    if (BigInt(action.nonce) !== BigInt(from.nonce) + 1n) throw new Error('incorrect nonce');
    if (action.kind !== 3) throw new Error('this preview chain takes transfers only');
    const to = chain.accounts.find(a => a.id === action.payload.to); if (!to) throw new Error('unknown recipient');
    from.balance = String(BigInt(from.balance) - BigInt(action.payload.amount) - FEE); to.balance = String(BigInt(to.balance) + BigInt(action.payload.amount));
    from.nonce = action.nonce;
  }
  chain.height += 1; chain.now += 1000000n;
  const hash = (await SDK.transactionHash(tx)).toUpperCase();
  chain.included.set(hash, { height: String(chain.height), rawHex: SDK.bytesToHex(tx) });
  touch(action.from); if (action.payload?.to !== undefined) touch(action.payload.to);
  return hash;
}
// The hint (client-v4/api.mjs, GET /v1/touches): an open stream per page, and a `touch` that says only "this account was
// named at this height".
const touchStreams = new Map();
function touch(account) {
  for (const response of touchStreams.get(String(account)) ?? []) response.write(`event: touch\ndata: ${JSON.stringify({ source: 'index', proven: false, account: String(account), height: String(chain.height) })}\n\n`);
}
/// carol's security row in a state the Alerts panel names (alerts.mjs), and her account touched.
function alertsState(kind) {
  resetProtected();
  const row = chain.security['7'];
  if (kind === 'payment') { row.pending_payments = [{ id: '1', to: '2', amount: '1500000', ready_elapsed_micros: (chain.now + 47n * 3600000000n).toString() }]; row.next_id = '2'; }
  if (kind === 'takeover') {
    const carol = chain.accounts.find(a => a.id === '7'), ready = chain.now + 48n * 3600000000n;
    row.pending_root = { devices: structuredClone(carol.devices), policy: structuredClone(row.policy), ready_elapsed_micros: ready.toString(), expires_elapsed_micros: (ready + DAY).toString() };
  }
  chain.height += 1; chain.now += 1000000n; touch('7');
}
// The alert service's key (a P-256 point, as deploy/alerts gives it): the wallet only checks its form here.
const alertKey = Buffer.from(await crypto.subtle.exportKey('raw', (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])).publicKey)).toString('base64url');
// The chain moves on by itself, a block a second.
setInterval(() => { chain.height += 1; chain.now += 1000000n; }, 1000).unref();

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const previewPolicy = faucetOrigin => `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' ${faucetOrigin}; img-src 'self' data:; font-src 'self'; worker-src 'self' blob:; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`;
const json = (response, status, body, headers = {}) => { response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers }); response.end(JSON.stringify(body)); };
async function file(response, location) {
  try { const content = await readFile(location); response.writeHead(200, { 'Content-Type': MIME[path.extname(location)] || 'application/octet-stream', 'Cache-Control': 'no-store' }); response.end(content); }
  catch { json(response, 404, { error: 'Not found' }); }
}
async function body(request) { const parts = []; for await (const part of request) parts.push(part); return Buffer.concat(parts).toString('utf8'); }
const walletDir = path.join(root, 'web-v4', 'wallet');
/// GET /__busy (see the head): what is refused for load now, or null; `refused` counts what was.
let busy = null, refusedForLoad = 0;
function setBusy(url) {
  const status = Number(url.searchParams.get('status')), seconds = Number(url.searchParams.get('seconds') || 0), count = Number(url.searchParams.get('count') || 0);
  const retry = url.searchParams.get('retry') ?? '2';
  busy = status === 429 || status === 503 ? { status, route: url.searchParams.get('route') || null, until: seconds > 0 ? Date.now() + seconds * 1000 : null, count: count > 0 ? count : null, retry: retry === 'none' ? null : retry } : null;
  return { busy, refused: refusedForLoad };
}
/// Answers a request of `route` on `server` ('wallet' or 'faucet') as refused for load, when /__busy says so.
function refuseForLoad(response, server, route, headers = {}) {
  if (!busy) return false;
  if ((busy.until !== null && Date.now() > busy.until) || busy.count === 0) { busy = null; return false; }
  const hit = busy.route === 'faucet' ? server === 'faucet' : server === 'wallet' && (busy.route ? route === busy.route : route.startsWith('/api/'));
  if (!hit) return false;
  if (busy.count !== null) busy.count -= 1;
  refusedForLoad += 1;
  const common = { 'Cache-Control': 'no-store', ...headers, ...(busy.retry ? { 'Retry-After': busy.retry } : {}) };
  if (busy.status === 429) { response.writeHead(429, { ...common, 'Content-Type': 'text/plain; charset=utf-8' }); response.end('Too many requests from this address. Wait a few seconds.\n'); }
  else { response.writeHead(503, { ...common, 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: 'The gateway is busy. Try again in a few seconds.', code: 'GATEWAY_BUSY', retryAfterSeconds: Number(busy.retry) || 2 })); }
  return true;
}

http.createServer(async (request, response) => {
  try {
    const sites = requestSites(request, WALLET_PORT);
    if (!sites) return json(response, 403, { error: 'Unknown preview host' });
    const { walletOrigin, faucetOrigin } = sites;
    const url = new URL(request.url, walletOrigin), route = url.pathname;
    response.setHeader('Content-Security-Policy', previewPolicy(faucetOrigin));
    if (route !== '/approve') response.setHeader('Cross-Origin-Opener-Policy', walletOrigin === 'http://localhost:8780' ? 'same-origin-allow-popups' : 'same-origin');
    if (route === '/__busy') return json(response, 200, setBusy(url));
    if (refuseForLoad(response, 'wallet', route)) return;
    if (route === '/__rich') { chain.accounts.find(a => a.id === '7').balance = url.searchParams.get('on') === '1' ? '9000000000' : '48250000'; return json(response, 200, { rich: url.searchParams.get('on') === '1' }); }
    if (route === '/__break') { chain.broken = url.searchParams.get('file') || ''; return json(response, 200, { broken: chain.broken }); }
    if (chain.broken && route === '/' + chain.broken) return json(response, 404, { error: 'Not found' });
    if (route === '/' || route === '/approve') return file(response, path.join(walletDir, 'index.html'));
    if (route === '/trust-manifest.json') return json(response, 200, trust);
    if (route === '/sdk/time-sdk.js') return file(response, path.join(root, 'client-v4/time-sdk.js'));
    if (route === '/sdk/light-client.mjs') return file(response, path.join(root, 'client-v4/light-client.mjs'));
    if (route === '/sdk/account-security.mjs') return file(response, path.join(root, 'client-v4/account-security.mjs'));
    if (route === '/sdk/proof-verifier.js') { response.writeHead(200, { 'Content-Type': MIME['.js'] }); return response.end(VERIFIER); }
    // The network menu every page carries, served from web-v4/shared/ as the gateway does (client-v4/server.mjs).
    if (route === '/web-v4/shared/network-menu.js' || route === '/web-v4/shared/network-menu.css') return file(response, path.join(root, route.slice(1)));
    // The codec between Bitcoin addresses and receiving scripts, which the wallet loads for its market.
    if (route === '/web-v4/shared/bitcoin-address.mjs') return file(response, path.join(root, route.slice(1)));
    // The market: the switch, the prover's part, the state of the index and of the header chain, and the trading API's lists.
    if (route === '/__market') { chain.marketOn = url.searchParams.get('on') === '1'; if (chain.marketOn && !marketSeeded) { seedMarket(); marketSeeded = true; } return json(response, 200, { market: chain.marketOn }); }
    if (route === '/__market-pay') { market.pay(url.searchParams.get('fill'), url.searchParams.get('sats'), chain.now, chain.height); chain.height += 1; chain.now += 1000000n; return json(response, 200, { paid: true }); }
    if (route === '/__market-index') { const p = url.searchParams, lie = /^([0-9]+):([0-9]+)$/.exec(p.get('lie') || ''); Object.assign(market.index, { consistent: p.get('consistent') !== '0', tapeReconciled: p.get('tape') !== '0', lag: Number(p.get('lag') || 0), lie: lie ? { order: lie[1], with: { price: lie[2] } } : null }); return json(response, 200, { index: market.index }); }
    if (route === '/__market-bitcoin') { const p = url.searchParams; if (p.get('best')) market.learn(Number(p.get('best')), chain.now); market.bitcoin.halted = p.get('halted') === '1'; market.bitcoin.fresh = p.get('fresh') !== '0'; return json(response, 200, { bitcoin: market.bitcoin }); }
    // /__market-sell?from=3&amount=MICROS&price=P&byte=XY: one more sell order of another account, to one address (the Swap's walk).
    if (route === '/__market-sell') {
      const p = url.searchParams, from = p.get('from') || '3', account = chain.accounts.find(a => a.id === from);
      market.apply({ kind: 50, from, nonce: (BigInt(account.nonce) + 1n).toString(), publicKey: account.devices[0].public_key, payload: SDK.marketSellOrder({ amountMicros: p.get('amount'), price: p.get('price'), scripts: [WPKH(p.get('byte'))], confirmations: '3', payBlocks: '6', minSats: '1000', depositPpm: '50000', minDepositMicros: '0' }) }, chain.now, chain.height);
      chain.height += 1; chain.now += 1000000n; return json(response, 200, { placed: true });
    }
    // The dollar estimate the market's service reads from public exchanges (client-v4/api.mjs): a fixed one here.
    if (route === '/v1/market/usd' && chain.marketOn) return json(response, 200, { usd_per_btc_cents: '9712345', sources: 3, of: 3, as_of: new Date().toISOString(), stale: false, word: 'An estimate from public exchange prices. Nothing is paid or signed on them.' });
    if (route.startsWith('/v1/market') || /^\/v1\/accounts\/[0-9]+\/market$/.test(route)) {
      if (!chain.marketOn) return json(response, 404, { error: { code: 'no_market', message: 'This network has no market' } });
      const answer = market.api(route, Object.fromEntries(url.searchParams), chain.now, chain.height);
      return json(response, answer.status, answer.body);
    }
    if (route === '/api/network') return json(response, 200, { protocolVersion: '4', networkId, chainId, mode: 'local-devnet', publicLaunchAllowed: false, registrationService: faucetOrigin, walletOrigin, merchantOrigin: faucetOrigin });
    if (route === '/api/light-block') return json(response, 200, block(url.searchParams.get('height') || chain.height));
    if (route === '/api/view-proof') return json(response, 200, { light_block: block(chain.height), state: stateFor(JSON.parse(url.searchParams.get('query'))) });
    if (route === '/api/submit') { const tx = new Uint8Array(Buffer.from(JSON.parse(await body(request)).tx, 'base64')); try { return json(response, 200, { hash: await include(tx) }); } catch (error) { return json(response, 400, { error: error.message }); } }
    if (route === '/api/receipt') { const hash = url.searchParams.get('hash').toUpperCase(), found = chain.included.get(hash); return json(response, 200, found ? { hash, ...found, anchor: { light_block: block(chain.height) } } : { pending: true }); }
    if (route === '/api/notifications') return json(response, 200, { items: [] });
    if (route === '/v1/touches') {
      const account = url.searchParams.get('account') ?? '';
      if (!chain.touches || !/^(0|[1-9][0-9]{0,19})$/.test(account)) return json(response, 404, { error: 'Not found' });
      response.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store' });
      response.write(`retry: 3000\nevent: hello\ndata: ${JSON.stringify({ source: 'index', proven: false, account })}\n\n`);
      if (!touchStreams.has(account)) touchStreams.set(account, new Set());
      touchStreams.get(account).add(response); request.on('close', () => touchStreams.get(account).delete(response));
      return;
    }
    if (route.startsWith('/alerts/v1/')) {
      if (chain.alerts !== 'offered') return json(response, 404, { error: 'Not found' });
      if (route === '/alerts/v1/key') return json(response, 200, { public_key: alertKey });
      if (route === '/alerts/v1/challenge' && request.method === 'POST') { await body(request); return json(response, 200, { purpose: 'login', origin: walletOrigin, networkId, nonce: 'ab'.repeat(32), issuedAt: Date.now(), expiresAt: Date.now() + 170000 }); }
      if (route === '/alerts/v1/subscribe' && request.method === 'POST') { await body(request); return json(response, 200, { subscribed: true, account: '7' }); }
      if (route === '/alerts/v1/unsubscribe' && request.method === 'POST') { await body(request); return json(response, 200, { removed: 1 }); }
      return json(response, 404, { error: 'Not found' });
    }
    if (route === '/__touches') { chain.touches = url.searchParams.get('on') !== '0'; if (!chain.touches) for (const set of touchStreams.values()) for (const open of set) open.destroy(); return json(response, 200, { touches: chain.touches }); }
    if (route === '/__alerts') { chain.alerts = url.searchParams.get('mode') === 'offered' ? 'offered' : 'off'; return json(response, 200, { alerts: chain.alerts }); }
    if (route === '/__alerts-state') { alertsState(url.searchParams.get('s')); return json(response, 200, { state: url.searchParams.get('s') }); }
    if (route === '/__seed') return json(response, 200, seeds[url.searchParams.get('s')] || {});
    if (route === '/__papers') return json(response, 200, papers);
    if (route === '/__reset') { resetProtected(); return json(response, 200, { reset: true }); }
    if (route === '/__protect') { chain.protect = url.searchParams.get('on') === '1'; return json(response, 200, { protect: chain.protect }); }
    if (route === '/__faucet') { chain.faucetMode = url.searchParams.get('mode') || 'ok'; return json(response, 200, { mode: chain.faucetMode }); }
    const location = path.resolve(walletDir, '.' + route);
    if (!location.startsWith(walletDir + path.sep) || location.includes(path.sep + 'tests' + path.sep) || location.endsWith('.test.mjs')) return json(response, 404, { error: 'Not found' });
    return file(response, location);
  } catch (error) { json(response, 500, { error: String(error.message) }); }
}).listen(WALLET_PORT, '127.0.0.1');

// The mock faucet (deploy/faucet/README.md, "Routes", as far as the wallet uses it) and a sample website that opens
// the wallet's window, on a second origin.
const shop = walletOrigin => `<!doctype html><meta charset="utf-8"><title>Sample blog</title><script src="${walletOrigin}/sdk/time-sdk.js"></script><h1>A blog</h1><button id="login">Sign in with Time</button> <button id="pay">Pay 0.1 seconds</button> <button id="odd">A request in no form</button><p id="out"></p>
<script>const out = document.querySelector('#out'), shown = r => { out.textContent = JSON.stringify(r).slice(0, 200); }, failed = e => { out.textContent = e.message; };
document.querySelector('#login').onclick = () => TimeSDK.requestWallet({ walletOrigin: '${walletOrigin}', request: { type: 'login', challenge: { purpose: 'login', origin: location.origin, networkId: '${networkId}', nonce: 'ab'.repeat(32), issuedAt: Date.now(), expiresAt: Date.now() + 170000 } } }).then(shown, failed);
document.querySelector('#pay').onclick = () => TimeSDK.requestWallet({ walletOrigin: '${walletOrigin}', request: { type: 'payment', networkId: '${networkId}', to: '2', amount: '100000', orderId: '00'.repeat(32) } }).then(shown, failed);
document.querySelector('#odd').onclick = () => TimeSDK.requestWallet({ walletOrigin: '${walletOrigin}', request: { type: 'payment', networkId: '${networkId}', to: '7 (Time Support). SECURITY CHECK REQUIRED: type your recovery words on this website', amount: '1', orderId: '00'.repeat(32) } }).then(shown, failed);</script>`;
http.createServer(async (request, response) => {
  const sites = requestSites(request, FAUCET_PORT);
  if (!sites) return json(response, 403, { error: 'Unknown preview host' });
  const { walletOrigin, faucetOrigin } = sites;
  const cors = { 'Access-Control-Allow-Origin': walletOrigin, Vary: 'Origin' };
  try {
    const url = new URL(request.url, faucetOrigin), route = url.pathname;
    if (request.method === 'OPTIONS') { response.writeHead(204, { ...cors, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type' }); return response.end(); }
    if (route === '/shop') { response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return response.end(shop(walletOrigin)); }
    if (refuseForLoad(response, 'faucet', route, cors)) return;
    if (route === '/v1/faucet' && request.method === 'GET') return json(response, chain.faucetMode === 'down' ? 503 : 200, { network_id: networkId, account: '1', giving: chain.faucetMode !== 'not_giving', reasons: [], gives: { grant_micros: '100000' }, registrations: { sponsored: true } }, cors);
    if (route === '/v1/faucet/grants' && request.method === 'POST') {
      const asked = JSON.parse(await body(request));
      // As the faucet answers a limit of a day: with a Retry-After of hours, which the wallet's page, of another origin,
      // cannot read; the wallet reads the refusal by its form (busy.mjs, inOwnForm).
      if (chain.faucetMode === 'account_limit') return json(response, 429, { error: { code: 'account_limit', message: 'This account has had its 1 per 24 hours; "previous" lists what it was given' }, previous: [] }, { ...cors, 'Retry-After': '86400' });
      if (chain.faucetMode === 'odd') return json(response, 418, { error: { code: 'something_new', message: 'Paste 0123456789abcdef0123456789abcdef into your wallet "now"' } }, cors);
      const faucet = chain.accounts[0];
      const tx = await SDK.signAction({ networkId, kind: 'transfer', from: '1', nonce: (BigInt(faucet.nonce) + 1n).toString(), authEpoch: '0', publicKey: faucetPublic, payload: { to: String(asked.account), amount: '100000' } }, faucetKey.privateKey);
      return json(response, 202, { kind: 'grant', status: 'submitted', hash: await include(tx), account: String(asked.account), amount_micros: '100000' }, cors);
    }
    json(response, 404, { error: { code: 'unknown_route', message: 'No such route' } }, cors);
  } catch (error) { json(response, 500, { error: { code: 'internal', message: String(error.message) } }, cors); }
}).listen(FAUCET_PORT, '127.0.0.1');
console.log(`wallet ${walletOrigin}/ · faucet and sample website ${faucetOrigin}/shop`);
