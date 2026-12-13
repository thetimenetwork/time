import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { generatePqKeys, pqPin, signPqLogin } from './pqc-lab.mjs';
import { createLoginService, verifyLogin } from './server-auth.mjs';

const sdk = globalThis.TimeSDK;
const origin = 'https://merchant.example', networkId = 'ab'.repeat(32);
const ed = generateKeyPairSync('ed25519');
const publicKey = ed.publicKey.export({ format: 'raw-public' }).toString('hex');
const account = { id: '123', name: 'alice', auth_epoch: '7', devices: [{ public_key: publicKey, can_manage: true, can_spend: true }] };
const state = { network_id: networkId, height: '9', genesis: { genesis_time_micros: '0' }, time_micros: '100', accounts: [account] };
const options = { origin, networkId, verifiedState: async () => ({ verified: true, state }) };
const keys = generatePqKeys(), pin = pqPin(keys);
const required = { ...options, pqLoginPin: () => pin };

function answer(challenge, withPq = true) {
  const message = sdk.loginMessage(challenge, { account, publicKey });
  const bytes = sdk.loginBytes(message);
  const proof = { message, signature: sign(null, bytes, ed.privateKey).toString('hex') };
  if (withPq) proof.pq = signPqLogin(bytes, keys, pin);
  return proof;
}

test('a configured service requires all signatures for the same login and consumes it once', async () => {
  const lookups = [];
  const service = createLoginService({ ...options, pqLoginPin(scope) { lookups.push(scope); return pin; } });
  const { challenge, cookie } = service.issue(), proof = answer(challenge);
  for (const pq of [undefined, null, '', proof.pq.slice(4), proof.pq + ' ']) {
    await assert.rejects(service.finish(cookie, { ...proof, pq }), /Invalid PQ/);
  }
  await assert.rejects(service.finish(cookie, { ...proof, signature: '00'.repeat(64) }), /Invalid login signature/);
  const trailer = Buffer.from(proof.pq, 'base64');
  for (const [offset, error] of [[trailer.length - 1, /SLH-DSA/], [trailer.length - 29792 - 1, /ML-DSA/]]) {
    const changed = Buffer.from(trailer);
    changed[offset] ^= 1;
    await assert.rejects(service.finish(cookie, { ...proof, pq: changed.toString('base64') }), error);
  }
  const other = service.issue();
  await assert.rejects(service.finish(other.cookie, { ...answer(other.challenge, false), pq: proof.pq }), /ML-DSA/);
  const result = await service.finish(cookie, proof);
  assert.equal((await service.current(result.cookie)).account.name, 'alice');
  await assert.rejects(service.finish(cookie, proof), /already consumed/);
  assert.ok(lookups.length > 1);
  for (const scope of lookups) assert.deepEqual(scope, { origin, networkId, publicKey, accountId: '123', authEpoch: '7' });
});

test('only trusted configuration can supply a pin and the chain must still verify the account', async () => {
  const { challenge } = createLoginService(required).issue();
  const proof = { ...answer(challenge), pqLoginPin: pin, pqPin: pin };
  const request = { ...required, challenge, proof };
  assert.equal((await verifyLogin(request)).account.name, 'alice');
  for (const pqLoginPin of [undefined, null, false, pin]) {
    assert.throws(() => createLoginService({ ...options, pqLoginPin }), /Invalid PQ login policy/);
    await assert.rejects(verifyLogin({ ...request, pqLoginPin }), /Invalid PQ login policy/);
  }
  for (const pqLoginPin of [() => undefined, () => pin.slice(1), () => { throw Error('unavailable'); }]) {
    await assert.rejects(verifyLogin({ ...request, pqLoginPin }), /No trusted PQ login pin/);
  }
  await assert.rejects(verifyLogin({ ...request, pqLoginPin: () => 'aa'.repeat(64) }), /pin mismatch/);
  await assert.rejects(verifyLogin({ ...request, verifiedState: async () => ({ verified: false, state }) }), /verification unavailable/);
  await assert.rejects(verifyLogin({ ...request, verifiedState: async () => ({ verified: true, state: { ...state, accounts: [] } }) }), /revoked/);
});

test('a challenge that expires while reading the ledger cannot open a session', async () => {
  let time = Date.now();
  const ttlMs = 180000;
  const service = createLoginService({
    ...required, ttlMs, now: () => time,
    verifiedState: async () => { time += ttlMs; return { verified: true, state }; },
  });
  const { challenge, cookie } = service.issue();
  await assert.rejects(service.finish(cookie, answer(challenge)), /challenge expired during verification/);
});

test('pin rotation during a verified read or removal during a local check ends the session', async () => {
  let local = pin;
  const service = createLoginService({ ...options, pqLoginPin: () => local });
  const login = async () => {
    const issued = service.issue();
    return (await service.finish(issued.cookie, answer(issued.challenge))).cookie;
  };
  const cookie = await login();
  const reading = service.current(cookie);
  local = pqPin(generatePqKeys());
  assert.equal(await reading, null);
  local = pin;
  assert.equal(service.session(cookie), null);
  const next = await login();
  local = undefined;
  assert.equal(service.session(next), null);
  local = pin;
  assert.equal(await service.current(next), null);
});

test('legacy services keep Ed25519 login while a new required service accepts no old session or unsigned upgrade', async () => {
  const legacy = createLoginService(options), hybrid = createLoginService(required);
  const issued = legacy.issue(), proof = answer(issued.challenge, false);
  const { cookie } = await legacy.finish(issued.cookie, proof);
  assert.equal((await legacy.current(cookie)).account.name, 'alice');
  assert.equal(await hybrid.current(cookie), null);
  await assert.rejects(hybrid.finish(issued.cookie, proof), /challenge expired/);
  const fresh = hybrid.issue();
  await assert.rejects(hybrid.finish(fresh.cookie, answer(fresh.challenge, false)), /Invalid PQ/);
});
