import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import {
  countersignPqAction, generatePqKeys, pqPin, pqRegistrationCommitment,
  signPqAction, signPqLogin, verifyPqAction, verifyPqLogin,
} from './pqc-lab.mjs';

const sdk = globalThis.TimeSDK;
const ed = generateKeyPairSync('ed25519');
const keys = generatePqKeys();
const ml = createPublicKey(keys.ml), slh = createPublicKey(keys.slh);
const raw = key => key.export({ format: 'raw-public' });
const pair = Buffer.concat([raw(ml), raw(slh)]);
const pin = pqPin(keys);
const wrongPin = (pin[0] === 'a' ? 'b' : 'a') + pin.slice(1);
const networkId = 'ab'.repeat(32);
const action = {
  networkId, kind: 3, from: '2', nonce: '5', authEpoch: '1',
  publicKey: raw(ed.publicKey).toString('hex'), payload: { to: '3', amount: '11' },
};

function signedInner(value) {
  const body = sdk.buildAction(value);
  return Buffer.concat([body, sign(null, body, ed.privateKey)]);
}

function changed(bytes, index) {
  const out = Buffer.from(bytes);
  out[index] ^= 1;
  return out;
}

// Check the wire independently of the helper's decoder, using the provider directly.
function checkTrailer(bytes, trailer, domain) {
  assert.equal(trailer.length, 37080);
  assert.deepEqual(trailer.subarray(0, 5), Buffer.from('TCPQ1'));
  assert.deepEqual(trailer.subarray(5, 2661), pair);
  const message = Buffer.concat([Buffer.from(domain), pair, bytes]);
  assert.ok(verify(null, message, ml, trailer.subarray(2661, 7288)));
  assert.ok(verify(null, message, slh, trailer.subarray(7288)));
}

test('the device pin and protected registration bind both raw public keys in order', () => {
  assert.equal(pair.length, 2592 + 64);
  assert.equal(pin, createHash('sha512').update('TCDEVNET-PQ-KEYS-V1\0').update(pair).digest('hex'));
  assert.equal(pqRegistrationCommitment('ab'.repeat(32), 'cd'.repeat(64)),
    'd63b162c8662faa8e23ffdd3bec829be12c22f76b406a34fa8317f7cb9a07636');
  assert.notEqual(pqRegistrationCommitment(networkId, pin), pqRegistrationCommitment(networkId, wrongPin));
  for (const bad of [networkId.toUpperCase(), networkId.slice(2), networkId + '00', Buffer.from(networkId)]) {
    assert.throws(() => pqRegistrationCommitment(bad, pin));
  }
  for (const bad of ['AB'.repeat(64), pin.slice(2), pin + '00', pin + '\n', null]) {
    assert.throws(() => pqRegistrationCommitment(networkId, bad));
  }
  assert.throws(() => pqPin({ ml: keys.slh, slh: keys.ml }), /private key/);
});

test('both PQ signatures cover the exact signed SDK action and both public keys', () => {
  const tx = signPqAction(action, ed.privateKey, keys, pin);
  const inner = signedInner(action);
  assert.deepEqual(tx.subarray(0, -37080), inner);
  const trailer = tx.subarray(-37080);
  checkTrailer(inner, trailer, 'TCDEVNET-PQ-ACTION-V1\0');
  assert.deepEqual(verifyPqAction(new Uint8Array(tx), pin, networkId), action);
  assert.throws(() => sdk.decodeAction(tx), /length/);
  assert.throws(() => verifyPqAction(tx, wrongPin, networkId), /pin/);
  assert.throws(() => verifyPqAction(tx, pin, 'bc'.repeat(32)), /network/);
  assert.throws(() => verifyPqAction(tx, pin), /network/);
  assert.throws(() => verifyPqAction(inner, pin, networkId), /length/);
  assert.throws(() => verifyPqAction(Buffer.alloc(524465), pin, networkId), /length/);
  assert.throws(() => verifyPqAction(tx.subarray(0, -1), pin, networkId));
  assert.throws(() => verifyPqAction(Buffer.concat([tx, Buffer.alloc(1)]), pin, networkId));
  for (const [offset, reason] of [[-1, /Ed25519/], [0, /trailer/], [5, /pin/], [2597, /pin/],
    [2661, /ML-DSA/], [7288, /SLH-DSA/]]) {
    assert.throws(() => verifyPqAction(changed(tx, inner.length + offset), pin, networkId), reason);
  }
  // An otherwise valid new Ed25519 signature cannot carry the old PQ approvals.
  for (const delta of [{ nonce: '6' }, { authEpoch: '2' }, { payload: { to: '4', amount: '11' } }]) {
    const other = signedInner({ ...action, ...delta });
    assert.throws(() => verifyPqAction(Buffer.concat([other, trailer]), pin, networkId), /ML-DSA/);
  }
});

test('signers refuse key mismatches, bad external signatures and public relays', () => {
  assert.throws(() => signPqAction({ ...action, publicKey: '00'.repeat(32) }, ed.privateKey, keys, pin), /key mismatch/);
  assert.throws(() => signPqAction(action, ed.privateKey, keys, wrongPin), /pin/);
  const inner = signedInner(action);
  assert.throws(() => countersignPqAction(changed(inner, inner.length - 1), keys, pin), /Ed25519/);
  assert.throws(() => countersignPqAction(Buffer.alloc(524464 - 37080 + 1), keys, pin), /length/);
  assert.throws(() => countersignPqAction(sdk.publicHeadersAction(networkId, ['cd'.repeat(80)]), keys, pin), /relay/);
});

test('a detached PQ login is canonical, bound to the exact SDK challenge and distinct from an action', () => {
  const issuedAt = Date.now();
  const login = {
    purpose: 'login', origin: 'https://app.example', networkId, accountId: action.from,
    authEpoch: action.authEpoch, publicKey: action.publicKey, nonce: 'cd'.repeat(32),
    issuedAt, expiresAt: issuedAt + 120000,
  };
  const bytes = sdk.loginBytes(login);
  const proof = signPqLogin(bytes, keys, pin);
  const trailer = Buffer.from(proof, 'base64');
  checkTrailer(bytes, trailer, 'TCDEVNET-PQ-LOGIN-V1\0');
  assert.equal(verifyPqLogin(bytes, proof, pin), true);
  assert.throws(() => verifyPqLogin(bytes, proof, wrongPin), /pin/);
  assert.throws(() => signPqLogin(bytes, keys, wrongPin), /pin/);
  assert.throws(() => signPqLogin(signedInner(action), keys, pin), /login bytes/);
  assert.throws(() => verifyPqLogin(bytes, proof + '\n', pin), /length/);
  assert.throws(() => verifyPqLogin(bytes, ' ' + proof.slice(1), pin), /encoding/);
  assert.throws(() => verifyPqLogin(bytes, changed(trailer, 7288).toString('base64'), pin), /SLH-DSA/);
  assert.throws(() => verifyPqAction(Buffer.concat([signedInner(action), trailer]), pin, networkId), /ML-DSA/);
  for (const delta of [{ nonce: 'ce'.repeat(32) }, { origin: 'https://other.example' }, { authEpoch: '2' }]) {
    assert.throws(() => verifyPqLogin(sdk.loginBytes({ ...login, ...delta }), proof, pin), /ML-DSA/);
  }
});
