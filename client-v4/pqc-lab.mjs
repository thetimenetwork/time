// Node 26 devnet experiment. The verifier must obtain the pin from trusted policy for
// the account. An Ed25519-only network would accept a stripped inner action.
// Keep the signed bytes for retry. Both PQ schemes use randomized signing.
import { createHash, createPublicKey, generateKeyPairSync, KeyObject, sign, verify } from 'node:crypto';
import { createLightClient } from './light-client.mjs';
import './time-sdk.js';

const sdk = globalThis.TimeSDK;
const ML = 'ml-dsa-87', SLH = 'slh-dsa-sha2-256s';
const ML_PUBLIC = 2592, SLH_PUBLIC = 64, ML_SIGNATURE = 4627, SLH_SIGNATURE = 29792;
const MAGIC = Buffer.from('TCPQ1');
const KEY_DOMAIN = Buffer.from('TCDEVNET-PQ-KEYS-V1\0');
const REGISTER_DOMAIN = Buffer.from('TCDEVNET-PQ-REGISTER-V1\0');
const ACTION_DOMAIN = Buffer.from('TCDEVNET-PQ-ACTION-V1\0');
const LOGIN_DOMAIN = Buffer.from('TCDEVNET-PQ-LOGIN-V1\0');
const CHECKPOINT_DOMAIN = Buffer.from('TCDEVNET-PQ-CHECKPOINT-V1\0');
const SDK_LOGIN_DOMAIN = Buffer.from('TCDEVNET-LOGIN-V1\0');
const KEYS_END = MAGIC.length + ML_PUBLIC + SLH_PUBLIC;
const ML_END = KEYS_END + ML_SIGNATURE;
const TRAILER = ML_END + SLH_SIGNATURE;
const ED_SIGNATURE = 64;
const HEADER = Buffer.byteLength('TCDEVNET-ACTION-V1\0') + 32 + 1 + 24 + 32 + 4;
const MAX_ACTION = HEADER + 512 * 1024 + ED_SIGNATURE; // v5/src/sigcache.rs, including trailer

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export function generatePqKeys() {
  return {
    ml: generateKeyPairSync(ML).privateKey,
    slh: generateKeyPairSync(SLH).privateKey,
  };
}

function publicBytes(key, algorithm, size) {
  check(key instanceof KeyObject && key.type === 'private' && key.asymmetricKeyType === algorithm,
    'Expected a ' + algorithm + ' private key');
  const raw = createPublicKey(key).export({ format: 'raw-public' });
  check(raw.length === size, 'Unexpected public key length');
  return raw;
}

function publicPair({ ml, slh }) {
  return Buffer.concat([publicBytes(ml, ML, ML_PUBLIC), publicBytes(slh, SLH, SLH_PUBLIC)]);
}

function pinOf(pair) {
  return createHash('sha512').update(KEY_DOMAIN).update(pair).digest('hex');
}

export function pqPin(keys) {
  return pinOf(publicPair(keys));
}

export function pqRegistrationCommitment(protectedCommitment, pin) {
  const commitmentBytes = sdk.hexToBytes(protectedCommitment, 32);
  const pinBytes = sdk.hexToBytes(pin, 64);
  return createHash('sha256').update(REGISTER_DOMAIN).update(commitmentBytes).update(pinBytes).digest('hex');
}

// The replacement pair accepts this particular handover. The existing
// spend/recovery quorum and old PQ pair must authorize the entire operation.
export function pqRotationOperation({ networkId, accountId, version, currentPin }, newKeys, newPin) {
  const coordinates = Buffer.alloc(16);
  coordinates.writeBigUInt64BE(BigInt(sdk.decimal(accountId)));
  coordinates.writeBigUInt64BE(BigInt(sdk.decimal(version)), 8);
  const bytes = Buffer.concat([sdk.hexToBytes(networkId, 32), coordinates, sdk.hexToBytes(currentPin, 64)]);
  check(newPin !== currentPin, 'PQ rotation must change the keys');
  const proof = signTrailer(Buffer.from('TCDEVNET-PQ-ROTATE-V1\0'), bytes, newKeys, newPin).toString('base64');
  return { type: 'pqcrotate', proof };
}

function signTrailer(domain, bytes, { ml, slh }, expectedPin) {
  const pair = publicPair({ ml, slh });
  check(pinOf(pair) === expectedPin, 'Post-quantum key pin mismatch');
  const message = Buffer.concat([domain, pair, bytes]);
  const mlSig = sign(null, message, ml), slhSig = sign(null, message, slh);
  check(mlSig.length === ML_SIGNATURE && slhSig.length === SLH_SIGNATURE, 'Unexpected signature length');
  return Buffer.concat([MAGIC, pair, mlSig, slhSig]);
}

function rawPublic(asymmetricKeyType, key) {
  return createPublicKey({ format: 'raw-public', asymmetricKeyType, key });
}

function verifyTrailer(domain, bytes, trailer, expectedPin) {
  check(trailer.length === TRAILER && trailer.subarray(0, MAGIC.length).equals(MAGIC), 'Invalid PQ trailer');
  const pair = trailer.subarray(MAGIC.length, KEYS_END);
  check(pinOf(pair) === expectedPin, 'Post-quantum key pin mismatch');
  const message = Buffer.concat([domain, pair, bytes]);
  const ml = rawPublic(ML, pair.subarray(0, ML_PUBLIC));
  const slh = rawPublic(SLH, pair.subarray(ML_PUBLIC));
  check(verify(null, message, ml, trailer.subarray(KEYS_END, ML_END)), 'Invalid ML-DSA signature');
  check(verify(null, message, slh, trailer.subarray(ML_END)), 'Invalid SLH-DSA signature');
}

function checkActionSize(raw, trailerLength) {
  check(raw instanceof Uint8Array && raw.length >= HEADER + ED_SIGNATURE + trailerLength
    && raw.length <= MAX_ACTION - TRAILER + trailerLength, 'Invalid PQ action length');
}

function verifyInner(inner) {
  const action = sdk.decodeAction(inner);
  check(action.kind !== 40, 'Public header relays do not authorize actions');
  const ed = rawPublic('ed25519', Buffer.from(action.publicKey, 'hex'));
  check(verify(null, inner.subarray(0, -ED_SIGNATURE), ed, inner.subarray(-ED_SIGNATURE)), 'Invalid Ed25519 signature');
  return action;
}

export function signPqAction(action, edKey, keys, expectedPin) {
  check(publicBytes(edKey, 'ed25519', 32).toString('hex') === action.publicKey, 'Ed25519 action key mismatch');
  const body = sdk.buildAction(action);
  return countersignPqAction(Buffer.concat([body, sign(null, body, edKey)]), keys, expectedPin);
}

// The caller must independently approve this exact action and check its signer
// against the network's policy before authorizing an external wallet's bytes.
export function countersignPqAction(signedEdBytes, keys, expectedPin) {
  checkActionSize(signedEdBytes, 0);
  const inner = Buffer.from(signedEdBytes);
  verifyInner(inner);
  return Buffer.concat([inner, signTrailer(ACTION_DOMAIN, inner, keys, expectedPin)]);
}

// Verifies the wire signatures. Authority, nonce, epoch and permissions are state checks.
export function verifyPqAction(raw, expectedPin, expectedNetworkId) {
  checkActionSize(raw, TRAILER);
  const tx = Buffer.from(raw);
  const inner = tx.subarray(0, -TRAILER);
  const action = verifyInner(inner);
  check(action.networkId === expectedNetworkId, 'Wrong PQ action network');
  verifyTrailer(ACTION_DOMAIN, inner, tx.subarray(-TRAILER), expectedPin);
  return action;
}

// Login uses a detached pair in addition to the SDK's Ed25519 login signature.
// The login service separately validates the challenge, authority and Ed25519.
function checkLoginBytes(bytes) {
  check(bytes instanceof Uint8Array && bytes.length > SDK_LOGIN_DOMAIN.length
    && SDK_LOGIN_DOMAIN.equals(bytes.subarray(0, SDK_LOGIN_DOMAIN.length)),
    'Expected SDK login bytes');
}

export function signPqLogin(sdkLoginBytes, keys, expectedPin) {
  checkLoginBytes(sdkLoginBytes);
  return signTrailer(LOGIN_DOMAIN, sdkLoginBytes, keys, expectedPin).toString('base64');
}

export function verifyPqLogin(sdkLoginBytes, base64Trailer, expectedPin) {
  checkLoginBytes(sdkLoginBytes);
  verifyTrailer(LOGIN_DOMAIN, sdkLoginBytes, decodeTrailer(base64Trailer), expectedPin);
  return true;
}

function decodeTrailer(encoded) {
  check(typeof encoded === 'string' && encoded.length === 4 * Math.ceil(TRAILER / 3), 'Invalid PQ trailer length');
  const trailer = Buffer.from(encoded, 'base64');
  check(trailer.toString('base64') === encoded, 'Noncanonical PQ trailer encoding');
  return trailer;
}

// A checkpoint witness uses its own keys and independently verifies finality
// before signing. It must never sign competing hashes for the same height.
function checkpointBytes({ network_id, chain_id, height, block_hash }) {
  sdk.hexToBytes(network_id, 32);
  sdk.hexToBytes(block_hash, 32);
  check(typeof chain_id === 'string' && /^[A-Za-z0-9._-]{1,50}$/.test(chain_id), 'Invalid checkpoint chain ID');
  check(typeof height === 'string' && height.length <= 20 && sdk.decimal(height) !== '0', 'Invalid checkpoint height');
  return Buffer.from(JSON.stringify([network_id, chain_id, height, block_hash]));
}

export function signPqCheckpoint(target, keys, expectedPin) {
  return signTrailer(CHECKPOINT_DOMAIN, checkpointBytes(target), keys, expectedPin).toString('base64');
}

// Additional local trust policy for the lab. Only the signatures come from the
// untrusted callback. Keep the witness roster outside RPC and checkpoint storage.
export function createPqLightClient({ witnessPins, fetchAttestations, verifier, now = Date.now, ...options }) {
  check(Array.isArray(witnessPins) && witnessPins.length >= 1 && witnessPins.length <= 16,
    'Expected 1 to 16 local PQ witness pins');
  const roster = new Set(witnessPins);
  check(roster.size === witnessPins.length, 'Duplicate PQ witness pin');
  for (const pin of roster) sdk.hexToBytes(pin, 64);
  check(typeof fetchAttestations === 'function' && typeof verifier?.verifyTrust === 'function'
    && typeof verifier?.verifyLightUpdate === 'function', 'A local verifier and PQ witness source are required');

  let approved;
  async function requireWitnesses({ network_id, chain_id }, { height, block_hash }) {
    const target = Object.freeze({ network_id, chain_id, height, block_hash });
    const bytes = checkpointBytes(target);
    try {
      const proofs = await fetchAttestations(target);
      check(Array.isArray(proofs) && proofs.length <= roster.size, 'Invalid witness list');
      const seen = new Set();
      for (const proof of proofs) {
        const trailer = decodeTrailer(proof);
        const pin = pinOf(trailer.subarray(MAGIC.length, KEYS_END));
        check(roster.has(pin) && !seen.has(pin), 'Unknown or duplicate witness');
        verifyTrailer(CHECKPOINT_DOMAIN, bytes, trailer, pin);
        seen.add(pin);
      }
      check(seen.size * 3 > roster.size * 2, 'Insufficient verified witnesses');
    } catch (cause) {
      // The base client treats CHECKPOINT_REFRESH_REQUIRED as permission to
      // import a replacement. An untrusted source cannot signal that condition.
      throw new Error('PQ_WITNESS_QUORUM_REQUIRED', { cause });
    }
  }

  async function validTrust(trust, time) {
    const status = await verifier.verifyTrust(trust, time);
    check(status?.ready === true, 'Independent trust verification failed');
    return status;
  }
  const client = createLightClient({ ...options, now, verifier: {
    async verifyTrust(trust, time) {
      approved = undefined;
      const result = await validTrust(trust, time);
      if (!trust.checkpoint) return result;
      await requireWitnesses(trust, trust.checkpoint);
      const current = await validTrust(trust, now()); // the fetch can outlast the trust period
      approved = JSON.stringify(trust.checkpoint);
      return current;
    },
    async verifyLightUpdate(block, trust, time) {
      const result = await verifier.verifyLightUpdate(block, trust, time);
      if (result?.verified !== true || result.status !== 'VERIFIED') return result;
      const next = structuredClone(result);
      await requireWitnesses(trust, next.checkpoint);
      await validTrust(trust, now());
      await validTrust({ ...trust, checkpoint: next.checkpoint }, now());
      approved = JSON.stringify(next.checkpoint);
      return next;
    },
  } });

  // The base client can load a stored checkpoint before running verifyTrust.
  // Its synchronous getters must never expose an unverified initial or stored block.
  const witnessed = checkpoint => checkpoint && JSON.stringify(checkpoint) === approved;
  return Object.freeze({
    ...client,
    // The installed verifier authenticates EVERY supplied key and value
    // against the header's state root. Require exactly the requested pin
    // in the same immutable input, even when the gateway omits a row.
    async verifyPqAccount(proof, accountId) {
      const id = Buffer.alloc(8);
      id.writeBigUInt64BE(BigInt(sdk.decimal(accountId)));
      const key = Buffer.concat([Buffer.from('pqc/v1/'), id]).toString('hex');
      const view = JSON.parse(JSON.stringify(proof));
      await client.updateToBlock(view.light_block);
      const trust = client.getTrust();
      check(witnessed(trust.checkpoint), 'PQ_CHECKPOINT_REQUIRED');
      const result = await verifier.verifyViewProof(view, trust, { ids: [accountId], include_security: true }, now());
      check(result?.verified === true && result.state?.network_id === trust.network_id
        && witnessed(trust.checkpoint) && result.state.accounts.some(row => String(row.id) === accountId)
        && Array.isArray(result.state.config?.pqc_lab_v1) && result.state.config.pqc_lab_v1.length,
      'Expected an authenticated PQ account');
      const entries = view.entries.filter(entry => entry.key_hex === key);
      check(entries.length === 1 && typeof entries[0].value_b64 === 'string', 'Missing PQ account pin');
      const value = Buffer.from(entries[0].value_b64, 'base64');
      const pin = JSON.parse(value.toString('utf8'));
      sdk.hexToBytes(pin, 64);
      check(pin !== '00'.repeat(64) && value.equals(Buffer.from(JSON.stringify(pin))), 'Invalid PQ account pin');
      return { ...result, pqPin: pin };
    },
    getCheckpoint() {
      const checkpoint = client.getCheckpoint();
      return witnessed(checkpoint) ? checkpoint : null;
    },
    getTrust() {
      const trust = client.getTrust();
      check(witnessed(trust.checkpoint), 'PQ_CHECKPOINT_REQUIRED');
      return trust;
    },
  });
}
