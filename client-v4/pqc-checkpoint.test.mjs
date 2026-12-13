import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createPqLightClient, generatePqKeys, pqPin, signPqCheckpoint } from './pqc-lab.mjs';
import * as verifier from './proof-verifier.mjs';

const fixture = JSON.parse(await readFile(new URL('../verifier-v4/fixtures/dynamic.json', import.meta.url)));
const { trust, blocks, external_checkpoint: replacement } = fixture;
const first = (await verifier.verifyLightUpdate(blocks[0], trust, fixture.now_ms)).checkpoint;
const target = ({ height, block_hash }) => ({ network_id: trust.network_id, chain_id: trust.chain_id, height, block_hash });
const witnesses = Array.from({ length: 3 }, generatePqKeys);
const pins = witnesses.map(pqPin);
const proofs = witnesses.map((keys, i) => signPqCheckpoint(target(first), keys, pins[i]));
const fakeVerifier = {
  verifyTrust: () => ({ ready: true }),
  verifyLightUpdate: () => ({ verified: true, status: 'VERIFIED', checkpoint: first }),
};

function make(options = {}) {
  return createPqLightClient({
    trust: { ...trust, checkpoint: first }, verifier: fakeVerifier, now: () => fixture.now_ms,
    fetchBlock: async height => blocks.find(b => b.signed_header.header.height === height),
    witnessPins: pins, fetchAttestations: async () => proofs,
    ...options,
  });
}

test('the roster is local, immutable and bounded, with strictly over two thirds distinct pairs', async () => {
  for (const witnessPins of [[], [pins[0], pins[0]], ['xx'.repeat(64)], Array(17).fill(pins[0])]) {
    assert.throws(() => make({ witnessPins }));
  }
  const witnessPins = [...pins, '00'.repeat(64)];
  const client = make({ witnessPins, fetchAttestations: async query => {
    assert.deepEqual(query, target(first));
    return proofs;
  } });
  witnessPins.length = 0;
  assert.equal(client.getCheckpoint(), null);
  assert.throws(() => client.getTrust(), /PQ_CHECKPOINT_REQUIRED/);
  assert.equal((await client.ready()).ready, true);
  assert.deepEqual(client.getTrust().checkpoint, first);

  const corrupt = Buffer.from(proofs[2], 'base64');
  corrupt[corrupt.length - 1] ^= 1;
  for (const evidence of [proofs.slice(0, 2), [proofs[0], proofs[1], proofs[1]],
    [...proofs.slice(0, 2), corrupt.toString('base64')], [...proofs, proofs[2]], null]) {
    await assert.rejects(make({ fetchAttestations: async () => evidence }).ready(), /PQ_WITNESS_QUORUM_REQUIRED/);
  }
  await assert.rejects(make({ witnessPins: [pins[0], pins[1], '00'.repeat(64)] }).ready(), /PQ_WITNESS_QUORUM_REQUIRED/);
});

test('witnesses bind the exact network, chain, height and certified hash even with a permissive verifier', async () => {
  const other = 'cd'.repeat(32);
  for (const delta of [{ network_id: other }, { chain_id: trust.chain_id + '-other' },
    { checkpoint: { ...first, height: '2' } }, { checkpoint: { ...first, block_hash: other } }]) {
    const client = make({ trust: { ...trust, checkpoint: first, ...delta } });
    await assert.rejects(client.ready(), /PQ_WITNESS_QUORUM_REQUIRED/);
    assert.equal(client.getCheckpoint(), null);
    assert.throws(() => client.getTrust(), /PQ_CHECKPOINT_REQUIRED/);
  }
  assert.throws(() => signPqCheckpoint({ ...target(first), height: '01' }, witnesses[0], pins[0]));
});

test('the installed verifier still checks blocks, and only witnessed advances persist and resume', async () => {
  let stored;
  const storage = { getItem: () => stored, setItem: (_, value) => { stored = value; } };
  const options = { trust, verifier, storage };
  const missing = make({ ...options, fetchAttestations: async () => [] });
  await assert.rejects(missing.updateTo('1'), /PQ_WITNESS_QUORUM_REQUIRED/);
  assert.equal(stored, undefined);
  const client = make(options);
  assert.deepEqual(await client.updateTo('1'), first);
  const before = stored;
  await assert.rejects(client.updateTo('2'), /PQ_WITNESS_QUORUM_REQUIRED/);
  assert.equal(stored, before);
  assert.deepEqual(client.getCheckpoint(), first);

  const resumed = make({ ...options, fetchAttestations: async () => [] });
  await assert.rejects(resumed.ready(), /PQ_WITNESS_QUORUM_REQUIRED/);
  assert.equal(resumed.getCheckpoint(), null);
  assert.throws(() => resumed.getTrust(), /PQ_CHECKPOINT_REQUIRED/);
  const valid = make(options);
  assert.equal((await valid.ready()).height, first.height);
  const forged = structuredClone(blocks[0]);
  forged.signed_header.header.chain_id += '-other';
  await assert.rejects(valid.updateToBlock(forged), /chain|validator|hash/);
  assert.equal(stored, before);
});

test('expiry is rechecked after loading witnesses and refresh still requires a separate expected hash', async () => {
  let time = fixture.now_ms;
  const slow = make({ verifier, now: () => time, fetchAttestations: async () => {
    time = fixture.refresh_now_ms;
    return proofs;
  } });
  await assert.rejects(slow.ready(), /CHECKPOINT_REFRESH_REQUIRED/);
  assert.equal(slow.getCheckpoint(), null);
  const spoof = make({ verifier, fetchAttestations: async () => { throw Error('CHECKPOINT_REFRESH_REQUIRED'); } });
  await assert.rejects(spoof.importTrustedCheckpoint(replacement, replacement.block_hash), /PQ_WITNESS_QUORUM_REQUIRED/);

  const expired = make({ verifier, now: () => fixture.refresh_now_ms, witnessPins: [pins[0]],
    fetchAttestations: async () => [proofs[0]] });
  await assert.rejects(expired.importTrustedCheckpoint(replacement, first.block_hash), /INDEPENDENT_CHECKPOINT_HASH_REQUIRED/);
  await assert.rejects(expired.importTrustedCheckpoint(replacement, replacement.block_hash), /PQ_WITNESS_QUORUM_REQUIRED/);
  const fresh = signPqCheckpoint(target(replacement), witnesses[0], pins[0]);
  const refreshed = make({ verifier, now: () => fixture.refresh_now_ms, witnessPins: [pins[0]],
    fetchAttestations: async () => [fresh] });
  assert.deepEqual(await refreshed.importTrustedCheckpoint(replacement, replacement.block_hash), replacement);
  await assert.rejects(refreshed.importTrustedCheckpoint(first, first.block_hash), /CHECKPOINT_ROLLBACK/);
  assert.deepEqual(refreshed.getCheckpoint(), replacement);
});
