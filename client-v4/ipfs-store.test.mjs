// What the content service keeps (ipfs-store.mjs): the blocks of files, who holds which file, the limits, letting go
// and the clean-up, the operator's removals, and that a restart reads it all back from the bucket.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMemoryStore } from './s3-store.mjs';
import { createContentStore, Refusal, LIMITS, HOLDER } from './ipfs-store.mjs';
import { importFile, readFile } from './ipfs-unixfs.mjs';
import { parseCid } from './ipfs-cid.mjs';

/// A small cut, so that files of several pieces are quick: pieces of 1000 bytes, 8 links.
const SMALL = Object.freeze({ name: 'test', chunkBytes: 1000, maxLinks: 8 });
const LIMIT = Object.freeze({ maxFileBytes: 8000, accountBytes: 12000, accountFiles: 4, totalBytes: 30000 });
const pattern = (length, seed = 0) => { const out = new Uint8Array(length); for (let i = 0; i < length; i++) out[i] = (i * 7 + seed) % 251; return out; };
const keys = (objects, prefix) => [...objects.objects.keys()].filter((key) => key.startsWith(prefix)).sort();
const refused = (status, pattern) => (error) => { assert.ok(error instanceof Refusal, String(error)); assert.equal(error.status, status); if (pattern) assert.match(error.message, pattern); return true; };
function lab(options = {}) {
  const objects = options.objects ?? createMemoryStore();
  let clock = options.at ?? 1_800_000_000_000;
  const store = createContentStore({ objects, limits: LIMIT, profile: SMALL, now: () => clock, ...options.store });
  return { objects, store, tick: (ms) => { clock += ms; } };
}

test('a file is kept as its blocks, with one marker from the account\'s side and one from the file\'s', async () => {
  const { objects, store } = lab();
  const content = pattern(2500), file = await importFile(content, SMALL);
  const taken = await store.addFile('5', content, { expected: file.cid });
  assert.deepEqual(taken, { cid: file.cid, size: 2500, pieces: 3, added: true });
  // A block is kept under the CID it was made with.
  assert.deepEqual(keys(objects, 'b/'), file.blocks.map((block) => `b/${block.cid}`).sort());
  assert.deepEqual(keys(objects, 'p/'), [`p/5/${file.cid}-2500-1800000000`]);
  assert.deepEqual(keys(objects, 'c/'), [`c/${file.cid}/5`]);
  assert.equal(objects.objects.get(`p/5/${file.cid}-2500-1800000000`).length, 0);
  // What the store hands back is what was sent, block by block.
  assert.deepEqual(await readFile(file.cid, (cid) => store.block(cid)), content);
  assert.deepEqual(await store.usageOf('5'), { bytes: 2500, files: 1 });
  assert.deepEqual(store.total(), { bytes: 2500, files: 1 });
  // The same file again: nothing is added, and nothing counted twice.
  assert.deepEqual(await store.addFile('5', content), { cid: file.cid, size: 2500, pieces: 3, added: false });
  assert.deepEqual(await store.usageOf('5'), { bytes: 2500, files: 1 });
  // Another account holds the same file: the blocks are there once, the markers twice.
  assert.equal((await store.addFile('6', content)).added, true);
  assert.equal(keys(objects, 'b/').length, 4);
  assert.deepEqual((await store.holdersOf(file.cid)).accounts, ['5', '6']);
  assert.deepEqual(store.total(), { bytes: 5000, files: 2 });
  // A file of one piece is one block.
  const small = await store.addFile('5', pattern(10, 3));
  assert.equal(small.pieces, 1); assert.match(small.cid, /^bafkrei/);
  assert.equal(keys(objects, 'b/').length, 5);
});

test('bytes are taken under their own name only', async () => {
  const { objects, store } = lab();
  const content = pattern(1500), file = await importFile(content, SMALL), other = await importFile(pattern(1500, 1), SMALL);
  await assert.rejects(store.addFile('5', content, { expected: other.cid }), (error) => refused(422, /not the one named/)(error) && error.cid === file.cid);
  assert.equal(objects.objects.size, 0);
  await assert.rejects(store.addFile('5', 'text'), refused(400));
  for (const who of ['', '05', 'alice', '-1', '5/x', 'OPERATOR', '123456789012345678901']) { assert.ok(!HOLDER.test(who), who); await assert.rejects(store.addFile(who, content), refused(400, /Not an account/)); }
});

test('the limits: one file, the files of one account, their number, and everything together', async () => {
  const { store } = lab();
  await assert.rejects(store.addFile('5', pattern(8001)), refused(413, /at most 8000 bytes/));
  await store.addFile('5', pattern(8000));
  await assert.rejects(store.addFile('5', pattern(4001, 1)), refused(507, /at most 12000 bytes here, and this one holds 8000/));
  await store.addFile('5', pattern(4000, 1));
  // The number of files, with small ones.
  for (let i = 0; i < 4; i++) await store.addFile('6', pattern(10, i));
  await assert.rejects(store.addFile('6', pattern(10, 9)), refused(507, /at most 4 files/));
  // A file the account holds already is no new file: taking it again is not refused.
  assert.equal((await store.addFile('6', pattern(10, 0))).added, false);
  // Everything together: 12040 held; 30000 at most.
  await store.addFile('7', pattern(8000, 2)); await store.addFile('8', pattern(8000, 3));
  await assert.rejects(store.addFile('9', pattern(2000, 4)), refused(507, /This service is full/));
  await store.addFile('9', pattern(1960, 4));
  assert.deepEqual(store.total(), { bytes: 30000, files: 9 });
  // The operator's own files are bounded by the whole only.
  const roomy = lab({ store: { limits: { ...LIMIT, totalBytes: 100000 } } });
  for (let i = 0; i < 6; i++) await roomy.store.addFile('operator', pattern(8000, i));
  assert.deepEqual(await roomy.store.usageOf('operator'), { bytes: 48000, files: 6 });
  assert.deepEqual({ ...LIMITS }, { maxFileBytes: 16777216, accountBytes: 67108864, accountFiles: 200, totalBytes: 21474836480 });
  assert.throws(() => createContentStore({ objects: createMemoryStore(), limits: { ...LIMIT, accountFiles: 0 } }), /positive whole number/);
  assert.throws(() => createContentStore({ objects: createMemoryStore(), profile: SMALL, limits: { ...LIMIT, maxFileBytes: 8001 } }), /one level of links/);
});

test('a file is kept while somebody holds it; the clean-up deletes what nobody needs, and never a shared piece', async () => {
  const { objects, store } = lab();
  // Two files that share their first piece, and a file of one block that IS that piece.
  const shared = pattern(1000), a = new Uint8Array(2500), b = new Uint8Array(1800);
  a.set(shared); a.set(pattern(1500, 1), 1000); b.set(shared); b.set(pattern(800, 2), 1000);
  const fileA = await store.addFile('5', a), fileB = await store.addFile('5', b), piece = await store.addFile('6', shared);
  // 4 + 3 + 1 blocks, of which the first piece is one and the same: 6.
  assert.equal(keys(objects, 'b/').length, 6);
  assert.deepEqual(await store.collect(), { kept: 6, deleted: 0, bytes: 0 });
  // Letting go removes the markers at once and no block.
  assert.equal(await store.letGo('5', fileA.cid), true);
  assert.equal(await store.letGo('5', fileA.cid), false);
  assert.deepEqual(keys(objects, 'c/'), [`c/${fileB.cid}/5`, `c/${piece.cid}/6`].sort());
  assert.equal(keys(objects, 'b/').length, 6);
  assert.deepEqual(await store.usageOf('5'), { bytes: 1800, files: 1 });
  // The clean-up deletes the root of A and its two own pieces; the shared piece stays.
  assert.deepEqual(await store.collect(), { kept: 3, deleted: 3, bytes: 1500 + (await importFile(a, SMALL)).blocks[0].bytes.length });
  assert.deepEqual(await readFile(fileB.cid, (cid) => store.block(cid)), b);
  assert.equal(await store.block(parseCid(fileA.cid)), null);
  // B goes: its root and its own piece go, the shared piece stays for the account that holds it as a file.
  await store.letGo('5', fileB.cid);
  assert.equal((await store.collect()).deleted, 2);
  assert.deepEqual(await readFile(piece.cid, (cid) => store.block(cid)), shared);
  await store.letGo('6', piece.cid);
  assert.deepEqual(await store.collect(), { kept: 0, deleted: 1, bytes: 1000 });
  assert.equal(objects.objects.size, 0);
  assert.deepEqual(store.total(), { bytes: 0, files: 0 });
});

test('a clean-up that cannot read the root of a held file deletes nothing', async () => {
  const { objects, store } = lab();
  const held = await store.addFile('5', pattern(2500)), loose = await store.addFile('6', pattern(2500, 1));
  await store.letGo('6', loose.cid);
  const rootKey = `b/${held.cid}`;
  objects.objects.set(rootKey, Uint8Array.from([1, 2, 3]));
  await assert.rejects(store.collect(), /cannot be read: nothing was deleted/);
  assert.equal(keys(objects, 'b/').length, 8);
});

test('the operator removes a file: nobody holds it, its blocks go, and it is not taken again until allowed', async () => {
  const { objects, store } = lab();
  const content = pattern(2500), file = await store.addFile('5', content);
  await store.addFile('6', content); await store.addFile('6', pattern(100, 7));
  assert.equal(store.removed(file.cid), null);
  assert.deepEqual(await store.removeFile(file.cid, 'reported'), { accounts: 2, blocks: 4 });
  assert.deepEqual(store.removed(file.cid), { at: '2027-01-15T08:00:00.000Z', reason: 'reported' });
  assert.deepEqual(keys(objects, 'x/'), [`x/${file.cid}`]);
  assert.deepEqual(keys(objects, 'c/').length, 1);
  assert.deepEqual(await store.usageOf('5'), { bytes: 0, files: 0 });
  assert.deepEqual(await store.usageOf('6'), { bytes: 100, files: 1 });
  assert.deepEqual(store.total(), { bytes: 100, files: 1 });
  await assert.rejects(store.addFile('7', content), refused(451, /removed this file/));
  assert.equal(keys(objects, 'b/').length, 1);
  await assert.rejects(store.removeFile(file.cid, 'x'.repeat(201)), refused(400));
  assert.equal(await store.allowAgain(file.cid), true);
  assert.equal(await store.allowAgain(file.cid), false);
  assert.equal((await store.addFile('7', content)).added, true);
});

test('a service that starts again reads from the bucket what was held and what was removed', async () => {
  const first = lab();
  const kept = await first.store.addFile('5', pattern(2500)), gone = await first.store.addFile('6', pattern(700, 1));
  await first.store.addFile('5', pattern(300, 2));
  await first.store.removeFile(gone.cid, 'gone');
  const second = lab({ objects: first.objects });
  assert.equal(second.store.total(), null);
  await second.store.load();
  assert.deepEqual(second.store.total(), { bytes: 2800, files: 2 });
  assert.deepEqual(await second.store.usageOf('5'), { bytes: 2800, files: 2 });
  assert.equal(second.store.removed(gone.cid).reason, 'gone');
  await assert.rejects(second.store.addFile('9', pattern(700, 1)), refused(451));
  assert.deepEqual(await readFile(kept.cid, (cid) => second.store.block(cid)), pattern(2500));
});

test('the files of an account are listed in the order of their names, page after page; an account that holds none has none', async () => {
  const { store, tick } = lab({ store: { limits: { ...LIMIT, accountFiles: 100 } } });
  const added = [];
  for (let i = 0; i < 7; i++) { added.push((await store.addFile('5', pattern(20 + i, i))).cid); tick(1000); }
  const sorted = [...added].sort();
  const first = await store.filesOf('5', { limit: 3 });
  assert.deepEqual(first.files.map((file) => file.cid), sorted.slice(0, 3)); assert.equal(first.more, true);
  const second = await store.filesOf('5', { limit: 3, after: sorted[2] });
  assert.deepEqual(second.files.map((file) => file.cid), sorted.slice(3, 6));
  const third = await store.filesOf('5', { limit: 3, after: sorted[5] });
  assert.deepEqual(third.files.map((file) => file.cid), sorted.slice(6)); assert.equal(third.more, false);
  const one = first.files[0], index = added.indexOf(one.cid);
  assert.deepEqual(one, { cid: one.cid, size: 20 + index, added: new Date(1_800_000_000_000 + index * 1000).toISOString() });
  assert.deepEqual(await store.filesOf('77'), { files: [], more: false });
  assert.deepEqual(await store.holdersOf(added[0]), { accounts: ['5'], more: false });
  await assert.rejects(store.filesOf('5', { after: 'nonsense' }));
  await assert.rejects(store.filesOf('x'), refused(400));
});

test('changes run one after the other: files sent at the same moment do not pass a limit together', async () => {
  const { store } = lab();
  const results = await Promise.allSettled([0, 1, 2, 3, 4, 5].map((i) => store.addFile('5', pattern(4000, i))));
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 3);
  assert.ok(results.filter((result) => result.status === 'rejected').every((result) => result.reason.status === 507));
  assert.deepEqual(await store.usageOf('5'), { bytes: 12000, files: 3 });
  assert.deepEqual(store.total(), { bytes: 12000, files: 3 });
});

test('a removed file is not taken again as a piece of another file either', async () => {
  const { store } = lab();
  const reported = pattern(1000, 3), file = await store.addFile('5', reported);
  await store.removeFile(file.cid, 'reported');
  // The same thousand bytes as the second piece of a longer file.
  const carrier = new Uint8Array(2000); carrier.set(pattern(1000, 9)); carrier.set(reported, 1000);
  await assert.rejects(store.addFile('6', carrier), refused(451, /or a piece of it/));
  await store.allowAgain(file.cid);
  assert.equal((await store.addFile('6', carrier)).added, true);
});

test('the marker of the account says who holds a file; the clean-up puts the index right from it, both ways', async () => {
  const { objects, store } = lab();
  const one = await store.addFile('5', pattern(2500)), two = await store.addFile('6', pattern(300, 1));
  // An index entry with no marker behind it (a letting go that stopped half way), and a marker whose index entry is
  // missing (a taking that stopped half way).
  objects.objects.set(`c/${one.cid}/77`, new Uint8Array(0));
  objects.objects.delete(`c/${two.cid}/6`);
  assert.deepEqual((await store.holdersOf(one.cid)).accounts, ['5', '77']);
  assert.deepEqual((await store.holdersOf(two.cid)).accounts, []);
  assert.deepEqual(await store.collect(), { kept: 5, deleted: 0, bytes: 0 });
  assert.deepEqual((await store.holdersOf(one.cid)).accounts, ['5']);
  assert.deepEqual((await store.holdersOf(two.cid)).accounts, ['6']);
  // A file that only the index named is held by nobody: its blocks go.
  const ghost = await store.addFile('8', pattern(900, 4));
  objects.objects.delete(keys(objects, 'p/8/')[0]);
  assert.deepEqual(await store.collect(), { kept: 5, deleted: 1, bytes: 900 });
  assert.deepEqual((await store.holdersOf(ghost.cid)).accounts, []);
  assert.deepEqual(await store.usageOf('8'), { bytes: 0, files: 0 });
  assert.deepEqual(store.total(), { bytes: 2800, files: 2 });
});

test('what waits to be deleted is counted until a clean-up, and a held file whose root is gone stops the clean-up', async () => {
  const { objects, store } = lab();
  assert.equal(store.waiting(), 0);
  const big = await store.addFile('5', pattern(2500)), shared = await store.addFile('5', pattern(600, 1));
  await store.addFile('6', pattern(600, 1));
  // Let go by one of two holders: nothing waits. By the last holder: the file's blocks do, its root with them.
  await store.letGo('5', shared.cid);
  assert.equal(store.waiting(), 0);
  await store.letGo('5', big.cid);
  const root = objects.objects.get(`b/${big.cid}`).length;
  assert.equal(store.waiting(), 2500 + root);
  assert.deepEqual(await store.collect(), { kept: 1, deleted: 4, bytes: 2500 + root });
  assert.equal(store.waiting(), 0);
  // A held file of several pieces whose root is not in the bucket: nothing is deleted, and the clean-up says why.
  const held = await store.addFile('7', pattern(2500, 5)), loose = await store.addFile('8', pattern(400, 6));
  await store.letGo('8', loose.cid);
  objects.objects.delete(`b/${held.cid}`);
  await assert.rejects(store.collect(), /is not in the store: nothing was deleted/);
  assert.ok(objects.objects.has(`b/${loose.cid}`));
  // The operator removes the broken file: the clean-up runs again.
  assert.equal((await store.removeFile(held.cid, 'its root is lost')).accounts, 1);
  assert.equal(keys(objects, 'b/').length, 1);
});

test('a list of the store that says it goes on and hands out nothing is not believed', async () => {
  const memory = createMemoryStore();
  const endless = { ...memory, list: async (prefix, options) => (prefix === 'p/' ? { entries: [], more: true } : memory.list(prefix, options)) };
  const store = createContentStore({ objects: endless, limits: LIMIT, profile: SMALL });
  await assert.rejects(store.load(), /hands out nothing/);
});
