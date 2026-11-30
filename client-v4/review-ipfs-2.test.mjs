// Review of the content service (commit 1eae3a7), part 2: what is kept (ipfs-store.mjs) and the S3 client
// (s3-store.mjs).
//
// EVERY TEST IN THIS FILE FAILED ON THE CODE AS IT WAS AT THAT COMMIT: each one states what the store should do and
// showed that it did not. The service's side is in review-ipfs-1.test.mjs. The defects are corrected since, and the
// tests stay as the reviewer wrote them, except for the name of a block in review 15: a block is now kept under its
// CID (the correction of review 1), and the test must hold the read of that block back, not of another key.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMemoryStore, createS3Store } from './s3-store.mjs';
import { startFakeS3 } from './s3-test-kit.mjs';
import { createContentStore, Refusal, LIMITS } from './ipfs-store.mjs';
import { importFile, readFile, PROFILE } from './ipfs-unixfs.mjs';
import { parseCid, toHex } from './ipfs-cid.mjs';

const SMALL = Object.freeze({ name: 'test', chunkBytes: 1000, maxLinks: 8 });
const LIMIT = Object.freeze({ maxFileBytes: 8000, accountBytes: 12000, accountFiles: 4, totalBytes: 30000 });
const pattern = (length, seed = 0) => { const out = new Uint8Array(length); for (let i = 0; i < length; i++) out[i] = (i * 7 + seed) % 251; return out; };
const keys = (memory, prefix) => [...memory.objects.keys()].filter((key) => key.startsWith(prefix)).sort();
const blockBytes = (memory) => keys(memory, 'b/').reduce((sum, key) => sum + memory.objects.get(key).length, 0);
const outcome = (promise) => promise.then((value) => ({ value }), (error) => ({ error }));
const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
/// A content store over a store in memory, with something between the two when `wrap` is given.
function lab({ wrap, ...options } = {}) {
  const memory = createMemoryStore(), objects = wrap ? wrap(memory) : memory;
  const store = createContentStore({ objects, limits: LIMIT, profile: SMALL, now: () => 1_800_000_000_000, ...options });
  return { memory, objects, store };
}
/// A store that fails where it is told to: `failing.put` and `failing.remove` are tests of a key. With `applied`,
/// the change is made and the failure comes after it, as when the store's answer is lost on the way back.
const flaky = (failing) => (memory) => ({
  ...memory,
  put: async (key, bytes, options) => { if (failing.put?.(key)) { if (failing.applied) await memory.put(key, bytes, options); throw new Error('The store did not answer (PUT): TimeoutError'); } return memory.put(key, bytes, options); },
  remove: async (key) => { if (failing.remove?.(key)) { if (failing.applied) await memory.remove(key); throw new Error('The store did not answer (DELETE): TimeoutError'); } return memory.remove(key); },
});

// ---------------------------------------------------------------------------------------------------------------
// 11. What an account holds is read outside the line of changes, and written back over what a change just wrote.
//
// ipfs-store.mjs:95-102: `usageOf` lists the account's markers and then sets the cached count. Inside a change that is
// safe; but the service calls it outside the line too (ipfs-service.mjs:186, for every `POST` and `GET /v1/session`).
// A list that was asked before a file was taken and answered after it puts the OLD count back: the file just taken
// is not counted, for as long as the process runs. The count is asked from the bucket when the process has just
// started and after the operator removed a file of the account (ipfs-store.mjs:186 forgets the count), so those are
// the moments.
test('review 11: a count of what an account holds that was asked before a file was taken does not undo the count of that file', async () => {
  let gate = null;
  const { store } = lab({ limits: { ...LIMIT, accountFiles: 1 }, wrap: (memory) => ({ ...memory, list: async (prefix, options) => { const page = await memory.list(prefix, options); if (gate && prefix === 'p/5/') { const wait = gate.promise; gate = null; await wait; } return page; } }) });
  await store.load();
  gate = Promise.withResolvers();
  const release = gate.resolve;
  // A sign-in asks what account 5 holds; the store's answer (nothing yet) is slow to arrive.
  const asked = store.usageOf('5');
  // Meanwhile the account sends a file, with a session it already had.
  const first = await store.addFile('5', pattern(2500));
  assert.equal(first.added, true);
  release();
  assert.deepEqual(await asked, { bytes: 0, files: 0 });
  const counted = await store.usageOf('5');
  const second = await outcome(store.addFile('5', pattern(2500, 1)));
  assert.ok(counted.files === 1 && second.error instanceof Refusal && second.error.status === 507,
    `account 5 holds one file of 2500 bytes and may hold one; the store now counts ${JSON.stringify(counted)} for it, and a second file was ${second.error ? `refused (${second.error.message})` : 'taken'}`);
});

// ---------------------------------------------------------------------------------------------------------------
// 12. A change that stops half way leaves the two markers, and the counts, disagreeing; nothing puts them right.
//
// ipfs-store.mjs:20 says "a step that failed half way leaves at worst a block for the next clean-up". Three ways in
// which it leaves more than that follow. Each needs one request to the bucket to fail after its retries, which a
// caller cannot force but which a service that runs for months meets.

// 12a. ipfs-store.mjs:128-129: the marker of the file's side (c/) is written, the marker of the account's side (p/)
// is not. Nobody is charged, the account's list does not show the file, `letGo` says the account does not hold it
// (:143-144) and so cannot remove the marker, and the clean-up keeps the blocks for ever because the c/ marker says
// somebody holds them (:207). After a restart the bucket still says so.
test('review 12a: a file whose taking failed half way is not kept for ever on nobody\'s account', async () => {
  const failing = {};
  const { memory, store } = lab({ wrap: flaky(failing) });
  const content = pattern(2500), cid = (await importFile(content, SMALL)).cid;
  failing.put = (key) => key.startsWith('p/');
  await assert.rejects(store.addFile('5', content));
  failing.put = null;
  const usage = await store.usageOf('5'), listed = (await store.filesOf('5')).files.length, holders = (await store.holdersOf(cid)).accounts;
  const letGo = await store.letGo('5', cid);
  const swept = await store.collect();
  assert.ok(usage.files === 1 || keys(memory, 'b/').length === 0,
    `after the failure account 5 is charged ${JSON.stringify(usage)} and lists ${listed} files, yet the file is recorded as held by ${JSON.stringify(holders)}; letting go answers ${letGo}; the clean-up ${JSON.stringify(swept)} keeps its ${keys(memory, 'b/').length} blocks (${blockBytes(memory)} bytes), which no limit counts: ${JSON.stringify(store.total())}`);
});

// 12b. ipfs-store.mjs:129-131: the p/ marker is written but the store's answer is lost. The account holds the file
// (its list shows it, a restart would count it), but the counts in memory were not moved: it is not charged until
// the process starts again, and taking the same file again answers "held already" (:118) without counting it.
test('review 12b: a file that was taken although the store\'s answer was lost is counted against its account', async () => {
  const failing = { applied: true };
  const { store } = lab({ limits: { ...LIMIT, accountFiles: 1 }, wrap: flaky(failing) });
  const content = pattern(2500);
  failing.put = (key) => key.startsWith('p/');
  await assert.rejects(store.addFile('5', content));
  failing.put = null;
  // The account sends it again, as a caller does after an error. (As the code is: "held already", nothing counted.)
  await store.addFile('5', content);
  const listed = (await store.filesOf('5')).files.length, usage = await store.usageOf('5');
  const second = await outcome(store.addFile('5', pattern(2500, 1)));
  assert.ok(usage.files === listed && second.error instanceof Refusal && second.error.status === 507,
    `account 5 holds ${listed} file and may hold one; it is charged ${JSON.stringify(usage)}, the whole service counts ${JSON.stringify(store.total())}, and a second file was ${second.error ? 'refused' : 'taken'}`);
});

// 12c. ipfs-store.mjs:146-147: letting go removes the p/ marker, then fails to remove the c/ marker. The account no
// longer holds the file by its own list, and asking again answers "this account does not hold that file" (:144),
// so the c/ marker is never removed: the clean-up keeps the file's blocks for ever (and the gateway serves them),
// although its only holder let go of it. The counts in memory still charge the account for it.
test('review 12c: a file that its only holder let go of is deleted by the clean-up, also when letting go failed half way once', async () => {
  const failing = {};
  const { memory, store } = lab({ wrap: flaky(failing) });
  const file = await store.addFile('5', pattern(2500));
  failing.remove = (key) => key.startsWith('c/');
  await assert.rejects(store.letGo('5', file.cid));
  failing.remove = null;
  const again = await outcome(store.letGo('5', file.cid));
  const listed = (await store.filesOf('5')).files.length, usage = await store.usageOf('5');
  const swept = await store.collect();
  assert.ok(keys(memory, 'b/').length === 0 && usage.files === 0,
    `account 5 let go of its file (it lists ${listed} files; asking again answers ${JSON.stringify(again.value ?? again.error?.message)}); it is still charged ${JSON.stringify(usage)}, and the clean-up ${JSON.stringify(swept)} keeps the ${keys(memory, 'b/').length} blocks, which the gateway goes on serving`);
});

// ---------------------------------------------------------------------------------------------------------------
// 13. The limits count markers; the bucket holds blocks.
//
// ipfs-store.mjs:148-150: letting go gives the room back at once, while the blocks stay (and stay served) until the
// next clean-up, an hour apart (ipfs-service.mjs:125). An account that takes and lets go in turn fills the bucket
// with as much as it can send in an hour, whatever `account_bytes` and `total_bytes` say: at 6 tokens a round and
// 16 MiB a file, about 50 MiB a second from one address under the default rate limit.
test('review 13: what the bucket holds stays within the limit of the whole service, also when an account takes and lets go in turn', async () => {
  const { memory, store } = lab();
  const sent = [];
  for (let i = 0; i < 12; i++) {
    const content = pattern(8000, i);
    const taken = await outcome(store.addFile('5', content));
    if (taken.error) { assert.ok(taken.error instanceof Refusal && taken.error.status === 507, String(taken.error)); break; }
    sent.push({ cid: taken.value.cid, content });
    assert.equal(await store.letGo('5', taken.value.cid), true);
  }
  let served = 0;
  for (const file of sent) if (await outcome(readFile(file.cid, (cid) => store.block(cid))).then((read) => read.value && Buffer.compare(Buffer.from(read.value), Buffer.from(file.content)) === 0)) served += 1;
  assert.ok(blockBytes(memory) <= LIMIT.totalBytes,
    `the service takes ${LIMIT.totalBytes} bytes in all and ${LIMIT.accountBytes} per account; account 5 holds ${JSON.stringify(await store.usageOf('5'))}, the service counts ${JSON.stringify(store.total())}, and the bucket holds ${blockBytes(memory)} bytes of blocks, from which ${served} files of 8000 bytes are still served`);
});

// ---------------------------------------------------------------------------------------------------------------
// 14. The memory of blocks counts the bytes of a piece and keeps the whole file it was cut from.
//
// ipfs-store.mjs:127 remembers each piece of a file that was just sent as `item.bytes`, which `importFile`
// (ipfs-unixfs.mjs:106) makes as a view (`subarray`) of the whole body. `remember` (:64-69) counts the view's length.
// The pieces of 1 MiB are too large for a memory of 1 MiB and are not kept, but the short last piece is, and with it
// the whole file stays in memory: a few bytes counted, megabytes kept. The README says: "Blocks that were read are
// kept in memory up to 64 MiB." An account that sends files with a short tail, lets go and sends the next (review
// 13) keeps in the service's memory about everything it sent since the last clean-up. Measured in this review with a
// script that is not part of the tests: 40 files of 8 MiB sent and let go in turn by one account, their last pieces
// asked for in between (a fifth of a token each), left 320 MiB held by a memory of blocks of 64 MiB.
test('review 14: the blocks kept in memory keep no more memory than their own bytes', async () => {
  const cacheBytes = 2 ** 20;
  const { store } = lab({ limits: LIMITS, profile: PROFILE, cacheBytes });
  const buffers = new Set();
  let counted = 0;
  for (let i = 0; i < 6; i++) {
    // 2 MiB and a tail of a few bytes.
    const content = new Uint8Array(2 * 2 ** 20 + 8 + i); content.fill(i + 1);
    const file = await importFile(content, PROFILE);
    await store.addFile(String(10 + i), content);
    const tail = await store.block(parseCid(file.blocks.at(-1).cid));
    assert.equal(tail.length, 8 + i);
    counted += tail.length; buffers.add(tail.buffer);
  }
  const kept = [...buffers].reduce((sum, buffer) => sum + buffer.byteLength, 0);
  assert.ok(kept <= cacheBytes, `six last pieces, ${counted} bytes by the count of a memory of ${cacheBytes} bytes, keep ${kept} bytes alive: each is a view of the whole file it came in`);
});

// ---------------------------------------------------------------------------------------------------------------
// 15. A block that was being read while the clean-up deleted it goes back into memory, and is served from there.
//
// ipfs-store.mjs:72-79: `block` asks the bucket and remembers the answer whenever it arrives. The clean-up
// (:219-223) and the operator's removal, which ends with one (:192), delete the object and what memory holds of it
// at that moment; a read that was on its way puts the bytes back afterwards. From then on every request for that
// block is answered from memory (and keeps it fresh), with no look at the bucket: a piece of a file the operator
// removed stays reachable under its own CID until the process is started again.
test('review 15: a block that the clean-up deleted is not served from memory afterwards', async () => {
  let gate = null;
  const first = lab();
  const file = await first.store.addFile('5', pattern(2500)), piece = parseCid((await importFile(pattern(2500), SMALL)).blocks[1].cid);
  // (Since the fix of review 1 a block is kept under its CID, not under its hash.)
  const key = `b/${piece.text}`;
  // The service as it is after a restart (nothing in memory), over the same bucket; one read of the piece is slow.
  const objects = { ...first.memory, get: async (name, options) => { const found = await first.memory.get(name, options); if (gate && name === key) { const wait = gate.promise; gate = null; await wait; } return found; } };
  const store = createContentStore({ objects, limits: LIMIT, profile: SMALL, now: () => 1_800_000_000_000 });
  await store.load();
  gate = Promise.withResolvers();
  const release = gate.resolve;
  const reading = store.block(piece);
  const removed = await store.removeFile(file.cid, 'reported');
  assert.deepEqual(removed, { accounts: 1, blocks: 4 });
  assert.equal(first.memory.objects.has(key), false, 'the bucket no longer holds the piece');
  release();
  await reading;
  const after = await store.block(piece);
  assert.ok(after === null, `the operator removed the file and its ${removed.blocks} blocks; the piece ${piece.text} is still handed out (${after?.length} bytes), from memory`);
});

// ---------------------------------------------------------------------------------------------------------------
// 16. A list that is no list is read as "nothing there", and the clean-up acts on it.
//
// s3-store.mjs:124-131 reads a list answer with two regular expressions and never checks that the body is a
// `ListBucketResult`: a 200 whose body is something else (a proxy's page, an error document, an answer cut short
// before its first entry) is `{ entries: [], more: false }`. The clean-up believes it (ipfs-store.mjs:207): when the
// list of who holds what comes back "empty" and the list of blocks does not, it deletes every block of every file.
test('review 16: an answer to a list that is not a list is refused, and the clean-up deletes nothing on the strength of it', async () => {
  const fake = await startFakeS3();
  try {
    let broken = false;
    // The bucket's answer to one kind of request (the list of c/) is replaced on the way by a page with status 200.
    const fetcher = async (url, init) => (broken && /[?&]prefix=[^&]*c%2F(?:&|$)/.test(String(url)) ? new Response('<html><body><h1>200 OK</h1>Service is starting</body></html>', { status: 200, headers: { 'content-type': 'text/html' } }) : fetch(url, init));
    const objects = createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, prefix: 'net', fetcher, wait: async () => {} });
    const store = createContentStore({ objects, limits: LIMIT, profile: SMALL, now: () => 1_800_000_000_000 });
    const content = pattern(2500), file = await store.addFile('5', content);
    const blocks = () => [...fake.objects.keys()].filter((name) => name.startsWith('net/b/')).length;
    assert.equal(blocks(), 4);
    broken = true;
    const listed = await outcome(objects.list('c/'));
    const swept = await outcome(store.collect());
    broken = false;
    assert.ok(listed.error && blocks() === 4,
      `the list was read as ${JSON.stringify(listed.value)}; the clean-up answered ${JSON.stringify(swept.value ?? swept.error?.message)} and ${4 - blocks()} of the 4 blocks of a file that account 5 holds (${file.cid}) are deleted from the bucket`);
  } finally { await fake.close(); }
});

// ---------------------------------------------------------------------------------------------------------------
// 17. A key with "." or ".." as a part does not read the same in a URL.
//
// s3-store.mjs:15 takes `b/../x` and `..` for keys (and :62 takes `..` for the prefix of a store), "so that a key
// reads the same in a URL, in a signature and in a list" (:10). It does not: `fetch` resolves the dots before it
// sends, so the request goes to another path than the one that was signed (here: out of the store's own prefix). A
// real bucket refuses the signature; the store in memory takes the key as it is. Nothing in the content service
// makes such a key today (deploy/ipfs/start.mjs:74 refuses such a prefix), so this is the client's own promise only.
test('review 17: a key or a prefix with a part of dots is refused, as every other key that reads differently in a URL', async () => {
  const fake = await startFakeS3();
  try {
    const store = createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, prefix: 'net-a', retries: 0 });
    const sent = await outcome(store.put('b/../../net-b/b/x', new Uint8Array(3)));
    const wire = fake.requests.at(-1)?.path ?? null;
    assert.ok(sent.error && /A key is/.test(sent.error.message) && wire === null,
      `put('b/../../net-b/b/x') in the store of prefix net-a ${sent.error ? `failed with "${sent.error.message}"` : 'was accepted'} after a request to ${wire} went out (signed for another path)`);
    assert.throws(() => createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, prefix: '..' }), 'a prefix of dots');
    await assert.rejects(createMemoryStore().put('b/../x', new Uint8Array(1)), /A key is/);
  } finally { await fake.close(); }
});

// ---------------------------------------------------------------------------------------------------------------
// 18. A removal waits in the line behind the clean-up, and the file is served meanwhile.
//
// ipfs-store.mjs:178-181: the record of a removal is written, and `removed()` starts to answer, only when the
// removal's turn comes in the line of changes. The clean-up is in that line (:205) and reads the root of every held
// file of several pieces from the bucket, one after the other (:212), then deletes block by block (:221): on a
// bucket that is nearly full (20 GiB hold up to 20,000 such files) that is minutes, every hour, and a removal runs a
// whole clean-up itself (:192). Until its turn comes the operator's `remove` has changed nothing: the gateway goes
// on answering 200 for the reported file, every upload waits too (and holds one of the four places, so others get
// 503), and `admin.mjs` gives up after ten minutes with the removal still waiting.
test('review 18: a file that the operator removes stops being served at once, also while a clean-up runs', async () => {
  let gate = null;
  const { store } = lab({ wrap: (memory) => ({ ...memory, get: async (key, options) => { if (gate && key.startsWith('b/')) await gate.promise; return memory.get(key, options); } }) });
  const file = await store.addFile('5', pattern(2500));
  gate = Promise.withResolvers();
  // A clean-up is under way: it is reading the root of a held file from the bucket, which takes a while.
  const sweeping = store.collect();
  await sleep(20);
  const removing = store.removeFile(file.cid, 'reported');
  await sleep(100);
  const during = store.removed(file.cid);
  const open = gate; gate = null; open.resolve();
  await sweeping; await removing;
  assert.ok(store.removed(file.cid) !== null, 'the removal is recorded in the end');
  assert.ok(during !== null, 'while the clean-up was reading from the bucket, the removal the operator had asked for was not in force: the gateway would have served the file');
});
