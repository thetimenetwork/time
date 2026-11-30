// What the content service keeps, over an object store (s3-store.mjs): the blocks of files, who holds which file,
// and what the operator removed. No database: every fact is one object in the bucket, so a machine that replaces a
// lost one goes on with what the bucket holds.
//
// The keys, under the store's prefix:
//
//   b/CID                         a block: its bytes, under the CID it was made with. A block is never read under
//                                 another name: the bytes of a block that somebody sent as a file of one block are
//                                 not the root of a file, whatever they look like.
//   p/ACCOUNT/CID-SIZE-SECONDS    ACCOUNT holds the file CID: an empty object. SIZE is the file's length in bytes and
//                                 SECONDS when it was taken (Unix time). THIS MARKER IS THE TRUTH of who holds what:
//                                 the limits are counted from it, and a file is kept while one of them names it.
//   c/CID/ACCOUNT                 the same fact from the file's side, an index of the markers above: an empty object.
//                                 One list call tells who holds a file. Every clean-up puts it right.
//   x/CID                         the operator removed this file: a JSON object { at, reason }. It is served to
//                                 nobody and taken from nobody again, alone or as a piece of another file.
//
// A FILE IS KEPT WHILE SOMEBODY HOLDS IT. Letting go of a file removes its markers at once; its blocks are deleted by
// a clean-up (`collect`), which reads every file that is still held, keeps their blocks and deletes the rest. Two
// files that share a piece therefore never lose it while either is held.
//
// THE ROOM IS COUNTED WITH WHAT WAITS TO BE DELETED. The blocks of files nobody holds any more stay in the bucket
// until a clean-up. Their bytes are counted (`waiting`), and a file that would not fit beside them is taken only after
// a clean-up has run: taking and letting go in turn does not fill the bucket past its limit.
//
// A CHANGE THAT STOPS HALF WAY (a request to the bucket that fails after its retries) leaves the counts in memory
// unknown: they are read from the bucket again before they are used. What it leaves in the bucket, the next clean-up
// puts right: a marker of the file's side without its marker of the account's side is removed, the reverse is made
// good, a marker of a removed file is removed, and blocks nobody holds are deleted.
//
// ONE WRITER. Every change runs in one line (`serial`), one after the other, in this process. Two services on one
// prefix of one bucket would break that: a clean-up of one could delete the blocks the other is writing. The service
// claims its data directory for that reason, and a deployment gives each service its own prefix.
import { parseCid, DAG_PB } from './ipfs-cid.mjs';
import { importFile, decodeFileRoot, blockBytesOf, isRootOf, PROFILE } from './ipfs-unixfs.mjs';

/// A request that is refused, with the HTTP status that says how.
export class Refusal extends Error {
  constructor(status, message, extra = {}) { super(message); this.name = 'Refusal'; this.status = status; Object.assign(this, extra); }
}

/// Who can hold a file: an account of the network (its number), or the operator of the service.
export const HOLDER = /^(?:0|[1-9][0-9]{0,19}|operator)$/;
/// What a service takes unless its config says otherwise: one file, all files of one account, how many of them, and
/// everything together.
export const LIMITS = Object.freeze({ maxFileBytes: 16 * 2 ** 20, accountBytes: 64 * 2 ** 20, accountFiles: 200, totalBytes: 20 * 2 ** 30 });

const blockKey = (cid) => `b/${typeof cid === 'string' ? cid : cid.text}`;
const PIN = /^p\/((?:0|[1-9][0-9]{0,19})|operator)\/(b[a-z2-7]{58})-(0|[1-9][0-9]{0,15})-(0|[1-9][0-9]{0,11})$/;
const INDEX = /^c\/(b[a-z2-7]{58})\/((?:0|[1-9][0-9]{0,19})|operator)$/;

/// Every entry under a prefix, page after page. A store that says more follow and hands out nothing is not believed.
async function listAll(objects, prefix) {
  const out = [];
  for (let after; ;) {
    const page = await objects.list(prefix, { after, limit: 1000 });
    out.push(...page.entries);
    if (!page.more) return out;
    if (!page.entries.length) throw new Error('the store says that its list goes on, and hands out nothing');
    after = page.entries[page.entries.length - 1].key;
  }
}

export function createContentStore({ objects, limits = LIMITS, profile = PROFILE, now = Date.now, cacheBytes = 64 * 2 ** 20, log = () => {} }) {
  for (const name of Object.keys(LIMITS)) if (!Number.isSafeInteger(limits[name]) || limits[name] < 1) throw new Error(`limits.${name} is a positive whole number`);
  if (limits.maxFileBytes > profile.chunkBytes * profile.maxLinks) throw new Error('limits.maxFileBytes is above what one level of links holds');
  const usage = new Map(); // account -> { bytes, files }, read from the bucket when it is not known
  const removedFiles = new Map(); // cid -> { at, reason }
  const cache = new Map(); // block key -> bytes, the one used longest ago first
  // `changes` counts the changes that began: a count read from the bucket while one ran is not kept. `sweeps` counts
  // the clean-ups that deleted: a block read from the bucket while one ran is not kept in memory.
  let cached = 0, total = null, waiting = 0, swept = false, changes = 0, sweeps = 0, line = Promise.resolve(), loaded = null;

  /// Runs `work` after every change asked before it.
  function serial(work) { const task = line.then(work); line = task.catch(() => {}); return task; }
  /// After a change that failed half way: what memory says of the account and of the whole is no longer known.
  function forget(account) { if (account !== undefined) usage.delete(account); total = null; }

  function remember(key, bytes) {
    if (bytes.length > cacheBytes / 8) return;
    // The memory keeps bytes of its own: a piece that is a view of a whole file would keep the whole file alive.
    const own = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength ? bytes : bytes.slice();
    if (cache.has(key)) { cached -= cache.get(key).length; cache.delete(key); }
    cache.set(key, own); cached += own.length;
    while (cached > cacheBytes) { const [oldest, value] = cache.entries().next().value; cache.delete(oldest); cached -= value.length; }
  }
  const drop = (key) => { if (cache.has(key)) { cached -= cache.get(key).length; cache.delete(key); } };
  /// The bytes kept for a block, or null. NOT CHECKED: whoever reads a block checks it against its name
  /// (ipfs-unixfs.mjs does), so that a bucket that was tampered with or damaged is never believed.
  async function block(cid) {
    const key = blockKey(cid), hit = cache.get(key);
    if (hit !== undefined) { cache.delete(key); cache.set(key, hit); return hit; }
    const before = sweeps, found = await objects.get(key);
    if (found === null) return null;
    // A block that a clean-up deleted while it was on its way is handed to who asked, and not kept.
    if (sweeps === before) remember(key, found.bytes);
    return found.bytes;
  }

  const pinsUnder = async (prefix) => (await listAll(objects, prefix)).map((entry) => PIN.exec(entry.key)).filter(Boolean).map((pin) => ({ key: pin[0], account: pin[1], cid: pin[2], size: Number(pin[3]), added: Number(pin[4]) }));
  const pinOf = async (account, cid) => (await objects.list(`p/${account}/${cid}-`, { limit: 10 })).entries.map((entry) => PIN.exec(entry.key)).find(Boolean) ?? null;
  const sum = (pins) => ({ bytes: pins.reduce((bytes, pin) => bytes + pin.size, 0), files: pins.length });

  /// What the bucket says at start: what was removed.
  function load() {
    return loaded ??= (async () => {
      for (const entry of await listAll(objects, 'x/')) {
        const cid = entry.key.slice(2);
        if (removedFiles.has(cid)) continue;
        const record = await objects.get(entry.key).then((found) => JSON.parse(new TextDecoder().decode(found.bytes))).catch(() => ({}));
        removedFiles.set(cid, { at: typeof record.at === 'string' ? record.at : null, reason: typeof record.reason === 'string' ? record.reason : '' });
      }
      total = sum(await pinsUnder('p/'));
    })().catch((error) => { loaded = null; throw error; });
  }
  /// What everybody holds together, read from the bucket when it is not known. Inside the line of changes only.
  async function wholeInLine() { if (total === null) total = sum(await pinsUnder('p/')); return total; }
  /// What an account holds, read from the bucket when it is not known. Inside the line of changes only.
  async function usageInLine(account) { if (!usage.has(account)) usage.set(account, sum(await pinsUnder(`p/${account}/`))); return usage.get(account); }
  /// What an account holds, for whoever asks. Outside the line: a count read while a change ran is handed out and not
  /// kept, so that it never stands in place of what the change wrote.
  async function usageOf(account) {
    if (!HOLDER.test(account)) throw new Refusal(400, 'Not an account');
    if (usage.has(account)) return { ...usage.get(account) };
    const before = changes, counted = sum(await pinsUnder(`p/${account}/`));
    if (changes === before && !usage.has(account)) usage.set(account, counted);
    return { ...counted };
  }

  /// Takes a file for `account`. With `expected`, the file must have that CID: a caller says what it sends before it
  /// sends it, and bytes with another name are refused. Returns { cid, size, pieces, added }; `added` is false when
  /// the account already held the file.
  async function addFile(account, bytes, { expected } = {}) {
    if (!HOLDER.test(account)) throw new Refusal(400, 'Not an account');
    if (!(bytes instanceof Uint8Array)) throw new Refusal(400, 'A file is bytes');
    if (bytes.length > limits.maxFileBytes) throw new Refusal(413, `A file is at most ${limits.maxFileBytes} bytes here`);
    const file = await importFile(bytes, profile);
    if (expected !== undefined && expected !== file.cid) throw new Refusal(422, `These bytes are the file ${file.cid}, not the one named`, { cid: file.cid });
    await load();
    return serial(async () => {
      // A removed file is taken from nobody again: not under its name, and not as a piece of another file.
      if (file.blocks.some((item) => removedFiles.has(item.cid))) throw new Refusal(451, 'The operator of this service removed this file, or a piece of it; it is not taken again');
      const pieces = Math.max(1, file.blocks.length - 1);
      if (await pinOf(account, file.cid)) {
        // Held already. The index is written again: a taking that stopped before it is made good by the next one.
        await objects.put(`c/${file.cid}/${account}`, new Uint8Array(0));
        return { cid: file.cid, size: file.size, pieces, added: false };
      }
      // The first file after a start waits for a clean-up: what the bucket holds beyond the held files is not known
      // before one has run.
      if (!swept) await sweep();
      let mine = await usageInLine(account);
      // The operator's own files are bounded by the room of the whole service only.
      if (account !== 'operator') {
        if (mine.files + 1 > limits.accountFiles) throw new Refusal(507, `An account holds at most ${limits.accountFiles} files here. Let go of one first.`);
        if (mine.bytes + file.size > limits.accountBytes) throw new Refusal(507, `An account holds at most ${limits.accountBytes} bytes here, and this one holds ${mine.bytes}. Let go of a file first.`);
      }
      // The room of the whole, with what waits to be deleted: a file that does not fit beside it is taken only after
      // a clean-up has made the room.
      if ((await wholeInLine()).bytes + waiting + file.size > limits.totalBytes) { await sweep(); mine = await usageInLine(account); }
      const whole = await wholeInLine();
      if (whole.bytes + file.size > limits.totalBytes) throw new Refusal(507, 'This service is full');
      changes += 1;
      try {
        // The pieces before the root, so that a root in the bucket has its pieces; then the marker that says who
        // holds the file, and its index.
        for (const item of [...file.blocks.slice(1), file.blocks[0]]) await objects.put(blockKey(item.cid), item.bytes);
        await objects.put(`p/${account}/${file.cid}-${file.size}-${Math.floor(now() / 1000)}`, new Uint8Array(0));
        await objects.put(`c/${file.cid}/${account}`, new Uint8Array(0));
      } catch (error) { forget(account); throw error; }
      usage.set(account, { bytes: mine.bytes + file.size, files: mine.files + 1 });
      total = { bytes: whole.bytes + file.size, files: whole.files + 1 };
      return { cid: file.cid, size: file.size, pieces, added: true };
    });
  }

  /// `account` lets go of a file. Returns whether it held it. The blocks go with a clean-up, if nobody else holds
  /// the file.
  async function letGo(account, cidText) {
    if (!HOLDER.test(account)) throw new Refusal(400, 'Not an account');
    const cid = parseCid(cidText).text;
    await load();
    return serial(async () => {
      const pin = await pinOf(account, cid);
      // Not held. An index left by a letting go that stopped half way goes now.
      if (!pin) { await objects.remove(`c/${cid}/${account}`); return false; }
      const size = Number(pin[3]);
      changes += 1;
      try {
        await objects.remove(pin[0]);
        await objects.remove(`c/${cid}/${account}`);
        // Nobody else holds it: its blocks wait for a clean-up, and are counted until then.
        if (!(await objects.list(`c/${cid}/`, { limit: 1 })).entries.length) waiting += blockBytesOf(size, profile);
      } catch (error) { forget(account); throw error; }
      if (usage.has(account)) { const mine = usage.get(account); usage.set(account, { bytes: Math.max(0, mine.bytes - size), files: Math.max(0, mine.files - 1) }); }
      if (total !== null) total = { bytes: Math.max(0, total.bytes - size), files: Math.max(0, total.files - 1) };
      return true;
    });
  }

  /// The files an account holds, in the order of their CIDs: { files: [{ cid, size, added }], more }.
  async function filesOf(account, { after, limit = 100 } = {}) {
    if (!HOLDER.test(account)) throw new Refusal(400, 'Not an account');
    if (after !== undefined) parseCid(after);
    // After the CID a marker goes on with "-" and digits; "z" sorts after every digit, so the list goes on after
    // every marker of the file `after`.
    const page = await objects.list(`p/${account}/`, { after: after === undefined ? undefined : `p/${account}/${after}-z`, limit });
    const files = page.entries.map((entry) => PIN.exec(entry.key)).filter(Boolean).map((pin) => ({ cid: pin[2], size: Number(pin[3]), added: new Date(Number(pin[4]) * 1000).toISOString() }));
    return { files, more: page.more };
  }
  /// Who holds a file: up to `limit` accounts, and whether there are more.
  async function holdersOf(cidText, { limit = 100 } = {}) {
    const cid = parseCid(cidText).text;
    const page = await objects.list(`c/${cid}/`, { limit });
    return { accounts: page.entries.map((entry) => entry.key.slice(`c/${cid}/`.length)).filter((account) => HOLDER.test(account)), more: page.more };
  }

  /// The operator removes a file. FROM THIS CALL ON it is served to nobody (`removed` answers at once, also while a
  /// clean-up runs); then, in its turn in the line: nobody holds it any more, it is taken from nobody again, and its
  /// blocks are deleted (those no other held file needs). Returns { accounts, blocks }.
  async function removeFile(cidText, reason = '') {
    const cid = parseCid(cidText).text;
    if (typeof reason !== 'string' || reason.length > 200) throw new Refusal(400, 'A reason is at most 200 characters');
    const record = { at: new Date(now()).toISOString(), reason };
    removedFiles.set(cid, record);
    await load();
    removedFiles.set(cid, record);
    return serial(async () => {
      changes += 1;
      await objects.put(`x/${cid}`, new TextEncoder().encode(JSON.stringify(record)), { type: 'application/json' });
      const holders = (await listAll(objects, `c/${cid}/`)).map((entry) => INDEX.exec(entry.key)).filter(Boolean).map((found) => found[2]);
      // The clean-up takes the markers of a removed file away, whoever holds it, and deletes its blocks.
      forget();
      for (const account of holders) usage.delete(account);
      const done = await sweep();
      return { accounts: holders.length, blocks: done.deleted };
    });
  }
  /// The operator takes a removal back: the file can be taken again (it is not brought back).
  async function allowAgain(cidText) {
    const cid = parseCid(cidText).text;
    await load();
    return serial(async () => { await objects.remove(`x/${cid}`); return removedFiles.delete(cid); });
  }

  /// The clean-up, inside the line of changes. Both lists of markers are read whole before anything is changed, and a
  /// list or a root that cannot be read ends it with nothing deleted.
  async function sweep() {
    const pins = await pinsUnder('p/'), index = (await listAll(objects, 'c/')).map((entry) => INDEX.exec(entry.key)).filter(Boolean).map((found) => ({ key: found[0], cid: found[1], account: found[2] }));
    changes += 1;
    try {
      // A removed file is held by nobody: its markers go.
      const held = [];
      for (const pin of pins) { if (removedFiles.has(pin.cid)) await objects.remove(pin.key); else held.push(pin); }
      // The index follows the markers: an entry without its marker goes, a marker without its entry gets one.
      const marked = new Set(held.map((pin) => `c/${pin.cid}/${pin.account}`)), indexed = new Set(index.map((entry) => entry.key));
      for (const entry of index) if (!marked.has(entry.key)) await objects.remove(entry.key);
      for (const key of marked) if (!indexed.has(key)) await objects.put(key, new Uint8Array(0));
      // What the held files need: each file's first block, and the pieces its root lists.
      const live = new Set();
      for (const text of new Set(held.map((pin) => pin.cid))) {
        const cid = parseCid(text);
        live.add(blockKey(cid));
        if (cid.codec !== DAG_PB) continue;
        const root = await objects.get(blockKey(cid));
        // A root that is missing or cannot be read is no reason to delete anything: nothing is deleted in this round.
        if (root === null) throw new Error(`the root of the held file ${text} is not in the store: nothing was deleted`);
        let pieces;
        try { const read = decodeFileRoot(root.bytes, { maxLinks: profile.maxLinks }); if (!isRootOf(read, profile)) throw new Error('another cut'); pieces = read.pieces; } catch { throw new Error(`the root of the held file ${text} cannot be read: nothing was deleted`); }
        for (const piece of pieces) live.add(blockKey(piece.cid));
      }
      let deleted = 0, bytes = 0, kept = 0;
      const blocks = await listAll(objects, 'b/');
      sweeps += 1;
      for (const entry of blocks) {
        if (live.has(entry.key)) { kept += 1; continue; }
        await objects.remove(entry.key);
        drop(entry.key);
        deleted += 1; bytes += entry.size;
      }
      // What everybody holds, as the markers just read say it.
      usage.clear();
      for (const pin of held) { const mine = usage.get(pin.account) ?? { bytes: 0, files: 0 }; usage.set(pin.account, { bytes: mine.bytes + pin.size, files: mine.files + 1 }); }
      total = sum(held); waiting = 0; swept = true;
      return { kept, deleted, bytes };
    } catch (error) { forget(); usage.clear(); log('warn', 'the clean-up stopped; it is tried again', { error: String(error?.message ?? error).slice(0, 160) }); throw error; }
  }
  /// The clean-up: deletes every block that no held file needs, and puts the markers right. Returns { kept, deleted, bytes }.
  async function collect() { await load(); return serial(sweep); }

  return Object.freeze({
    limits, profile, block, addFile, letGo, filesOf, holdersOf, usageOf, removeFile, allowAgain, collect, load,
    /// What the operator removed, or null.
    removed: (cid) => removedFiles.get(cid) ?? null,
    /// What everybody holds together: { bytes, files } (null while it is not known: before `load`, and after a change
    /// that failed half way until the next change reads it again).
    total: () => (total ? { ...total } : null),
    /// The bytes of blocks that wait for a clean-up.
    waiting: () => waiting,
    /// Resolves when every change asked so far is done.
    settled: () => line,
  });
}
