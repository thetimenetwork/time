// Files as IPFS keeps them (UnixFS), as much of it as the Time network uses: one file, cut into pieces.
//
// A file of at most one piece is ONE block of its bytes: its CID has the raw codec, and its hash is the plain SHA-256
// of the file. A longer file is cut into pieces of `chunkBytes`; each piece is a raw block, and one more block, the
// root, lists them in order with their sizes (a dag-pb node carrying a UnixFS "file" record). The CID of the file is
// the CID of that root.
//
// THE CUT DECIDES THE CID. The same bytes cut another way have another CID, so the cut is fixed here (PROFILE) and is
// the one IPFS specifies as `unixfs-v1-2025` (IPIP-499, ratified in March 2026): CID version 1, SHA-256, raw leaves,
// pieces of 1 MiB, at most 1024 links in a node. The tests hold this file against the fixtures of IPFS's own test
// suite. Stock IPFS tools give the same CID for the same file:
//
//   ipfs add --only-hash --cid-version=1 --raw-leaves --chunker=size-1048576 --max-file-links=1024 FILE
//
// (Kubo 0.40 or later has the profile by name: `ipfs config profile apply unixfs-v1-2025`, then
// `ipfs add --only-hash FILE`. A plain `ipfs add --cid-version=1` cuts pieces of 256 KiB and gives ANOTHER CID for a
// file longer than that. Helia's `@helia/unixfs` cuts as this file does without any option.)
//
// ONE LEVEL ONLY. A root lists at most 1024 pieces, so a file is at most 1 GiB here; a larger file would need roots
// of roots, which this version neither writes nor reads, and says so. No directories.
//
// Reading checks everything: every block against the hash in its name, the root's form byte for byte, each piece's
// length against the size the root gives it. `readFile` returns the file or throws; it never returns bytes it could
// not check.
//
// It runs in a browser and in Node alike.
import { RAW, DAG_PB, sha256, cidOf, cidBytes, cidFromBytes, parseCid, varint, readVarint, concat, matches } from './ipfs-cid.mjs';

/// How a file is cut. Changing a number here changes the CID of every file longer than one piece.
export const PROFILE = Object.freeze({ name: 'unixfs-v1-2025', chunkBytes: 1048576, maxLinks: 1024 });
/// The longest file of one level of links.
export const MAX_FILE_BYTES = PROFILE.chunkBytes * PROFILE.maxLinks;

const fail = (message) => { throw new Error(message); };
const parsed = (cid) => (typeof cid === 'string' ? parseCid(cid) : cid);

// ------------------------------------------------------------------ the root of a file (dag-pb + UnixFS)
// dag-pb:  PBNode { repeated PBLink Links = 2; optional bytes Data = 1; }  written Links first, then Data.
//          PBLink { bytes Hash = 1; string Name = 2; uint64 Tsize = 3; }
// UnixFS:  Data { Type = 1 (File is 2); filesize = 3; repeated blocksizes = 4 (one field each, not packed); }
// A link of a file has the empty name, which IS written (0x12 0x00), and Tsize is the size of the piece.

/// The bytes of the root of a file whose pieces are `pieces` ([{ digest, size }], raw blocks in order).
export function encodeFileRoot(pieces) {
  if (!Array.isArray(pieces) || pieces.length < 1) fail('A root lists at least one piece');
  const parts = [];
  let total = 0;
  for (const piece of pieces) {
    if (!Number.isSafeInteger(piece.size) || piece.size < 1) fail('A piece has at least one byte');
    const size = varint(piece.size);
    const link = concat([Uint8Array.of(0x0a, 36), cidBytes(RAW, piece.digest), Uint8Array.of(0x12, 0x00, 0x18), size]);
    parts.push(Uint8Array.of(0x12), varint(link.length), link);
    total += piece.size;
  }
  const data = concat([Uint8Array.of(0x08, 0x02, 0x18), varint(total), ...pieces.flatMap((piece) => [Uint8Array.of(0x20), varint(piece.size)])]);
  parts.push(Uint8Array.of(0x0a), varint(data.length), data);
  return concat(parts);
}

/// The root of a file from its bytes: { size, pieces: [{ cid, digest, size }] }. It accepts exactly what
/// `encodeFileRoot` writes, byte for byte, and throws on anything else (another kind of node, a directory, links to
/// further roots, a field this version does not write), and on a root of more than `maxLinks` links: no profile of
/// IPFS writes a wider one, and a block has room for twenty times as many.
export function decodeFileRoot(bytes, { maxLinks = PROFILE.maxLinks } = {}) {
  const refuse = () => fail('Not the root of a file as this network writes it');
  const pieces = [];
  let at = 0;
  while (at < bytes.length && bytes[at] === 0x12) {
    if (pieces.length >= maxLinks) fail(`This root lists more than ${maxLinks} pieces`);
    const [length, start] = readVarint(bytes, at + 1), end = start + length;
    if (end > bytes.length || bytes[start] !== 0x0a || bytes[start + 1] !== 36) refuse();
    const cid = cidFromBytes(bytes.subarray(start + 2, start + 38));
    if (cid.codec !== RAW) fail('This file has more than one level of links, which this version does not read');
    if (bytes[start + 38] !== 0x12 || bytes[start + 39] !== 0x00 || bytes[start + 40] !== 0x18) refuse();
    const [size, after] = readVarint(bytes, start + 41);
    if (after !== end || size < 1) refuse();
    pieces.push({ cid: cid.text, digest: cid.digest, size });
    at = end;
  }
  if (!pieces.length || bytes[at] !== 0x0a) refuse();
  const [length, start] = readVarint(bytes, at + 1), end = start + length;
  if (end !== bytes.length || bytes[start] !== 0x08 || bytes[start + 1] !== 0x02 || bytes[start + 2] !== 0x18) refuse();
  let [size, next] = readVarint(bytes, start + 3), total = 0;
  for (const piece of pieces) {
    if (bytes[next] !== 0x20) refuse();
    const [blockSize, after] = readVarint(bytes, next + 1);
    if (blockSize !== piece.size) refuse();
    total += blockSize; next = after;
  }
  if (next !== end || total !== size) refuse();
  return { size, pieces };
}

// ------------------------------------------------------------------ from bytes to blocks
/// Cuts a file into its blocks: { cid, size, blocks: [{ cid, bytes }] }, the root first when there is one. A file of
/// at most one piece is one raw block, the empty file too. Throws for a file that would need a second level of links.
export async function importFile(bytes, profile = PROFILE) {
  if (!(bytes instanceof Uint8Array)) fail('A file is bytes');
  const { chunkBytes, maxLinks } = profile;
  if (!Number.isSafeInteger(chunkBytes) || chunkBytes < 1 || !Number.isSafeInteger(maxLinks) || maxLinks < 2) fail('Unusable profile');
  if (bytes.length <= chunkBytes) {
    const cid = cidOf(RAW, await sha256(bytes));
    return { cid, size: bytes.length, blocks: [{ cid, bytes }] };
  }
  if (bytes.length > chunkBytes * maxLinks) fail(`A file is at most ${chunkBytes * maxLinks} bytes in this version`);
  const leaves = [], pieces = [];
  for (let at = 0; at < bytes.length; at += chunkBytes) {
    const piece = bytes.subarray(at, Math.min(bytes.length, at + chunkBytes)), digest = await sha256(piece);
    leaves.push({ cid: cidOf(RAW, digest), bytes: piece });
    pieces.push({ digest, size: piece.length });
  }
  const root = encodeFileRoot(pieces), cid = cidOf(DAG_PB, await sha256(root));
  return { cid, size: bytes.length, blocks: [{ cid, bytes: root }, ...leaves] };
}
/// The CID a file has, without keeping its blocks.
export async function cidOfFile(bytes, profile = PROFILE) { return (await importFile(bytes, profile)).cid; }
/// How the pieces of a file of `size` bytes are sized under a profile: every piece full but the last.
function pieceSizes(size, { chunkBytes }) {
  const sizes = [];
  for (let left = size; left > 0; left -= chunkBytes) sizes.push(Math.min(left, chunkBytes));
  return sizes;
}
/// How many bytes the blocks of a file of `size` bytes take together: the file, and its root when it has one.
export function blockBytesOf(size, profile = PROFILE) {
  if (!Number.isSafeInteger(size) || size < 0) fail('A size is a whole number of bytes');
  if (size <= profile.chunkBytes) return size;
  const empty = new Uint8Array(32);
  return size + encodeFileRoot(pieceSizes(size, profile).map((piece) => ({ digest: empty, size: piece }))).length;
}
/// Whether a root is one this profile writes: two pieces or more, at most `maxLinks`, every piece full but the last.
/// A root that is well formed and cut another way names a file too, to IPFS; this network writes one cut only, and
/// a service that keeps only what it cut itself reads no other.
export function isRootOf(root, profile = PROFILE) {
  const wanted = pieceSizes(root.size, profile);
  return root.pieces.length >= 2 && root.pieces.length <= profile.maxLinks && root.pieces.length === wanted.length && root.pieces.every((piece, i) => piece.size === wanted[i]);
}

// ------------------------------------------------------------------ from blocks to bytes, checked
/// A block that `get` returns for `cid`, checked against the hash in the name. `get(cid)` takes the parsed CID
/// ({ text, codec, digest }) and resolves to bytes, or to null when it has no such block.
async function checkedBlock(cid, get) {
  const bytes = await get(cid);
  if (bytes === null || bytes === undefined) throw Object.assign(new Error(`Block ${cid.text} is missing`), { code: 'BLOCK_MISSING', cid: cid.text });
  if (!(bytes instanceof Uint8Array) || !(await matches(cid, bytes))) throw Object.assign(new Error(`Block ${cid.text} does not have the hash in its name`), { code: 'BLOCK_DAMAGED', cid: cid.text });
  return bytes;
}

/// How a file lies in its blocks: { cid, size, root, parts: [{ cid, offset, size }] }. `root` is the root block's
/// bytes for a file of several pieces, and null for a file of one block (whose only part is the block itself).
/// Reads and checks the first block only; `maxBytes` refuses a file longer than the caller will handle. With
/// `profile`, a root that this profile does not write is refused (`isRootOf`).
export async function fileLayout(cid, get, { maxBytes = MAX_FILE_BYTES, profile } = {}) {
  const name = parsed(cid), first = await checkedBlock(name, get);
  if (name.codec === RAW) {
    if (first.length > maxBytes) fail('The file is larger than allowed here');
    return { cid: name.text, size: first.length, root: null, first, parts: [{ cid: name.text, offset: 0, size: first.length }] };
  }
  const { size, pieces } = decodeFileRoot(first, profile ? { maxLinks: profile.maxLinks } : {});
  if (size > maxBytes) fail('The file is larger than allowed here');
  if (profile && !isRootOf({ size, pieces }, profile)) fail('This root is not cut the way this service cuts files');
  let offset = 0;
  const parts = pieces.map((piece) => { const part = { cid: piece.cid, offset, size: piece.size }; offset += piece.size; return part; });
  return { cid: name.text, size, root: first, first: null, parts };
}

/// The bytes of one part of a layout, checked: against the hash in its name and against the size the root gives it.
export async function readPart(layout, index, get) {
  const part = layout.parts[index];
  if (layout.root === null) return layout.first;
  const bytes = await checkedBlock(parseCid(part.cid), get);
  if (bytes.length !== part.size) throw Object.assign(new Error(`Block ${part.cid} does not have the size its file gives it`), { code: 'BLOCK_DAMAGED', cid: part.cid });
  return bytes;
}

/// The whole file that `cid` names, every block checked. Throws when a block is missing (code BLOCK_MISSING), is not
/// the block its name says (BLOCK_DAMAGED), or when the root is not a file as this network writes it.
export async function readFile(cid, get, { maxBytes = MAX_FILE_BYTES } = {}) {
  const layout = await fileLayout(cid, get, { maxBytes });
  if (layout.root === null) return layout.first;
  const out = new Uint8Array(layout.size);
  for (let i = 0; i < layout.parts.length; i++) out.set(await readPart(layout, i, get), layout.parts[i].offset);
  return out;
}

/// Whether `bytes` are the file that `cid` names: the file is cut again and the CIDs compared. This is how a page
/// checks what any server, gateway or peer handed it.
export async function isFile(cid, bytes, profile = PROFILE) {
  try { return (await cidOfFile(bytes, profile)) === parsed(cid).text; } catch { return false; }
}
