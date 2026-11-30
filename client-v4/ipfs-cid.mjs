// Content identifiers of IPFS (CIDs), as much of them as the Time network uses.
//
// A CID names bytes by their hash: whoever has the bytes can compute the name, and whoever has the name can check
// the bytes, wherever they came from. This file writes and reads the ONE form the network uses:
//
//   CID version 1, in base32 lower case (the text starts with "b"), over a SHA-256 hash, with one of two codecs:
//   raw (0x55: the hash is of the bytes themselves; the text starts with "bafkrei") or dag-pb (0x70: the hash is of
//   a node that lists the pieces of a file, ipfs-unixfs.mjs; the text starts with "bafybei").
//
// Its 36 bytes are: 0x01 (version), the codec, 0x12 (SHA-256), 0x20 (32 bytes follow), the hash.
//
// THE CHAIN HOLDS THE HASH, NOT THE CID. A named asset carries 32 bytes of content hash (spec/assets.md). Those 32
// bytes are the hash inside a CID: `cidOfContentHash` and `contentHashOf` go from one to the other without reading
// anything. A content of one block (a manifest, a small picture) has the raw codec, and its content hash is the plain
// SHA-256 of its bytes: what `sha256sum` prints.
//
// Every text has one accepted spelling: lower case, no padding, no unused bits set, the shortest form of every
// number. Anything else is refused, so that one CID is one key in a store and one address in a cache.
//
// It runs in a browser and in Node alike: no import, no Buffer; the hash is the platform's (WebCrypto).

export const RAW = 0x55, DAG_PB = 0x70, SHA2_256 = 0x12;
/// The codecs this network reads, by name.
export const CODECS = Object.freeze({ raw: RAW, 'dag-pb': DAG_PB });
/// A CID of this network as text: "b", then 58 characters of base32.
export const CID_TEXT = /^b[a-z2-7]{58}$/;

const fail = (message) => { throw new Error(message); };
const isBytes = (value) => value instanceof Uint8Array;

/// The SHA-256 of `bytes`, as 32 bytes.
export async function sha256(bytes) {
  if (!isBytes(bytes)) fail('sha256 takes bytes');
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
}

// ------------------------------------------------------------------ hexadecimal
const HEX = /^(?:[0-9a-f]{2})*$/;
export function toHex(bytes) { let out = ''; for (const byte of bytes) out += (byte < 16 ? '0' : '') + byte.toString(16); return out; }
/// Bytes from lower-case hexadecimal, of exactly `length` bytes when given.
export function fromHex(text, length) {
  if (typeof text !== 'string' || !HEX.test(text) || (length !== undefined && text.length !== 2 * length)) fail('Not lower-case hexadecimal of the expected length');
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// ------------------------------------------------------------------ base32 (RFC 4648, lower case, no padding)
const ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
export function base32Encode(bytes) {
  let out = '', buffer = 0, bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte; bits += 8;
    while (bits >= 5) { out += ALPHABET[(buffer >>> (bits - 5)) & 31]; bits -= 5; }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}
/// The bytes of a base32 text. Refuses a character outside the alphabet, a length no byte string encodes to, and
/// unused bits that are not zero: each byte string has exactly one text.
export function base32Decode(text) {
  if (typeof text !== 'string') fail('Not base32');
  const rest = text.length % 8;
  if (rest === 1 || rest === 3 || rest === 6) fail('Not base32: no bytes have a text of this length');
  const out = new Uint8Array(Math.floor(text.length * 5 / 8));
  let buffer = 0, bits = 0, at = 0;
  for (const character of text) {
    const value = ALPHABET.indexOf(character);
    if (value < 0) fail('Not base32: a character outside a-z and 2-7');
    buffer = (buffer << 5) | value; bits += 5;
    if (bits >= 8) { out[at++] = (buffer >>> (bits - 8)) & 255; bits -= 8; }
    buffer &= (1 << bits) - 1;
  }
  if (buffer !== 0) fail('Not base32: unused bits are set');
  return out;
}

// ------------------------------------------------------------------ varints (unsigned LEB128)
/// The bytes of a whole number from 0 to 2^53 - 1.
export function varint(value) {
  if (!Number.isSafeInteger(value) || value < 0) fail('A varint is a whole number from 0 to 2^53 - 1');
  const out = [];
  let rest = value;
  while (rest >= 128) { out.push((rest % 128) | 128); rest = Math.floor(rest / 128); }
  out.push(rest);
  return Uint8Array.from(out);
}
/// Reads a varint of `bytes` at `at`: [value, the offset after it]. Refuses one that is cut short, longer than its
/// shortest form, or above 2^53 - 1.
export function readVarint(bytes, at = 0) {
  let value = 0, scale = 1;
  for (let i = at; i < bytes.length && i < at + 8; i++) {
    const byte = bytes[i];
    value += (byte & 127) * scale;
    if (byte < 128) {
      if (byte === 0 && i > at) fail('A number is not in its shortest form');
      if (!Number.isSafeInteger(value)) fail('A number is too large');
      return [value, i + 1];
    }
    scale *= 128;
  }
  return fail('A number is cut short or too large');
}

export function concat(parts) {
  let size = 0;
  for (const part of parts) size += part.length;
  const out = new Uint8Array(size);
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

// ------------------------------------------------------------------ CIDs
const checkCodec = (codec) => (codec === RAW || codec === DAG_PB ? codec : fail('The codec of a CID is raw (0x55) or dag-pb (0x70)'));
const checkDigest = (digest) => (isBytes(digest) && digest.length === 32 ? digest : fail('The hash of a CID is 32 bytes'));

/// The 36 bytes of the CID of `codec` over the SHA-256 `digest`.
export function cidBytes(codec, digest) {
  return concat([Uint8Array.of(1, checkCodec(codec), SHA2_256, 32), checkDigest(digest)]);
}
/// The text of the CID of `codec` over the SHA-256 `digest`.
export function cidOf(codec, digest) { return 'b' + base32Encode(cidBytes(codec, digest)); }

/// A CID from its 36 bytes: { text, codec, digest, bytes }. Throws on anything that is not a CID of this network.
export function cidFromBytes(bytes) {
  if (!isBytes(bytes) || bytes.length !== 36) fail('Not a CID of this network: its binary form is 36 bytes');
  if (bytes[0] !== 1) fail('Not a CID of this network: it is not version 1');
  if (bytes[1] !== RAW && bytes[1] !== DAG_PB) fail('Not a CID of this network: its codec is neither raw nor dag-pb');
  if (bytes[2] !== SHA2_256 || bytes[3] !== 32) fail('Not a CID of this network: its hash is not SHA-256');
  const copy = Uint8Array.from(bytes);
  return Object.freeze({ text: 'b' + base32Encode(copy), codec: copy[1], digest: copy.subarray(4), bytes: copy });
}
/// A CID from its text. A CID of version 0 ("Qm...") names the same bytes as a version-1 CID with the dag-pb codec;
/// this network writes version 1 only and says so.
export function parseCid(text) {
  if (typeof text !== 'string') fail('A CID is text');
  if (/^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(text)) fail('This is a CID of version 0; this network writes version 1 (base32, starting with "b")');
  if (!CID_TEXT.test(text)) fail('Not a CID of this network: "b" and 58 characters of a-z and 2-7');
  return cidFromBytes(base32Decode(text.slice(1)));
}
/// True for the text of a CID of this network.
export function isCid(text) { try { parseCid(text); return true; } catch { return false; } }

/// The content hash the chain holds for a CID: its SHA-256, as 64 characters of lower-case hexadecimal.
export function contentHashOf(cid) { return toHex((typeof cid === 'string' ? parseCid(cid) : cid).digest); }
/// The CID of a content hash. `codec` is raw for a content of one block, which is what a manifest is.
export function cidOfContentHash(hash, codec = RAW) { return cidOf(codec, fromHex(hash, 32)); }
/// The CID of `bytes` kept as one block: the raw codec over their SHA-256.
export async function rawCid(bytes) { return cidOf(RAW, await sha256(bytes)); }
/// Whether `bytes` are the block that `cid` names.
export async function matches(cid, bytes) {
  const digest = (typeof cid === 'string' ? parseCid(cid) : cid).digest, actual = await sha256(bytes);
  let difference = 0;
  for (let i = 0; i < 32; i++) difference |= digest[i] ^ actual[i];
  return difference === 0;
}
