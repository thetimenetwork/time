// CIDs, files and content archives (ipfs-cid.mjs, ipfs-unixfs.mjs, ipfs-car.mjs, ipfs-media.mjs): the names against
// identifiers the IPFS world knows, one spelling per name, the root of a file byte for byte, and reading that
// believes no block it did not check.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createCipheriv } from 'node:crypto';
import * as C from './ipfs-cid.mjs';
import * as U from './ipfs-unixfs.mjs';
import * as CAR from './ipfs-car.mjs';
import { mediaTypeOf, OCTET_STREAM, SHOWN } from './ipfs-media.mjs';

const bytes = (text) => new TextEncoder().encode(text);
const hex = (value) => Buffer.from(value).toString('hex');
/// Bytes that repeat with a period no piece size divides.
const pattern = (length, seed = 0) => { const out = new Uint8Array(length); for (let i = 0; i < length; i++) out[i] = (i * 7 + seed) % 251; return out; };
const blocksOf = (file) => { const map = new Map(file.blocks.map((block) => [block.cid, block.bytes])); return async (cid) => map.get(cid.text) ?? null; };
/// A small cut, so that files of many pieces are quick to make: pieces of 1000 bytes, 8 links.
const SMALL = Object.freeze({ name: 'test', chunkBytes: 1000, maxLinks: 8 });

test('names: the CIDs of the empty block and of "hello world", as every IPFS tool prints them', async () => {
  // Raw codec over SHA-256: e3b0c442... is the hash of nothing, b94d27b9... of "hello world".
  assert.equal(await C.rawCid(new Uint8Array(0)), 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku');
  assert.equal(await C.rawCid(bytes('hello world')), 'bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e');
  const cid = C.parseCid('bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e');
  assert.equal(cid.codec, C.RAW);
  assert.equal(hex(cid.bytes.subarray(0, 4)), '01551220');
  assert.equal(hex(cid.digest), createHash('sha256').update('hello world').digest('hex'));
});

test('the chain holds the hash inside the CID: one goes to the other and back without reading anything', async () => {
  const hash = createHash('sha256').update('a manifest').digest('hex'), cid = C.cidOfContentHash(hash);
  assert.match(cid, /^bafkrei/);
  assert.equal(C.contentHashOf(cid), hash);
  assert.equal(cid, await C.rawCid(bytes('a manifest')));
  // The same hash under the other codec is another name of the same 32 bytes.
  const root = C.cidOfContentHash(hash, C.DAG_PB);
  assert.match(root, /^bafybei/);
  assert.equal(C.contentHashOf(root), hash);
  assert.ok(await C.matches(cid, bytes('a manifest')));
  assert.ok(!(await C.matches(cid, bytes('another manifest'))));
  for (const bad of ['E3B0'.repeat(16), 'e3b0', `${hash}00`, hash.slice(1), 5]) assert.throws(() => C.cidOfContentHash(bad), undefined, String(bad));
});

test('a name has one spelling: anything else is refused', () => {
  const good = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';
  assert.equal(C.parseCid(good).text, good);
  assert.ok(C.isCid(good));
  const raw = C.base32Decode(good.slice(1));
  const spell = (change) => { const copy = Uint8Array.from(raw); change(copy); return `b${C.base32Encode(copy)}`; };
  for (const [bad, why] of [
    [good.toUpperCase(), 'upper case'], [`B${good.slice(1)}`, 'the upper-case base'], [`${good}=`, 'padding'], [good.slice(0, -1), 'one character short'], [`${good}a`, 'one character long'],
    [` ${good}`, 'a space'], [`${good.slice(0, -1)}v`, 'unused bits set'], ['QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR', 'version 0'], ['bafkqaaa', 'the identity hash'],
    [spell((b) => { b[0] = 2; }), 'another version'], [spell((b) => { b[1] = 0x71; }), 'the dag-cbor codec'], [spell((b) => { b[2] = 0x13; }), 'SHA-512'], [spell((b) => { b[3] = 31; }), 'another length'],
    ['', 'nothing'], [null, 'null'], [good.replace('b', 'z'), 'base58'], [`${good.slice(0, 20)}1${good.slice(21)}`, 'a character outside the alphabet'],
  ]) { assert.throws(() => C.parseCid(bad), undefined, why); assert.equal(C.isCid(bad), false, why); }
  assert.match((() => { try { C.parseCid('QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR'); } catch (error) { return error.message; } return ''; })(), /version 0/);
});

test('base32 and the numbers: every byte string and every number has one form', () => {
  // RFC 4648, section 10, in lower case and without padding.
  for (const [plain, encoded] of [['', ''], ['f', 'my'], ['fo', 'mzxq'], ['foo', 'mzxw6'], ['foob', 'mzxw6yq'], ['fooba', 'mzxw6ytb'], ['foobar', 'mzxw6ytboi']]) {
    assert.equal(C.base32Encode(bytes(plain)), encoded);
    assert.equal(new TextDecoder().decode(C.base32Decode(encoded)), plain);
  }
  for (const bad of ['m', 'mzx', 'mzxw6y', 'mz', 'mzxr', 'MZXQ', 'mzx1', 'mzxq=']) assert.throws(() => C.base32Decode(bad), undefined, bad);
  for (const [value, encoded] of [[0, '00'], [1, '01'], [127, '7f'], [128, '8001'], [300, 'ac02'], [1048576, '808040'], [Number.MAX_SAFE_INTEGER, 'ffffffffffffff0f']]) {
    assert.equal(hex(C.varint(value)), encoded);
    assert.deepEqual(C.readVarint(Buffer.from(`ee${encoded}ee`, 'hex'), 1), [value, 1 + encoded.length / 2]);
  }
  for (const bad of ['8000', '80', 'ff', '808000', 'ffffffffffffff1f', 'ffffffffffffffff01', '']) assert.throws(() => C.readVarint(Buffer.from(bad, 'hex'), 0), undefined, bad);
  for (const bad of [-1, 1.5, 2 ** 53, NaN, '1']) assert.throws(() => C.varint(bad), undefined, String(bad));
  assert.equal(C.toHex(C.fromHex('00ff10')), '00ff10');
  for (const bad of ['0', 'FF', '0g']) assert.throws(() => C.fromHex(bad), undefined, bad);
});

test('a file of one piece is one block of its bytes, the empty file too; its hash is the file\'s plain SHA-256', async () => {
  for (const content of [new Uint8Array(0), bytes('hello world'), pattern(U.PROFILE.chunkBytes)]) {
    const file = await U.importFile(content);
    assert.equal(file.blocks.length, 1);
    assert.equal(file.cid, await C.rawCid(content));
    assert.equal(C.contentHashOf(file.cid), createHash('sha256').update(content).digest('hex'));
    assert.deepEqual(await U.readFile(file.cid, blocksOf(file)), content);
    assert.ok(await U.isFile(file.cid, content));
  }
  assert.equal((await U.importFile(new Uint8Array(0))).cid, 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku');
});

test('a longer file is cut into pieces of 1 MiB under a root that lists them: the root, byte for byte', async () => {
  assert.deepEqual({ ...U.PROFILE }, { name: 'unixfs-v1-2025', chunkBytes: 1048576, maxLinks: 1024 });
  const content = pattern(2 * 1048576 + 5), file = await U.importFile(content);
  assert.match(file.cid, /^bafybei/);
  assert.equal(file.blocks.length, 4);
  assert.deepEqual(file.blocks.slice(1).map((block) => block.bytes.length), [1048576, 1048576, 5]);
  for (const block of file.blocks.slice(1)) assert.equal(block.cid, await C.rawCid(block.bytes));
  // The root as IPFS writes it: for each piece a link (field 2) holding the piece's CID (field 1, 36 bytes), the empty
  // name (field 2, written) and the piece's size (field 3): 44 bytes with a size of three bytes, 42 with a size of
  // one. Then the data (field 1), 17 bytes here: type 2 (a file), the file's size (field 3), and the size of each
  // piece (field 4, once per piece).
  const link = (piece, size) => `12${(41 + size.length / 2).toString(16)}0a24${hex(C.cidBytes(C.RAW, C.parseCid(piece.cid).digest))}120018${size}`;
  const expected = `${link(file.blocks[1], '808040')}${link(file.blocks[2], '808040')}${link(file.blocks[3], '05')}0a110802188580800120808040208080402005`;
  assert.equal(hex(file.blocks[0].bytes), expected);
  assert.equal(file.cid, C.cidOf(C.DAG_PB, createHash('sha256').update(file.blocks[0].bytes).digest()));
  assert.deepEqual(await U.readFile(file.cid, blocksOf(file)), content);
  // One byte more than a piece: two pieces, the second of one byte.
  const two = await U.importFile(pattern(1048577));
  assert.deepEqual(two.blocks.slice(1).map((block) => block.bytes.length), [1048576, 1]);
  // The cut decides the name: the same bytes cut another way are another file to IPFS.
  assert.notEqual((await U.importFile(content, { name: 'other', chunkBytes: 262144, maxLinks: 174 })).cid, file.cid);
});

test('the cut is IPFS\'s own: the fixtures of its specifications and of its test suite', async () => {
  // Names printed in the specifications (the CID specification, the UnixFS specification, IPIP-499).
  assert.equal(await U.cidOfFile(bytes('hello')), 'bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq');
  assert.equal(await U.cidOfFile(bytes('hello world\n')), 'bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4');
  assert.equal(await U.cidOfFile(bytes('hello application/vnd.ipld.car\n')), 'bafkreifkam6ns4aoolg3wedr4uzrs3kvq66p4pecirz6y2vlrngla62mxm');

  // The root of `multiblock.txt` in the gateway conformance fixtures of IPFS (dir-with-files.car): 1026 bytes in
  // pieces of 256. Its 245 bytes, as that file holds them; this network writes the same bytes from the same pieces.
  const fixture = '122b0a24015512209d6b944db03f3c2f456458fedabd6d5e5de59ba3b6d8e6ca5b3ed59b553e52131200188002'
    + '122b0a2401551220fc23ce04e031027d66de41b26c0ffcb4552337afee4fe7f7961de74743ba7f141200188002'
    + '122b0a2401551220d4f869566c45a343beffde1b7f364307d519ed644877b646e833ade980984fa11200188002'
    + '122b0a24015512204b5ecf421542dc1b1c91cdc7f222bbe28eda1bfb876de30cc91778886def45391200188002'
    + '122a0a2401551220b29edf0cce954f7ebc080c723f9df03c230bf302d797f8db445a17d2d131e08312001802'
    + '0a1308021882082080022080022080022080022002';
  const root = Uint8Array.from(Buffer.from(fixture, 'hex'));
  assert.equal(C.cidOf(C.DAG_PB, createHash('sha256').update(root).digest()), 'bafybeigcisqd7m5nf3qmuvjdbakl5bdnh4ocrmacaqkpuh77qjvggmt2sa');
  const read = U.decodeFileRoot(root);
  assert.equal(read.size, 1026);
  assert.deepEqual(read.pieces.map((piece) => piece.size), [256, 256, 256, 256, 2]);
  assert.equal(hex(U.encodeFileRoot(read.pieces)), fixture);

  // The files of Kubo's own tests of the profile unixfs-v1-2025 (test/cli/cid_profiles_test.go): their bytes are a
  // ChaCha20 keystream under the SHA-256 of a seed, with a nonce of zeros.
  const keystream = (seed) => { const cipher = createCipheriv('chacha20', createHash('sha256').update(seed).digest(), Buffer.alloc(16)); return (length) => new Uint8Array(cipher.update(Buffer.alloc(length))); };
  const whole = keystream('chunk-v1-seed')(1048577);
  assert.equal(hex(whole.subarray(0, 16)), 'd0e858d590ad0786d216007abe1a38d1');
  // Exactly one piece: one raw block. One byte more: a root over two pieces.
  assert.equal(await U.cidOfFile(whole.subarray(0, 1048576)), 'bafkreiacndfy443ter6qr2tmbbdhadvxxheowwf75s6zehscklu6ezxmta');
  const two = await U.importFile(whole);
  assert.equal(two.cid, 'bafybeigmix7t42i6jacydtquhet7srwvgpizfg7gjbq7627d35mjomtu64');
  assert.equal(two.blocks[2].cid, 'bafkreicnpm7pomakz5ymrewygj63qjzpkrbuvw6gdjhbgcswhs2zudipi4');
  assert.equal(hex(two.blocks[0].bytes), '122c0a24015512200268cb8e7373247d08ea6c0846700eb7b9c8eb58bfecbd921e4252e9e266ec98120018808040122a0a24015512204d7b3ef7300acf70c892d8327db8272f54434adbc61a4e130a563cb59a0d0f47120018010a0c080218818040208080402001');
  // The widest root there is: 1024 pieces of 1 MiB, a file of 1 GiB. Piece by piece, so that the test holds one piece.
  const next = keystream('v1-2025-seed'), pieces = [];
  for (let i = 0; i < 1024; i++) pieces.push({ digest: new Uint8Array(createHash('sha256').update(next(1048576)).digest()), size: 1048576 });
  const widest = U.encodeFileRoot(pieces);
  assert.equal(widest.length, 51211);
  assert.equal(C.cidOf(C.DAG_PB, createHash('sha256').update(widest).digest()), 'bafybeihmf37wcuvtx4hpu7he5zl5qaf2ineo2lqlfrapokkm5zzw7zyhvm');
});

test('a file that would need roots of roots is refused, not cut some other way', async () => {
  const most = await U.importFile(pattern(8000), SMALL);
  assert.equal(most.blocks.length, 9);
  await assert.rejects(U.importFile(pattern(8001), SMALL), /at most 8000 bytes/);
  assert.equal(U.MAX_FILE_BYTES, 1024 * 1048576);
});

test('reading believes no block: a missing, changed, swapped or mis-sized block is refused, and so is any other root', async () => {
  const content = pattern(3500), file = await U.importFile(content, SMALL), map = new Map(file.blocks.map((block) => [block.cid, block.bytes]));
  const read = (change) => { const copy = new Map(map); change(copy); return U.readFile(file.cid, async (cid) => copy.get(cid.text) ?? null); };
  assert.deepEqual(await read(() => {}), content);
  const [root, first, second, , last] = file.blocks;
  await assert.rejects(read((m) => m.delete(second.cid)), (error) => error.code === 'BLOCK_MISSING' && error.cid === second.cid);
  await assert.rejects(read((m) => m.delete(root.cid)), (error) => error.code === 'BLOCK_MISSING');
  await assert.rejects(read((m) => { const changed = Uint8Array.from(second.bytes); changed[10] ^= 1; m.set(second.cid, changed); }), (error) => error.code === 'BLOCK_DAMAGED' && error.cid === second.cid);
  await assert.rejects(read((m) => m.set(first.cid, second.bytes)), (error) => error.code === 'BLOCK_DAMAGED');
  await assert.rejects(read((m) => m.set(last.cid, new Uint8Array(0))), (error) => error.code === 'BLOCK_DAMAGED');
  await assert.rejects(read((m) => m.set(root.cid, 'text')), (error) => error.code === 'BLOCK_DAMAGED');
  // A root that says another size for a piece than the piece has: the piece is right by its hash, and still refused.
  const lying = U.encodeFileRoot([{ digest: C.parseCid(first.cid).digest, size: 999 }, { digest: C.parseCid(second.cid).digest, size: 1000 }]);
  const lyingCid = C.cidOf(C.DAG_PB, createHash('sha256').update(lying).digest());
  await assert.rejects(U.readFile(lyingCid, async (cid) => (cid.text === lyingCid ? lying : map.get(cid.text) ?? null)), (error) => error.code === 'BLOCK_DAMAGED' && /size/.test(error.message));
  // A file larger than the reader will hold is refused from its root alone.
  await assert.rejects(U.readFile(file.cid, blocksOf(file), { maxBytes: 3499 }), /larger than allowed/);
  assert.ok(await U.isFile(file.cid, content, SMALL));
  assert.ok(!(await U.isFile(file.cid, content)), 'cut the usual way the same bytes have another name');
  assert.ok(!(await U.isFile(file.cid, content.subarray(1), SMALL)));
});

test('the root of a file is read in one form only: what this network writes', async () => {
  const file = await U.importFile(pattern(2500), SMALL), root = file.blocks[0].bytes, decoded = U.decodeFileRoot(root);
  assert.equal(decoded.size, 2500);
  assert.deepEqual(decoded.pieces.map((piece) => [piece.cid, piece.size]), file.blocks.slice(1).map((block) => [block.cid, block.bytes.length]));
  assert.deepEqual(U.encodeFileRoot(decoded.pieces), root);
  const h = hex(root), from = (text) => Uint8Array.from(Buffer.from(text, 'hex'));
  for (const [changed, why] of [
    [h.slice(0, -2), 'cut short'], [`${h}00`, 'a byte more'], [h.replace('0a240155', '0a240170'), 'a link to a further root'], [h.replace('1200', '1201'), 'a name on a link'],
    [h.replace(/0802/, '0801'), 'a directory'], [h.slice(0, h.lastIndexOf('0a')), 'no data'], [h.slice(92), 'a piece left out of the links'], ['', 'nothing'],
    [h.replace(/18c413/, '18c513'), 'a size that is not the sum of the pieces'],
  ]) assert.throws(() => U.decodeFileRoot(from(changed)), undefined, why);
  assert.match((() => { try { U.decodeFileRoot(from(h.replace('0a240155', '0a240170'))); } catch (error) { return error.message; } return ''; })(), /more than one level/);
  assert.throws(() => U.encodeFileRoot([]));
  assert.throws(() => U.encodeFileRoot([{ digest: new Uint8Array(32), size: 0 }]));
});

test('a content archive: the header byte for byte, every block checked on the way in', async () => {
  const file = await U.importFile(pattern(2500), SMALL), car = CAR.writeCar(file.cid, file.blocks);
  // The length of the header (58), a map of two entries, "roots", an array of one, tag 42, 37 bytes of which the first
  // is 0, the CID, "version", 1.
  assert.equal(hex(car.subarray(0, 14)), '3aa265726f6f747381d82a582500');
  assert.equal(hex(car.subarray(14, 50)), hex(C.parseCid(file.cid).bytes));
  assert.equal(hex(car.subarray(50, 59)), '6776657273696f6e01');
  const read = await CAR.readCar(car);
  assert.equal(read.root, file.cid);
  assert.deepEqual(read.blocks.map((block) => block.cid), file.blocks.map((block) => block.cid));
  const map = new Map(read.blocks.map((block) => [block.cid, block.bytes]));
  assert.deepEqual(await U.readFile(read.root, async (cid) => map.get(cid.text) ?? null), pattern(2500));
  const changed = Uint8Array.from(car); changed[car.length - 1] ^= 1;
  await assert.rejects(CAR.readCar(changed), /does not have the hash in its name/);
  await assert.rejects(CAR.readCar(car.subarray(0, car.length - 3)), /cut short/);
  const header = Uint8Array.from(car); header[2] = 0xa3;
  await assert.rejects(CAR.readCar(header), /Not a CAR/);
  // A CAR of the root alone: the header and one block.
  assert.equal((await CAR.readCar(CAR.writeCar(file.cid, file.blocks.slice(0, 1)))).blocks.length, 1);
});

test('the kind of a file is read from its bytes; a web page or a drawing with scripts is never served as itself', () => {
  const head = (...values) => Uint8Array.from([...values, ...new Array(64).fill(0)]);
  const tagged = (at, text, more = []) => { const out = new Uint8Array(64); out.set(more, 0); out.set(bytes(text), at); return out; };
  assert.equal(mediaTypeOf(head(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)), 'image/png');
  assert.equal(mediaTypeOf(head(0xff, 0xd8, 0xff, 0xe0)), 'image/jpeg');
  assert.equal(mediaTypeOf(tagged(0, 'GIF89a')), 'image/gif');
  const riff = (kind) => { const out = tagged(0, 'RIFF'); out.set(bytes(kind), 8); return out; };
  assert.equal(mediaTypeOf(riff('WEBP')), 'image/webp');
  assert.equal(mediaTypeOf(riff('WAVE')), 'audio/wav');
  assert.equal(mediaTypeOf(riff('AVI ')), OCTET_STREAM);
  const ftyp = (brand) => { const out = tagged(4, 'ftyp'); out.set(bytes(brand), 8); return out; };
  assert.equal(mediaTypeOf(ftyp('avif')), 'image/avif');
  assert.equal(mediaTypeOf(ftyp('M4A ')), 'audio/mp4');
  assert.equal(mediaTypeOf(ftyp('isom')), 'video/mp4');
  assert.equal(mediaTypeOf(ftyp('heic')), OCTET_STREAM);
  assert.equal(mediaTypeOf(tagged(0, 'OggS')), 'audio/ogg');
  assert.equal(mediaTypeOf(tagged(0, 'fLaC')), 'audio/flac');
  assert.equal(mediaTypeOf(tagged(0, 'ID3')), 'audio/mpeg');
  assert.equal(mediaTypeOf(head(0xff, 0xfb, 0x90)), 'audio/mpeg');
  assert.equal(mediaTypeOf(tagged(24, 'webm', [0x1a, 0x45, 0xdf, 0xa3])), 'audio/webm');
  assert.equal(mediaTypeOf(tagged(24, 'matroska', [0x1a, 0x45, 0xdf, 0xa3])), OCTET_STREAM);
  // Text and JSON: only a whole file of one block.
  assert.equal(mediaTypeOf(bytes('{"text":"hello","nonce":"00"}'), { whole: true }), 'application/json');
  assert.equal(mediaTypeOf(bytes('[1,2]'), { whole: true }), 'application/json');
  assert.equal(mediaTypeOf(bytes('{not json'), { whole: true }), 'text/plain; charset=utf-8');
  assert.equal(mediaTypeOf(bytes('Bonjour, le monde\n'), { whole: true }), 'text/plain; charset=utf-8');
  assert.equal(mediaTypeOf(bytes('Bonjour'), { whole: false }), OCTET_STREAM);
  // What a browser would run if it were told the kind: it is told "text" or "a download", never "a page".
  for (const active of ['<!doctype html><script>alert(1)</script>', '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>', '<?xml version="1.0"?><x/>', 'alert(1)//']) assert.equal(mediaTypeOf(bytes(active), { whole: true }), 'text/plain; charset=utf-8');
  assert.equal(mediaTypeOf(Uint8Array.from([0x3c, 0x00, 0x68]), { whole: true }), OCTET_STREAM);
  assert.equal(mediaTypeOf(Uint8Array.from([0xff, 0xfe, 0x3c]), { whole: true }), OCTET_STREAM);
  assert.equal(mediaTypeOf(new Uint8Array(0), { whole: true }), OCTET_STREAM);
  assert.equal(mediaTypeOf('text'), OCTET_STREAM);
  for (const kind of SHOWN) assert.ok(!/html|svg|xml|javascript|pdf/.test(kind), kind);
});
