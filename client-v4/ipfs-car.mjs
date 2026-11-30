// Content archives (CAR, version 1): blocks with their CIDs in one stream of bytes.
//
// A CAR is how IPFS hands over content that the receiver checks itself: a header naming the root, then each block
// preceded by its CID. Whoever receives one needs no trust in the sender: every block is checked against its name, and
// the root's name is the one that was asked for. With it a file kept by this network moves to any IPFS node or pinning
// service (`ipfs dag import FILE.car`) and keeps its CID.
//
//   CAR     = section(header) section(block)*
//   section = varint(length of what follows) what-follows
//   header  = the dag-cbor of {"roots":[CID],"version":1}
//   block   = the 36 bytes of the CID, then the bytes of the block
//
// It runs in a browser and in Node alike.
import { cidFromBytes, parseCid, varint, readVarint, concat, matches } from './ipfs-cid.mjs';

const fail = (message) => { throw new Error(message); };
// dag-cbor of {"roots":[<CID>],"version":1}: a map of two entries, keys shortest first; a CID is tag 42 over a byte
// string of 0x00 followed by its binary form (37 bytes here).
const HEADER_START = Uint8Array.of(0xa2, 0x65, 0x72, 0x6f, 0x6f, 0x74, 0x73, 0x81, 0xd8, 0x2a, 0x58, 0x25, 0x00);
const HEADER_END = Uint8Array.of(0x67, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x01);

const section = (parts) => { const body = concat(parts); return concat([varint(body.length), body]); };
/// The first bytes of a CAR whose one root is `cid`.
export function carHeader(cid) { return section([HEADER_START, (typeof cid === 'string' ? parseCid(cid) : cid).bytes, HEADER_END]); }
/// One block of a CAR.
export function carBlock(cid, bytes) { return section([(typeof cid === 'string' ? parseCid(cid) : cid).bytes, bytes]); }
/// A whole CAR: the root `cid`, then `blocks` ([{ cid, bytes }]) in the order given.
export function writeCar(cid, blocks) { return concat([carHeader(cid), ...blocks.map((block) => carBlock(block.cid, block.bytes))]); }

/// Reads a CAR of one root as this network writes them: { root, blocks: [{ cid, bytes }] }. Every block is checked
/// against the hash in its name; a CAR with another header, a CID of another kind, a block that is not what its name
/// says or bytes left over is refused.
export async function readCar(bytes) {
  if (!(bytes instanceof Uint8Array)) fail('A CAR is bytes');
  const [headerLength, headerStart] = readVarint(bytes, 0), headerEnd = headerStart + headerLength;
  const expected = HEADER_START.length + 36 + HEADER_END.length;
  if (headerLength !== expected || headerEnd > bytes.length) fail('Not a CAR of one root as this network writes them');
  for (let i = 0; i < HEADER_START.length; i++) if (bytes[headerStart + i] !== HEADER_START[i]) fail('Not a CAR of one root as this network writes them');
  for (let i = 0; i < HEADER_END.length; i++) if (bytes[headerEnd - HEADER_END.length + i] !== HEADER_END[i]) fail('Not a CAR of one root as this network writes them');
  const root = cidFromBytes(bytes.subarray(headerStart + HEADER_START.length, headerStart + HEADER_START.length + 36));
  const blocks = [];
  let at = headerEnd;
  while (at < bytes.length) {
    const [length, start] = readVarint(bytes, at), end = start + length;
    if (length < 36 || end > bytes.length) fail('A block of the CAR is cut short');
    const cid = cidFromBytes(bytes.subarray(start, start + 36)), block = bytes.subarray(start + 36, end);
    if (!(await matches(cid, block))) fail(`Block ${cid.text} of the CAR does not have the hash in its name`);
    blocks.push({ cid: cid.text, bytes: block });
    at = end;
  }
  return { root: root.text, blocks };
}
