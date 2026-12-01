# Content off the chain: IPFS names, a bucket, a gateway

A Time network keeps who owns what and a hash of what the owner attached to it. It does not keep the picture, the voice or the text: those live off the chain. This document says how they are named, where they are kept, who can check what, and what the arrangement does not give. The code is in `client-v4/ipfs-*.mjs` and `client-v4/s3-store.mjs`; the service an operator runs is [`deploy/ipfs`](../deploy/ipfs/README.md).

**Status: the names, the store and the service are built and tested, and since 1 December 2026 the service runs on the public test network, at `https://ipfs.testnet.thetimenetwork.org`, its files kept in a real bucket (Cloudflare R2). What ran there and what did not: the end of `deploy/ipfs/README.md`. No IPFS node has fetched from it, and nothing announces its files to the IPFS network. Nothing in the chain's rules changes.** The part of the chain that carries a content hash for something an account owns is specified in a draft of its own (named assets) and is not part of any network yet; until it is, a file is tied to an account by this service's own record, and by nothing on the chain.

## 1. The idea in four lines

- A file's name is computed from its bytes: its IPFS content identifier (CID).
- The 32 bytes of hash inside that name are what the chain holds.
- The bytes are kept in an ordinary bucket and served over HTTPS, as an IPFS gateway serves them.
- Whoever reads a file computes its name again. So the store and the server need not be believed, and the same file can be kept by anyone else, anywhere, under the same name.

## 2. Names

### 2.1 One form of CID

Every CID of a Time network has one form ([`client-v4/ipfs-cid.mjs`](../client-v4/ipfs-cid.mjs)): version 1, written in base32 lower case, over a SHA-256 hash, with one of two codecs.

| The file | Its CID | The hash inside it |
|---|---|---|
| at most 1 MiB (1,048,576 bytes) | codec `raw`, starts with `bafkrei` | the plain SHA-256 of the file: what `sha256sum` prints |
| longer | codec `dag-pb`, starts with `bafybei` | the SHA-256 of a small block, the root, that lists the file's pieces of 1 MiB in order, with their hashes and sizes |

The binary form is 36 bytes: `01`, the codec (`55` or `70`), `12 20`, the 32 bytes of hash. Each CID has one accepted spelling; an upper-case letter, padding, a CID of version 0 (`Qm...`) or of another hash are refused, so that one name is one key in a store and one address in a cache.

### 2.2 How a file is cut

The same bytes cut another way have another CID. So the cut is fixed, and it is the one IPFS specifies as the profile `unixfs-v1-2025` (IPIP-499, ratified in March 2026): CID version 1, SHA-256, raw leaves, pieces of 1 MiB, at most 1024 links in a node ([`client-v4/ipfs-unixfs.mjs`](../client-v4/ipfs-unixfs.mjs)). The tests hold the code against the fixtures of the IPFS specifications and of the tests of Kubo, the reference IPFS node, up to the widest root there is (1024 pieces, a file of 1 GiB).

A stock IPFS tool gives the same CID:

```sh
ipfs add --only-hash --cid-version=1 --raw-leaves --chunker=size-1048576 --max-file-links=1024 FILE
```

A plain `ipfs add --cid-version=1` cuts pieces of 256 KiB and gives **another** CID for a file longer than that. Kubo 0.40 and later have the profile by name (`ipfs config profile apply unixfs-v1-2025`).

This version writes and reads one level of links: a file is at most 1 GiB, and there are no directories.

### 2.3 The hash on the chain

A named asset carries 32 bytes of content hash. They are the hash inside a CID:

```js
import { contentHashOf, cidOfContentHash } from './ipfs-cid.mjs';
contentHashOf('bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e');
// 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9'  (the SHA-256 of "hello world")
cidOfContentHash('b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9');
// 'bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e'
```

The chain's field needs no change to hold a CID: it already holds everything of a CID but the two bytes that say the form, and those are fixed by the rule above. A content of one block has the codec `raw`.

### 2.4 A manifest

What an application attaches to an asset is usually several things: a text, a picture, a voice. The recommended form is one small JSON file, a manifest, whose hash goes on the chain and which names the other files by their CIDs:

```json
{"nonce":"6f1d0c5e2b7a49a8a3d2c4e5f6a7b8c9","picture":"bafybei...","text":"The day we met","voice":"bafkrei..."}
```

- The manifest is one block, so the hash on the chain is the manifest's plain SHA-256 and its CID starts with `bafkrei`.
- **The `nonce` is random and matters.** A hash gives a short content away: whoever suspects what a text says can hash their guess and compare with the chain. With 16 random bytes in the manifest the hash on the chain says nothing of the content to someone who does not have the manifest. It also means that once every copy of the manifest is deleted, the hash on the chain can no longer be tied to the picture or the person. A picture's own CID, which is the plain hash of the picture, is in the manifest and not on the chain.
- An application shows a content only when every hash holds: the manifest against the chain, each file against the CID the manifest gives it.

## 3. The store and the service

The content service ([`deploy/ipfs/README.md`](../deploy/ipfs/README.md)) keeps the blocks of files in a bucket with the S3 interface (Cloudflare R2, Amazon S3, MinIO: any of them, through [`client-v4/s3-store.mjs`](../client-v4/s3-store.mjs), which signs its requests itself). It needs no database: every fact is one object in the bucket.

| | |
|---|---|
| **Reading** | `GET /ipfs/CID` to anyone: the file, a block of it (`?format=raw`), or the file as a content archive (`?format=car`). These are the addresses and answers of an IPFS gateway. |
| **Sending** | An account signs in from an application's page with its wallet, as on any website, and sends a file under its CID (`PUT /v1/files/CID`). Bytes that are another file are refused. |
| **Who holds what** | The service records which account holds which file (`GET /v1/accounts/ID/files`, `GET /v1/files/CID`). A file is kept while an account holds it. |
| **Limits** | Per file, per account and for the whole service. |
| **Removal** | The operator can remove a file: it is served to nobody and taken from nobody again. |

Two records tie a file to a person, and they are different in kind:

- **On the chain**: an asset's owner and its content hash. It is proven with the chain's proofs, by anyone, and it is the one that counts.
- **At the service**: which account sent and holds a file. It is this operator's word. It decides whose room a file uses and when its blocks are deleted, and nothing else.

### What a page does

```js
import { cidOfFile, isFile } from './ipfs-unixfs.mjs';
import { contentHashOf } from './ipfs-cid.mjs';

// Sending: the name first, then the bytes under that name.
const bytes = new Uint8Array(await file.arrayBuffer());
const cid = await cidOfFile(bytes);
await fetch(`${service}/v1/files/${cid}`, { method: 'PUT', headers: { Authorization: `Bearer ${session}` }, body: bytes });
// ... build the manifest, send it the same way, and put contentHashOf(manifestCid) on the chain.

// Reading: from this service, or from anybody who has the file. The check is the same.
const got = new Uint8Array(await (await fetch(`${anyGateway}/ipfs/${cid}`)).arrayBuffer());
if (!(await isFile(cid, got))) throw new Error('These are not the bytes that name stands for');
```

The modules a page needs (`ipfs-cid.mjs`, `ipfs-unixfs.mjs`, and `ipfs-car.mjs` and `ipfs-media.mjs` if it wants them) import nothing and run in a browser as they are. In Chrome 158 they give the same CIDs as in Node, and name a file of 2 MiB in a few milliseconds; no other browser was tried.

## 4. Where IPFS stands (28 November 2026), and what follows from it

What was read for this design, with dates, because it changed what was built:

- **The free public gateways are gone.** `ipfs.io` and `dweb.link` stopped serving programs in September 2026 and send browsers to a gateway that runs inside the browser; `trustless-gateway.link` does not answer; Cloudflare's public gateway closed in August 2024. A link to somebody else's gateway is not a way to reach a file.
- **The reference software has no dedicated maintainer.** The team that maintained Kubo, Helia and the gateway tools ended that work on 30 September 2026. Releases still appear.
- **Several storage providers that kept IPFS content closed in 2026.**
- **The specifications are stable and are what others implement**: CIDs, the UnixFS profile, the gateway's addresses and answers, content archives.
- **IPFS nodes fetch blocks over plain HTTPS** from gateways (Kubo does since version 0.36, by default), asking for one block at a time with `?format=raw`.

What follows:

1. **Depend on the formats, not on a program or on somebody's server.** This network implements the few formats it uses itself, in a few hundred lines with no dependency, and tests them against the published fixtures.
2. **The network's own gateway is the first place to read a file.** Nobody else's can be counted on.
3. **A name must never contain a server.** What is stored anywhere (on the chain, in a manifest, in a database) is the CID or its hash. An address such as `https://host/ipfs/CID` is made when a file is shown and never kept.
4. **Keep the door open.** Because the names are IPFS's, the content can move: every file can be fetched as a content archive and imported by any IPFS node or pinning service, where it has the same CID (`ipfs dag import`).

## 5. What it gives, and what it does not

**It gives:**

- **Integrity without trust.** Nobody can change a file without changing its name, and the name is anchored on the chain. This holds against the service's operator and against whoever holds the bucket.
- **Independence from one server.** The same name works at any server that has the bytes. Moving to another operator, another bucket or a real IPFS node changes no name and no record on the chain.
- **One copy of equal bytes.** Two accounts that send the same picture store it once.

**It does not give:**

1. **Availability.** A file exists while somebody keeps its bytes. Today that is one service and one bucket. The chain proves what the file was; it cannot bring it back.
2. **Decentralised storage, yet.** One operator serves the files. The names make more copies possible; nothing here makes or finds them (section 6).
3. **Privacy.** Every file is public to whoever has its CID, and the service lists what each account holds. A content that must stay private is encrypted before it is sent.
4. **Deletion everywhere.** The operator can delete a file from this service. A copy somebody fetched, or keeps under the same CID elsewhere, is out of reach. On the chain the hash stays for ever: this is why a manifest carries a nonce (2.4), and why a hash of personal data should never be put on a chain bare.
5. **A judgment of the content.** The service checks what kind of file some bytes are, not what they show. Whoever runs one answers reports and removes files; it keeps no list of known unlawful content and scans nothing.

## 6. Not built

In the order they would be worth building:

1. **The chain as the ticket.** Once assets are part of a network, the service can take a manifest because the chain names its hash for an asset, and a file because an accepted manifest names it, with no sign-in at all. Until then an account signs in and is bounded by its room.
2. **Announcing the files to the IPFS network.** An IPFS node asks a gateway only if something told it to. The way that needs no node of one's own is the network indexer (IPNI): the service publishes signed lists of the hashes it serves, as static files, with its HTTPS address, and tells an indexer once. Nodes and in-browser clients then find the gateway for those hashes by themselves. A removal is announced the same way. The indexers are few and their operators' funding is not known to us.
3. **A second copy somewhere else.** Sending each file's archive to a pinning provider, or keeping a second bucket at another company, so that one operator's loss is not the file's.
4. **Reading from several places in the page.** A page that tries this network's gateway first and others after, checking each answer, with the three modules above and nothing else.
5. **The pages themselves by CID.** Publishing each release of the wallet's page as a content archive with its CID, so that a person can check which build they run. It needs a build that anyone can reproduce, and care with origins: a page loaded under another address does not see what a browser keeps for the wallet's own address.
6. **Refusing known bad content.** Reading the shared denylist of IPFS gateways, and its format of hashed entries.
7. **Longer files and folders**: more than one level of links, directories.

Also not done: the gateway conformance suite of IPFS has not been run against the service, and no IPFS node has fetched from it. On the trial network and on the public test network its address answered the probe of IPFS nodes over HTTP/2, and gave a block and a content archive without a redirect, which is as far as that was taken.
