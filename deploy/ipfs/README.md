# Content service

The chain keeps a hash of what an account attaches to something it owns, never the content: a picture, a voice, a text live off the chain. This service is where they live. It keeps files in a bucket with the S3 interface, names each by its IPFS content identifier (CID), serves them to anyone as an IPFS gateway does, and takes them from accounts that signed in with their wallet.

It holds no key of any account and signs nothing on the chain. Its one secret is the key of its bucket.

Why IPFS names, what they give a Time network and what they do not: [`docs/ipfs.md`](../../docs/ipfs.md).

## What it does, and what it does not

- **A file's name is computed from its bytes.** The CID of a file is the hash of its bytes, cut the one way IPFS specifies as `unixfs-v1-2025` ([`client-v4/ipfs-unixfs.mjs`](../../client-v4/ipfs-unixfs.mjs)). A file of at most 1 MiB is one block and its CID starts with `bafkrei`; a longer one is cut into pieces of 1 MiB under a root that lists them, and its CID starts with `bafybei`. Stock IPFS tools give the same CID for the same file.
- **The 32 bytes of hash inside a CID are what the chain holds** ([`client-v4/ipfs-cid.mjs`](../../client-v4/ipfs-cid.mjs), `contentHashOf` and `cidOfContentHash`). For a file of one block that is the file's plain SHA-256.
- **Nobody has to believe this service.** A page that fetches a file cuts it again and compares the CID (`isFile`). The service can lose a file or refuse to serve one; it cannot pass off other bytes under a name. It does not believe its own bucket either: every block is checked against its name before it is served, and a block that is not what its name says is answered with 502 and logged.
- **Bytes are taken under their own name only.** Whoever sends a file says its CID first (`PUT /v1/files/CID`). The service cuts the bytes itself and refuses them, with the CID they do have, if it is another. It never stores blocks somebody else cut.
- **A file is what this service cut.** A block is kept under the CID it was made with and read under no other. Bytes that somebody sent as a file of one block are never read as the root of a file, whatever they look like, and a root is put together only when it is cut as this service cuts: nobody makes it serve a "file" that it did not take as one.
- **A file is kept while somebody holds it.** Each account that sent a file holds it. When the last holder lets go, a clean-up deletes its blocks, except those another held file shares. The clean-up runs at start, every hour, at every removal, and before a file is taken that would not fit beside the blocks that wait to be deleted: taking and letting go in turn does not fill the bucket past `total_bytes`.
- **What a visitor's browser may do with a file.** A file is served as a picture, a sound, plain text or JSON only when its own bytes say it is one ([`client-v4/ipfs-media.mjs`](../../client-v4/ipfs-media.mjs)); a web page is served as text, and every other file as a download. Every answer carries `X-Content-Type-Options: nosniff` and a sandboxing `Content-Security-Policy`, and the service sets no cookie. **Give it a host name of its own**: files that accounts sent must not share an origin with a wallet, an API or any page that keeps something for a visitor.
- **It is one copy, at one operator.** A file is available while this service and its bucket are. The names make a second copy possible anywhere (below, "Taking the content elsewhere"); this service does not make one.
- **It does not announce its files to the IPFS network.** An IPFS node finds them only when it is told to ask this gateway. See `docs/ipfs.md` for what announcing would take.
- **Everything it holds is public**: the files, who holds which, and when they were sent. Whoever wants a content to stay private encrypts it before sending it.

## Running it

Node 26 and this repository's `client-v4/` and `web-v4/shared/verifier/` (the installed proof verifier). It uses no npm packages: the S3 requests are signed by [`client-v4/s3-store.mjs`](../../client-v4/s3-store.mjs).

```sh
cp deploy/ipfs/config.example.json /etc/time-ipfs/config.json   # then edit it
install -m 600 /dev/stdin /etc/time-ipfs/store-secret            # paste the secret of the bucket's access key, then Ctrl-D
node deploy/ipfs/admin.mjs /etc/time-ipfs/config.json check      # can the bucket be written, read, listed and cleaned?
node deploy/ipfs/start.mjs /etc/time-ipfs/config.json
```

| Setting | Meaning |
|---|---|
| `rpc_url` | The CometBFT RPC of a node of the network: `https://`, or `http://` on this machine only. An origin, nothing after it. Sign-ins are checked against it, with proofs. |
| `trust` | The trust manifest, the same object the SDK's `createClient({trust})` takes, installed from a source independent of the node. |
| `data_directory` | Where it keeps its files (below). One service per directory. |
| `public_origin` | **This service's own public address**, such as `https://ipfs.example`. It answers under that host name, and the addresses it hands out start with it. |
| `origins` | The origins whose pages may sign accounts in: the wallet's, an application's. A page of any other origin reads files and nothing else. Default: none, and then nobody sends a file but the operator. |
| `hosts` | Extra `Host` values answered. The host of `public_origin` always is, and the loopback address with the port. |
| `port`, `host` | Where it listens: `host` is an IP address of this machine (or `localhost`). Default `127.0.0.1:8970`. |
| `trusted_proxies` | The addresses of your reverse proxies: for a request from one of them the caller is read from `X-Forwarded-For` (from the right). The rate limit is per caller. |
| `rate_limit` | `{per_second, burst}` per caller. Default 20 and 200. Reading a file takes a fifth and a fifth more for each piece beyond the first (a file of 16 MiB: 3.2), a sign-in three, sending a file five. |
| `rpc_timeout_seconds` | Each request to the node gives up after this long. Default 10. |
| `store` | The bucket: `endpoint` (an origin; for Cloudflare R2 `https://ACCOUNT.r2.cloudflarestorage.com`), `bucket`, `region` (`auto` for R2, the default), `prefix` (this service's folder in the bucket), `access_key_id`, and `secret_key_file`, the absolute path of a file that holds the secret on one line and nothing else. Or the word `"memory"`: nothing is kept across a restart, for a trial on one machine. |
| `limits` | `file_bytes` (one file; default 16 MiB), `account_bytes` (all files of one account; 64 MiB), `account_files` (200), `total_bytes` (everything; 20 GiB). |

**The secret is not in the config file.** It is read from `secret_key_file` at start, used to sign the requests to the bucket, and written nowhere: no log line, answer or error of this service carries it, the access key's id or a signature. Give the key the least it needs: read and write on this one bucket.

**One service per prefix.** Every change (taking a file, letting go, the clean-up) runs in one line inside the process. Two services on the same prefix of the same bucket would break that: the clean-up of one could delete blocks the other is writing. The lock of the data directory keeps a second instance off the same machine; nothing keeps one off another machine but the operator. Give each network its own prefix: accounts are numbered per network.

**Memory.** A file being sent is held in memory whole; at most eight are read at once, and one of an account at a time: `file_bytes` times eight is the room uploads can take. Blocks that were read are kept in memory up to 64 MiB, as copies of their own bytes. A file is sent to a caller one piece at a time, and the next piece is read only once the caller has taken the one before: a caller that reads slowly, or not at all, or that hung up, has no more read for it than it takes, and a connection on which nothing moves for two minutes is ended.

### Its files

In `data_directory`, and nothing else:

- `checkpoint.json`: the newest block header its light client verified. The trust anchor of a network expires after seven days: without this file, a service that starts again after a week could check no sign-in. It holds no account and no file.
- `watch.lock` while it runs (the lock of [`deploy/watch/start.mjs`](../watch/start.mjs)).
- `admin.token` while it runs: the token of the operator's routes (below), made anew at every start, readable by the service's user alone.

Everything else is in the bucket, under the prefix, one object per fact:

| Key | What it is |
|---|---|
| `b/CID` | A block: its bytes, under the CID it was made with. |
| `p/ACCOUNT/CID-SIZE-SECONDS` | `ACCOUNT` holds the file `CID`: an empty object. `SIZE` is the file's length, `SECONDS` when it was taken (Unix time). **This marker is the truth of who holds what**: the limits are counted from it, and a file is kept while one of them names it. |
| `c/CID/ACCOUNT` | The same fact from the file's side, an index of the markers above: an empty object. |
| `x/CID` | The operator removed this file: `{"at","reason"}`. |

A machine that replaces a lost one goes on with what the bucket holds. Sessions are in memory: after a restart the accounts sign in again.

**When a request to the bucket fails half way through a change** (after its retries), the counts in memory are read from the bucket again before they are used, and the next clean-up puts the bucket right: an index entry without its marker is removed, a marker without its index entry gets one, the markers of a removed file are removed, and the blocks nobody holds are deleted. A clean-up reads both lists of markers whole before it changes anything, and deletes nothing when a list or the root of a held file cannot be read; it then says which, and the operator removes that file (`remove`) or mends the bucket.

## The routes

A refusal is `{"error": "<words>"}` with its status, and is never kept by a cache (`no-store`). Every route is rate-limited per caller (an IPv4 address or an IPv6 /64): 429 with `Retry-After`. When the bucket does not answer: 503 with `Retry-After`, in the service's own words and none of the store's. An address is taken as it is written: one that reads as another once its dots are resolved (`/a/../ipfs/CID`) is refused with 400.

### To anyone

| Route | Answer |
|---|---|
| `GET`, `HEAD /ipfs/CID` | The file. `Content-Type` from the file's own bytes; `Etag: "CID"`; `Cache-Control: public, max-age=29030400, immutable`; `X-Ipfs-Path`, `X-Ipfs-Roots`. `Vary: Accept` (the same address gives a block or an archive to whoever asks for one in the `Accept` header). One `Range` is followed (206; 416 when it lies outside the file); `?filename=NAME` names it; `?download=true` makes it a download. 404 when the service does not hold it under that name, 410 when the operator removed it or one of its pieces, 422 for a root that this service did not cut (ask for it as a block, with `?format=raw`). |
| `GET`, `HEAD /ipfs/CID?format=raw` | One block as it is kept, under the CID it was made with: `application/vnd.ipld.raw`, `Etag: "CID.raw"`. This is what an IPFS node asks a gateway for. Also chosen by `Accept: application/vnd.ipld.raw`; the address wins over the header. The same hash under the other codec names nothing here: 404. |
| `GET`, `HEAD /ipfs/CID?format=car` | The file as a content archive (CAR, version 1): the root first, then its pieces, each with its CID. `dag-scope=block` gives the first block only; `entity` and `all` the whole file. `entity-bytes` is refused (400). |
| `GET /ipfs/bafkqaaa` | 200 and nothing: the address by which IPFS nodes learn that this is a gateway. |
| `GET /v1/info` | The network, this service's address, the limits, how files are cut, the kinds served as themselves, the origins that may sign accounts in. |
| `GET /v1/files/CID` | `{cid, content_hash, address, held_by: [accounts], more}`; 404 when nobody holds it; 410 `{cid, removed: true, removed_at}` when the operator removed it. |
| `GET /v1/accounts/ID/files` | `{account, files: [{cid, size, added, content_hash, address}], more}`, in the order of the CIDs, 100 at a time; `?after=CID` goes on. `ID` is an account's number, or `operator`. |
| `GET /v1/health` | `{"ok":true}` to anyone; the counts to a request made straight to the service on this machine (the loopback address and host name, none of the headers a proxy adds). |

Any page may read these answers (`Access-Control-Allow-Origin: *`): a page needs the bytes to check them.

This is the part of the IPFS gateway specifications that a store of single files can answer: blocks (which a trustless gateway must serve), archives of a file, and the file itself. There are no directories, no paths under a CID and no `/ipns/`. The gateway conformance suite of IPFS has not been run against it.

### To an account that signed in

A page of one of `origins` asks the wallet to sign a login for its own origin, as for any website ([`docs/integration-guide.md`](../../docs/integration-guide.md)), with a challenge of this service:

| Route | Body | Answer |
|---|---|---|
| `POST /v1/challenge` | none | `200 {"purpose":"login","origin","networkId","nonce","issuedAt","expiresAt"}`: a login challenge for the page's origin, valid for three minutes, used once. |
| `POST /v1/session` | `{"proof":{message, signature}}` | `201 {"session","account","name","expires_at","holds":{bytes, files},"limits"}`. `proof` is `TimeSDK.signLogin(challenge, ...)` by the account's sign-in key. 403 when the proof does not hold. |
| `GET /v1/session` | none | The same without `session`. |
| `DELETE /v1/session` | none | `{"ended":true}`. |
| `PUT /v1/files/CID` | the bytes of the file | `201 {"cid","content_hash","size","pieces","type","address","held":true}`; 200 when the account held it already. 422 `{"error","cid"}` when the bytes are another file (`cid` is the one they are); 413 above `file_bytes`; 507 when the account's room or the service's is used up; 451 when the operator removed that file or a piece of it; 429 while another file of the same account is being sent (one at a time). |
| `DELETE /v1/files/CID` | none | `{"cid","held":false,"holds"}`; 404 when the account did not hold it. |

The session is sent back as `Authorization: Bearer SESSION`. It lasts 30 minutes, belongs to the origin that signed in, and is kept in memory only. No cookie is set, so no page of another site can act with a visitor's session. An account has eight sessions at most: a ninth sign-in ends its own oldest one, never another account's. **A session is not checked against the chain again**: an account whose sign-in key was replaced, or that was frozen, after it signed in sends and lets go of files until that session ends, half an hour at most.

A program that is no browser names the origin in the body: `POST /v1/challenge {"origin": ...}` and `POST /v1/session {"origin": ..., "proof": ...}`. It must be one of `origins` all the same: what is checked is that the account signed a login for a listed origin.

The proof is the one a website login takes ([`client-v4/server-auth.mjs`](../../client-v4/server-auth.mjs), `verifyLogin`): the message is signed by a key the account has in a **verified** state, at its authority epoch, and the login rule of the wallet library lets that key sign in now. On an account with security rules only its sign-in key does, and not while the account is frozen.

### The operator's commands

They talk to the service on this machine, at its loopback address, with the token the service wrote to `admin.token` in its data directory when it started: run them as the service's user. **Coming from this machine is not enough to be the operator**: a reverse proxy on the same machine that adds no header of its own (nginx's bare `proxy_pass`) looks exactly like a program of this machine, so the routes ask for the token too. Without it, through a proxy that names the caller, from a page or under the public name, there is no such route (404).

```sh
node deploy/ipfs/admin.mjs CONFIG check                # write, read, list and delete one probe object in the bucket
node deploy/ipfs/admin.mjs CONFIG cid FILE             # the CID a file has, without sending it anywhere
node deploy/ipfs/admin.mjs CONFIG add FILE             # take a file as the operator's own
node deploy/ipfs/admin.mjs CONFIG remove CID [REASON]  # served to nobody, held by nobody, taken from nobody again; blocks deleted
node deploy/ipfs/admin.mjs CONFIG allow CID            # take a removal back (the file is not brought back)
node deploy/ipfs/admin.mjs CONFIG collect              # delete the blocks no held file needs, now
node deploy/ipfs/admin.mjs CONFIG status               # what the service holds and has done
```

**Removing a file** is how an operator answers a report. From the moment the command is taken, also while a clean-up runs, the file's address answers 410, for the file and for its first block, and so does every held file that carries it as a piece; then every account that held it holds it no longer, it is taken from nobody again, alone or as a piece of another file, and its blocks are deleted, except pieces another held file shares. Bytes that lie inside another file but not as one of its pieces are another file's: remove that one too. A copy somebody fetched earlier, or keeps elsewhere under the same CID, is out of this service's reach.

## Behind a reverse proxy

The service listens on the loopback address. Give it its own host name and pass every path to it. With nginx (the proxy's address goes in `trusted_proxies`, here the same machine):

```nginx
server {
    server_name ipfs.example;
    location / {
        proxy_pass http://127.0.0.1:8970;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        # The caller's own address, set here, never taken from the request: every caller is counted on its own.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Forwarded "";
        proxy_set_header X-Real-IP "";
        client_max_body_size 16m;      # limits.file_bytes
        proxy_request_buffering off;
    }
}
```

An IPFS node that fetches blocks over HTTP wants HTTPS and HTTP/2, and follows no redirect: the proxy or the content network in front must offer both, and the answers must come from this service itself. A content network may keep what `/ipfs/` answers for as long as it likes: a CID never names other bytes. It must not keep the answers of `/v1/`, and after a removal its copy of that address must be cleared.

## Taking the content elsewhere

Every file can be fetched as an archive and imported by any IPFS node or pinning service, where it keeps its CID:

```sh
curl -o file.car 'https://ipfs.example/ipfs/CID?format=car'
ipfs dag import file.car
```

## Limits

- A file: `file_bytes`, and never more than 1 GiB (one level of links). A JSON body: 8 KiB. Sign-ins checked at once: 8 (each reads a verified state). Files being read at once: 8, one of an account. Sessions: 20,000, eight of an account.
- A clean-up reads every held file of several pieces once and lists the whole prefix; while it runs, files that are sent wait for it. On a bucket near its limit that is felt.
- Who holds a file, and what an account holds, is read from the bucket at every request (`GET /v1/files/CID`, `GET /v1/accounts/ID/files`): a list each.
- The kinds served as themselves: PNG, JPEG, GIF, WebP and AVIF pictures; MP3, MP4 audio, Ogg, WebM, WAV and FLAC sound; MP4 video; JSON and plain text of one block and at most 256 KiB. Everything else is a download.
- The service follows one node for its sign-ins. A node that lies cannot sign anybody in: the account's state is verified. A node that is down means nobody signs in; files are served all the same.
- What has run beyond the tests, on a trial network (30 November 2026): the service behind a content network and the network's proxy, with a store on the trial's machine standing in for a bucket (the store of the tests, which checks every signature): an account signed in against the trial's chain, sent files and read them back in every form, 18 steps of 18; the address answered over HTTP/2.
- What has run with a real bucket (Cloudflare R2, 1 December 2026). From the operator's computer, run once by hand: the six calls of `admin.mjs check`; an empty object; an object that is not there (asked for, asked about, removed); a list of seven keys read three at a time; a part at the end of an object and one that reaches past it; then this service on that computer over the bucket, in a folder of its own: the 18 steps of the check, a clean-up that left the folder empty, a file of four pieces, a second store started over the same folder that found the file, its holder and the counts, a removal by the operator (the file answered 410 at once, and refused with 451 when sent again), and the file allowed again. Then on the public test network, where the service has run since that day behind a content network and the network's proxy, at an address under the network's own name and certificate: the 18 steps through that address; and what a browser's page sends and needs, sent by a program: the question a browser asks before each request, the requests with their `Origin` header, and that a page of another site gets no challenge, no session with a proof made for another page, and no answer it may read, 9 steps of 9. The address answers over HTTP/2 and TLS 1.3. The content network in front keeps no copy of a file, so a file the operator removes stops being served at the address at once.
- What has run in a browser (Chrome 158, the same day): a page of another origin, on the operator's computer, using the service on the same computer: it signed an account in, named two files as the service does, sent them, read them back whole and in parts, fetched their blocks one by one and rebuilt them, each checked against its name in the browser; a picture sent as a file was shown by an image element; a web page sent as a file came back as plain text, and its script did not run in a frame. 17 steps of 17. The page asked its own server to sign the login, as a page asks the wallet; no wallet page took part.
- Not verified here: no page has used the service from a browser through a public address (see "A page that uses the service" below); no IPFS node has fetched from it; the gateway conformance suite was not run; the operator's commands for a file (`remove`, `allow`, `collect`) were not run on a network's machine; nginx itself was not run in front of it; no Safari, no Firefox, no phone. The names are held against the fixtures of the IPFS specifications and of Kubo's tests, and the S3 signatures against the examples Amazon publishes. An independent review found eighteen defects in the first version, each shown by a failing test; they are corrected, and its tests are in the suite (`client-v4/review-ipfs-1.test.mjs`, `review-ipfs-2.test.mjs`). The corrections were not read a second time.
- **A page that uses the service** must be allowed to by its own content security policy: the service's address in `connect-src` (and in `img-src` or `media-src` for what it shows). Being listed among the service's `origins` is the service's half only. The wallet's pages allow themselves and the faucet and nothing else, so although the wallet's address is listed, no page of it can reach the service from a browser as the wallet is today.
