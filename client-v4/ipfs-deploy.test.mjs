// The content service as it is run (deploy/ipfs/start.mjs, deploy/ipfs/admin.mjs): the config it takes, what it
// writes, that its bucket's secret reaches no log line, the operator's commands against the running service, and the
// check of a bucket.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { startFakeS3 } from './s3-test-kit.mjs';
import { createMemoryStore } from './s3-store.mjs';
import { cidOfFile } from './ipfs-unixfs.mjs';
import { validateConfig, start, openObjects } from '../deploy/ipfs/start.mjs';
import { checkStore } from '../deploy/ipfs/admin.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const NETWORK = 'c8'.repeat(32), SECRET = 'a-secret-of-the-bucket-0123456789abcdef';
const freePort = () => new Promise((resolve) => { const server = net.createServer(); server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); }); });
const chainState = () => async () => ({ verified: true, state: { network_id: NETWORK, height: '10', time_micros: '1000000000', genesis: { genesis_time_micros: '0' }, config: {}, accounts: [], recovery_cases: [] } });
const run = (args) => new Promise((resolve) => { execFile(process.execPath, args, { cwd: root, timeout: 60000 }, (error, stdout, stderr) => resolve({ code: error ? error.code ?? 1 : 0, stdout, stderr })); });
const absolute = (...parts) => path.resolve(os.tmpdir(), ...parts);
const good = (more = {}) => ({
  rpc_url: 'http://127.0.0.1:26657/', trust: { app_version: '4', network_id: NETWORK, chain_id: 'time-devnet-v4-content-test' }, data_directory: absolute('time-ipfs-data'), public_origin: 'https://ipfs.example', origins: ['https://wallet.example'],
  store: { endpoint: 'https://account.r2.cloudflarestorage.com', bucket: 'time-ipfs', prefix: 'testnet-c8c8', access_key_id: 'A'.repeat(32), secret_key_file: absolute('time-ipfs-secret') }, ...more,
});

test('the config: what is not said has a default, and anything unknown or malformed is refused without quoting it', () => {
  const config = validateConfig(good());
  assert.equal(config.port, 8970); assert.equal(config.host, '127.0.0.1');
  assert.deepEqual(config.rate_limit, { per_second: 20, burst: 200 });
  assert.deepEqual(config.limits, { file_bytes: 16777216, account_bytes: 67108864, account_files: 200, total_bytes: 21474836480 });
  assert.equal(config.store.region, 'auto');
  assert.deepEqual(validateConfig(good({ store: 'memory' })).store, 'memory');
  assert.deepEqual(validateConfig(good({ origins: undefined })).origins, []);
  assert.deepEqual(['0.0.0.0', '::1', 'localhost'].map((host) => validateConfig(good({ host })).host), ['0.0.0.0', '::1', 'localhost']);
  for (const [bad, why] of [
    [{ extra: 1 }, 'an unknown setting'], [{ rpc_url: 'http://node.example:26657/' }, 'a node over plain HTTP'], [{ rpc_url: 'https://user:secret-word@node.example/' }, 'a user name in the RPC'],
    [{ trust: { app_version: '4', network_id: 'short', chain_id: 'x' } }, 'a network id'], [{ data_directory: 'relative' }, 'a relative directory'], [{ public_origin: 'https://ipfs.example/path' }, 'a path in the origin'],
    [{ public_origin: 'http://ipfs.example' }, 'plain HTTP in public'], [{ origins: ['https://wallet.example', 'https://wallet.example'] }, 'an origin twice'], [{ origins: ['https://wallet.example/'] }, 'an origin with a path'], [{ origins: 'https://wallet.example' }, 'origins not a list'],
    [{ hosts: ['Upper.example'] }, 'a host in upper case'], [{ host: 'ipfs.example' }, 'a name to listen on'], [{ host: 5 }, 'a number to listen on'], [{ host: '' }, 'nothing to listen on'], [{ trusted_proxies: ['proxy.example'] }, 'a proxy by name'], [{ port: 80 }, 'a low port'], [{ rate_limit: { per_second: 0 } }, 'no requests at all'], [{ rate_limit: { each: 1 } }, 'an unknown limit'],
    [{ store: undefined }, 'no store'], [{ store: 'disk' }, 'another word'], [{ store: { ...good().store, endpoint: 'https://account.r2.cloudflarestorage.com/time-ipfs' } }, 'the bucket in the endpoint'],
    [{ store: { ...good().store, endpoint: 'http://store.example' } }, 'a store over plain HTTP'], [{ store: { ...good().store, bucket: 'Time' } }, 'a bucket name'], [{ store: { ...good().store, prefix: '' } }, 'no prefix'], [{ store: { ...good().store, prefix: 'a/b' } }, 'a prefix of two parts'],
    [{ store: { ...good().store, access_key_id: 'short' } }, 'a key id'], [{ store: { ...good().store, secret_key_file: 'relative' } }, 'a relative secret file'], [{ store: { ...good().store, secret_access_key: SECRET } }, 'the secret in the config'],
    [{ limits: { file_bytes: 2 ** 30 + 1 } }, 'a file above one level of links'], [{ limits: { file_bytes: 100, account_bytes: 50 } }, 'a file that fits no account'], [{ limits: { files: 1 } }, 'an unknown limit'],
  ]) {
    assert.throws(() => validateConfig(good(bad)), (error) => { assert.ok(!error.message.includes('secret-word') && !error.message.includes(SECRET), why); return true; }, why);
  }
  for (const bad of [null, [], 'text']) assert.throws(() => validateConfig(bad));
});

test('the example config is one the service takes once its placeholders are filled', async () => {
  const example = JSON.parse(await readFile(new URL('../deploy/ipfs/config.example.json', import.meta.url), 'utf8'));
  example.trust = good().trust;
  example.store = { ...example.store, endpoint: 'https://account.r2.cloudflarestorage.com', bucket: 'time-ipfs', prefix: 'testnet', access_key_id: 'A'.repeat(32) };
  const config = validateConfig(example);
  assert.equal(config.public_origin, 'https://ipfs.example'); assert.equal(config.store.secret_key_file, path.resolve('/etc/time-ipfs/store-secret'));
});

test('the service as it is started: it writes its checkpoint and its lock only, logs no secret, and a second one is refused', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'time-ipfs-')), fake = await startFakeS3({ secretAccessKey: SECRET });
  const logs = [];
  let running;
  try {
    const secretFile = path.join(directory, 'store-secret'), data = path.join(directory, 'data');
    await writeFile(secretFile, `${SECRET}\n`, { mode: 0o600 });
    const config = good({ data_directory: data, port: await freePort(), store: { endpoint: fake.endpoint, bucket: fake.bucket, prefix: 'testnet-c8c8', access_key_id: fake.accessKeyId, secret_key_file: secretFile } });
    const inject = { verifiedState: chainState(), log: (level, message, fields) => logs.push(JSON.stringify({ level, message, ...fields })) };
    running = await start(config, inject);
    assert.equal((await fetch(`${running.url}/v1/health`).then((r) => r.json())).ok, true);
    const info = await fetch(`${running.url}/v1/info`).then((r) => r.json());
    assert.equal(info.network_id, NETWORK); assert.equal(info.profile.name, 'unixfs-v1-2025'); assert.equal(info.profile.chunk_bytes, 1048576); assert.deepEqual(info.sign_in_origins, ['https://wallet.example']);
    await assert.rejects(start(config, inject), /Another content service|already serves/);
    // The token of the operator's routes: written for this user alone while the service runs. Coming from this
    // machine without it opens no operator's route.
    assert.match((await readFile(path.join(data, 'admin.token'), 'utf8')).trim(), /^[0-9a-f]{64}$/);
    assert.equal((await fetch(`${running.url}/v1/admin/collect`, { method: 'POST' })).status, 404);
    assert.equal((await fetch(`${running.url}/v1/admin/remove`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${'f'.repeat(64)}` }, body: '{}' })).status, 404);
    // The operator's commands, run as an operator runs them, against the service that runs.
    const configFile = path.join(directory, 'config.json'), file = path.join(directory, 'note.txt');
    await writeFile(configFile, JSON.stringify(config)); await writeFile(file, 'kept by the operator\n');
    const cid = await cidOfFile(new TextEncoder().encode('kept by the operator\n'));
    const admin = async (...args) => { const done = await run(['deploy/ipfs/admin.mjs', configFile, ...args]); return { ...done, json: (() => { try { return JSON.parse(done.stdout); } catch { return null; } })() }; };
    const check = await admin('check');
    assert.equal(check.code, 0, check.stderr); assert.equal(check.json.ok, true); assert.deepEqual(check.json.steps.map((entry) => entry.step), ['put', 'get', 'get a range', 'head', 'list', 'remove']);
    assert.deepEqual((await admin('cid', file)).json.cid, cid);
    const added = await admin('add', file);
    assert.equal(added.code, 0, added.stderr); assert.equal(added.json.cid, cid); assert.equal(added.json.type, 'text/plain; charset=utf-8');
    assert.equal(await fetch(`${running.url}/ipfs/${cid}`).then((r) => r.text()), 'kept by the operator\n');
    assert.deepEqual((await admin('status')).json.holds, { bytes: 21, files: 1 });
    assert.deepEqual((await admin('remove', cid, 'a test')).json, { cid, removed: true, accounts: 1, blocks: 1 });
    assert.equal((await fetch(`${running.url}/ipfs/${cid}`)).status, 410);
    assert.equal((await admin('allow', cid)).json.was_removed, true);
    assert.deepEqual((await admin('collect')).json, { kept: 0, deleted: 0, bytes: 0 });
    const wrong = await admin('remove', 'not-a-cid');
    assert.notEqual(wrong.code, 0); assert.match(wrong.stderr, /Not a CID/);
    assert.notEqual((await admin('nonsense')).code, 0);
    // Nothing of the probe or of the removed file is left in the bucket.
    assert.deepEqual([...fake.objects.keys()], []);
    await running.close(); running = null;
    // What it wrote: its checkpoint, at most; the lock and the token are gone.
    assert.deepEqual((await readdir(data)).filter((name) => name !== 'checkpoint.json'), []);
    const said = logs.join('\n');
    assert.match(said, /time content service started/);
    assert.ok(!said.includes(SECRET) && !said.includes(fake.accessKeyId) && !/Signature=|Credential=/.test(said), 'no log line carries the secret, the key id or a signature');
    assert.match(said, /"bucket":"test-bucket","prefix":"testnet-c8c8"/);
  } finally { await running?.close().catch(() => {}); await fake.close(); await rm(directory, { recursive: true, force: true }); }
});

test('a secret file that is missing, empty or not one line is refused without a word of what it holds', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'time-ipfs-'));
  try {
    const store = { ...good().store, secret_key_file: path.join(directory, 'secret') };
    await assert.rejects(openObjects(store), /cannot be read/);
    for (const text of ['', 'short', `${SECRET}\n${SECRET}`, `key = ${SECRET}`]) {
      await writeFile(store.secret_key_file, text);
      await assert.rejects(openObjects(store), (error) => /one line, and nothing else/.test(error.message) && !error.message.includes('a-secret'));
    }
    await writeFile(store.secret_key_file, `  ${SECRET}\r\n`);
    assert.equal(typeof (await openObjects(store)).put, 'function');
    assert.equal(typeof (await openObjects('memory')).put, 'function');
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('the check of a bucket says which step failed', async () => {
  assert.equal((await checkStore(createMemoryStore())).ok, true);
  const lossy = { ...createMemoryStore(), get: async () => null };
  await assert.rejects(checkStore(lossy), /did not give back what was put/);
  const memory = createMemoryStore();
  await assert.rejects(checkStore({ ...memory, list: async () => ({ entries: [], more: false }) }), /did not list/);
  await assert.rejects(checkStore({ ...memory, get: async (key, options) => { const found = await memory.get(key); return options?.range ? { bytes: found.bytes.subarray(0, 100), size: found.size } : found; } }), /the part that was asked for/);
  await assert.rejects(checkStore({ ...memory, remove: async () => {} }), /still holds what was removed/);
});
