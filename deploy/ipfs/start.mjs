#!/usr/bin/env node
// The content service process: files named by their IPFS CID, kept in a bucket with the S3 interface, served to
// anyone and taken from the accounts of a Time network (client-v4/ipfs-service.mjs says what it does and why).
// Reads one JSON config file.
//
// It holds no key of any account and signs nothing on the chain. Its one secret is the key of its bucket, which it
// reads from a file of its own (`store.secret_key_file`) and never writes anywhere: not in a log line, an answer or
// an error.
//
// What it writes in its data directory, and nothing else: checkpoint.json (the newest block header its light client
// verified) and, while it runs, the lock that keeps a second instance off the same directory and admin.token, the
// token of the operator's routes, made anew at every start and readable by this user alone. Everything it keeps of
// anybody is in the bucket, under its prefix.
import { mkdir, readFile, open, rename, chmod, unlink } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../../client-v4/time-sdk.js';
import * as installedVerifier from '../../client-v4/proof-verifier.mjs';
import { createRpc } from '../../client-v4/indexer.mjs';
import { createStateReader } from '../../client-v4/api.mjs';
import { checkpointFile } from '../../client-v4/alert-push.mjs';
import { createS3Store, createMemoryStore } from '../../client-v4/s3-store.mjs';
import { createContentStore, LIMITS } from '../../client-v4/ipfs-store.mjs';
import { createIpfsService } from '../../client-v4/ipfs-service.mjs';
import { claim, jsonLog, readConfig, LOCK_LOST_EXIT } from '../watch/start.mjs';

const KEYS = ['rpc_url', 'trust', 'data_directory', 'public_origin', 'origins', 'hosts', 'host', 'port', 'trusted_proxies', 'rate_limit', 'rpc_timeout_seconds', 'store', 'limits'];
const STORE_KEYS = ['endpoint', 'bucket', 'region', 'prefix', 'access_key_id', 'secret_key_file'];
const LIMIT_KEYS = { file_bytes: 'maxFileBytes', account_bytes: 'accountBytes', account_files: 'accountFiles', total_bytes: 'totalBytes' };
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
/// The file of the data directory that holds, while the service runs, the token of the operator's routes.
export const ADMIN_TOKEN_FILE = 'admin.token';

/// Checks a config and fills in the defaults. Throws on anything unknown or malformed, and never puts a value of the
/// config in the message.
export function validateConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw new Error('The config is a JSON object');
  const unknown = Object.keys(config).filter((k) => !KEYS.includes(k));
  if (unknown.length) throw new Error(`Unknown config setting (${unknown.length}); allowed: ${KEYS.join(', ')}`);
  let rpc;
  try { rpc = new URL(config.rpc_url); } catch { throw new Error('rpc_url is the address of a CometBFT RPC'); }
  if (typeof config.rpc_url !== 'string' || rpc.username || rpc.password || !(rpc.protocol === 'https:' || (rpc.protocol === 'http:' && LOOPBACK.has(rpc.hostname))) || `${rpc.origin}/` !== rpc.href) throw new Error('rpc_url is an https:// origin (http:// only on this machine), with no path and no user name');
  const trust = config.trust;
  if (!trust || typeof trust !== 'object' || String(trust.app_version) !== '4' || !/^[0-9a-f]{64}$/.test(trust.network_id ?? '') || typeof trust.chain_id !== 'string' || !trust.chain_id) throw new Error('trust is the application-4 trust manifest the SDK takes (app_version, network_id, chain_id, ...)');
  if (typeof config.data_directory !== 'string' || !path.isAbsolute(config.data_directory)) throw new Error('data_directory is an absolute path');
  const origin = (value, name) => {
    let url; try { url = new URL(value); } catch { url = null; }
    if (typeof value !== 'string' || !url || url.origin !== value || url.username || !(url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK.has(url.hostname)))) throw new Error(`${name} is a public https:// origin with no path (http:// only on this machine)`);
    return value;
  };
  origin(config.public_origin, 'public_origin');
  const origins = config.origins ?? [];
  if (!Array.isArray(origins) || origins.length > 64) throw new Error('origins lists at most 64 origins whose pages may sign accounts in');
  origins.forEach((value) => origin(value, 'each of origins'));
  if (new Set(origins).size !== origins.length) throw new Error('origins names an origin twice');
  const hosts = config.hosts ?? [];
  if (!Array.isArray(hosts) || !hosts.every((h) => typeof h === 'string' && /^(?:\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::[0-9]{1,5})?$/.test(h))) throw new Error('hosts lists extra Host header values in lower case, each "name" or "name:port"');
  const proxies = config.trusted_proxies ?? [];
  if (!Array.isArray(proxies) || !proxies.every((p) => typeof p === 'string' && net.isIP(p) !== 0)) throw new Error('trusted_proxies lists the IP addresses of your own reverse proxies');
  const integer = (value, name, fallback, min, max) => {
    const number = value ?? fallback;
    if (!Number.isSafeInteger(number) || number < min || number > max) throw new Error(`${name} is a whole number from ${min} to ${max}`);
    return number;
  };
  const limit = config.rate_limit ?? {};
  if (!limit || typeof limit !== 'object' || Array.isArray(limit) || Object.keys(limit).some((k) => !['per_second', 'burst'].includes(k))) throw new Error('rate_limit takes per_second and burst');
  const perSecond = integer(limit.per_second, 'rate_limit.per_second', 20, 1, 1000);
  // Where the files are kept: a bucket with the S3 interface, or (the word "memory") nothing at all, for a trial.
  let store = config.store;
  if (store !== 'memory') {
    if (!store || typeof store !== 'object' || Array.isArray(store) || Object.keys(store).some((k) => !STORE_KEYS.includes(k))) throw new Error(`store is "memory" or takes ${STORE_KEYS.join(', ')}`);
    let endpoint; try { endpoint = new URL(store.endpoint); } catch { endpoint = null; }
    if (typeof store.endpoint !== 'string' || !endpoint || endpoint.origin !== store.endpoint || endpoint.username || !(endpoint.protocol === 'https:' || (endpoint.protocol === 'http:' && LOOPBACK.has(endpoint.hostname)))) throw new Error('store.endpoint is the https:// origin of the object store, with no path (for R2: https://ACCOUNT.r2.cloudflarestorage.com)');
    if (typeof store.bucket !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(store.bucket)) throw new Error('store.bucket is the name of the bucket');
    if (typeof (store.region ?? 'auto') !== 'string' || !/^[a-z0-9-]{1,32}$/.test(store.region ?? 'auto')) throw new Error('store.region is the region of the bucket ("auto" for R2)');
    if (typeof store.prefix !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(store.prefix)) throw new Error('store.prefix is the folder of this service in the bucket: lower-case letters, digits and . _ -');
    if (typeof store.access_key_id !== 'string' || !/^[A-Za-z0-9]{8,128}$/.test(store.access_key_id)) throw new Error('store.access_key_id is the id of the bucket\'s access key');
    if (typeof store.secret_key_file !== 'string' || !path.isAbsolute(store.secret_key_file)) throw new Error('store.secret_key_file is the absolute path of a file that holds the secret of the access key, and nothing else');
    store = { endpoint: store.endpoint, bucket: store.bucket, region: store.region ?? 'auto', prefix: store.prefix, access_key_id: store.access_key_id, secret_key_file: path.resolve(store.secret_key_file) };
  }
  const given = config.limits ?? {};
  if (!given || typeof given !== 'object' || Array.isArray(given) || Object.keys(given).some((k) => !Object.hasOwn(LIMIT_KEYS, k))) throw new Error(`limits takes ${Object.keys(LIMIT_KEYS).join(', ')}`);
  const limits = {
    file_bytes: integer(given.file_bytes, 'limits.file_bytes', LIMITS.maxFileBytes, 1, 2 ** 30),
    account_bytes: integer(given.account_bytes, 'limits.account_bytes', LIMITS.accountBytes, 1, 2 ** 40),
    account_files: integer(given.account_files, 'limits.account_files', LIMITS.accountFiles, 1, 100000),
    total_bytes: integer(given.total_bytes, 'limits.total_bytes', LIMITS.totalBytes, 1, 2 ** 50),
  };
  if (limits.file_bytes > limits.account_bytes || limits.account_bytes > limits.total_bytes) throw new Error('limits: a file fits in an account\'s room, and an account\'s room in the whole');
  // Where it listens: an address of this machine, said as an address (or "localhost"). The loopback address unless said.
  const host = config.host ?? '127.0.0.1';
  if (typeof host !== 'string' || (host !== 'localhost' && net.isIP(host) === 0)) throw new Error('host is the IP address the service listens on ("127.0.0.1" unless said)');
  return {
    rpc_url: rpc.href, trust, data_directory: path.resolve(config.data_directory), public_origin: config.public_origin, origins: [...origins], hosts: hosts.map((h) => h.toLowerCase()),
    host, port: integer(config.port, 'port', 8970, 1024, 65535),
    trusted_proxies: [...proxies], rate_limit: { per_second: perSecond, burst: integer(limit.burst, 'rate_limit.burst', 200, perSecond, 10000) },
    rpc_timeout_seconds: integer(config.rpc_timeout_seconds, 'rpc_timeout_seconds', 10, 1, 120), store, limits,
  };
}

/// The object store of a checked config. The secret is read from its file here and handed to the signer; a file
/// that is missing, empty or holds more than one line is refused without a word of what it holds.
export async function openObjects(store, inject = {}) {
  if (inject.objects) return inject.objects;
  if (store === 'memory') return createMemoryStore();
  let secret;
  try { secret = (await readFile(store.secret_key_file, 'utf8')).trim(); } catch { throw new Error('store.secret_key_file cannot be read'); }
  if (secret.length < 16 || /\s/.test(secret)) throw new Error('store.secret_key_file holds the secret of the access key on one line, and nothing else');
  return createS3Store({ endpoint: store.endpoint, bucket: store.bucket, region: store.region, prefix: store.prefix, accessKeyId: store.access_key_id, secretAccessKey: secret, ...(inject.fetcher ? { fetcher: inject.fetcher } : {}) });
}

/// Starts the service. `inject` replaces parts for tests: objects, rpc, verifiedState, fetcher, log, now.
export async function start(rawConfig, inject = {}) {
  const config = validateConfig(rawConfig), log = inject.log || jsonLog();
  await mkdir(config.data_directory, { recursive: true, mode: 0o700 });
  let service, checkpoints, refresher, tokenFile = null;
  let release;
  try {
    release = await claim(config.data_directory, {
      onLost: async (why) => {
        log('error', `this content service lost the lock of its data directory (${why}) and stops, exit code ${LOCK_LOST_EXIT}, so that only one instance writes to its bucket`);
        await service?.close().catch(() => {});
      },
    });
  } catch (error) {
    throw new Error(String(error.message).replace(/^Another watch \(/, 'Another content service (').replace(/^This process already watches /, 'This process already serves '));
  }
  try {
    const objects = await openObjects(config.store, inject);
    const limits = { maxFileBytes: config.limits.file_bytes, accountBytes: config.limits.account_bytes, accountFiles: config.limits.account_files, totalBytes: config.limits.total_bytes };
    const store = createContentStore({ objects, limits, log, ...(inject.now ? { now: inject.now } : {}) });
    checkpoints = checkpointFile(path.join(config.data_directory, 'checkpoint.json'));
    const rpc = inject.rpc || createRpc(config.rpc_url, { timeoutMs: config.rpc_timeout_seconds * 1000 });
    const reader = inject.verifiedState || createStateReader({ rpc, trust: config.trust, verifier: installedVerifier, storage: checkpoints.scope('state') });
    // A verified read that takes too long is given up: whoever asked is refused and may ask again.
    const verifiedState = (selection) => Promise.race([reader(selection), new Promise((_, reject) => { const t = setTimeout(() => reject(new Error('The node did not answer in time')), config.rpc_timeout_seconds * 1500); t.unref?.(); })]);
    service = await createIpfsService({
      store, networkId: config.trust.network_id, verifiedState, origins: config.origins, publicOrigin: config.public_origin, hosts: config.hosts, host: config.host, port: config.port,
      trustedProxies: config.trusted_proxies, rateLimit: { perSecond: config.rate_limit.per_second, burst: config.rate_limit.burst }, log, ...(inject.now ? { now: inject.now } : {}),
    });
    // The token that opens the operator's routes, made anew at every start and written where this user alone reads
    // it: deploy/ipfs/admin.mjs takes it from there. Coming from this machine is not enough to be the operator.
    tokenFile = path.join(config.data_directory, ADMIN_TOKEN_FILE);
    const temporary = `${tokenFile}.${process.pid}.tmp`, handle = await open(temporary, 'w', 0o600);
    try { await handle.writeFile(`${service.adminToken}\n`); await handle.sync(); } finally { await handle.close(); }
    await chmod(temporary, 0o600).catch(() => {});
    await rename(temporary, tokenFile);
    // The light client moves only when somebody signs in; on a quiet service it is moved on a timer, so that a week
    // without a sign-in does not let the trust anchor expire.
    refresher = setInterval(() => { verifiedState({}).catch(() => {}); }, 3600000);
    refresher.unref?.();
    // Origins, names and counts only: no key, no secret, no path of the RPC.
    log('info', 'time content service started', { listening: service.url, rpc: new URL(config.rpc_url).origin, network_id: config.trust.network_id, public_origin: config.public_origin, sign_in_origins: config.origins.length,
      store: config.store === 'memory' ? 'memory' : { endpoint: new URL(config.store.endpoint).host, bucket: config.store.bucket, prefix: config.store.prefix }, holds: store.total(), trusted_proxies: config.trusted_proxies.length });
    let closing;
    return { url: service.url, service, store, close: () => closing ??= (async () => { clearInterval(refresher); await unlink(tokenFile).catch(() => {}); await service.close(); await checkpoints.flush(); await release(); })() };
  } catch (error) {
    clearInterval(refresher); if (tokenFile) await unlink(tokenFile).catch(() => {}); await service?.close().catch(() => {}); await checkpoints?.flush().catch(() => {}); await release();
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  (async () => {
    if (process.argv.length !== 3) throw new Error('Usage: node deploy/ipfs/start.mjs CONFIG_JSON');
    const running = await start(await readConfig(process.argv[2]));
    const close = async () => { await running.close(); };
    process.once('SIGTERM', close); process.once('SIGINT', close);
  })().catch((error) => { console.error(error.message); process.exitCode = 1; });
}
