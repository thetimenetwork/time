#!/usr/bin/env node
// The operator's commands of the content service. They talk to the service that runs on this machine, at its own
// loopback address, with the token the service wrote into its data directory at start (admin.token, readable by the
// service's user alone: run these commands as that user). The service answers them to nobody else. `check` and `cid`
// talk to no service: the first to the bucket, the second to nobody.
//
//   node deploy/ipfs/admin.mjs CONFIG_JSON check                  can the bucket be written, read, listed and cleaned?
//   node deploy/ipfs/admin.mjs CONFIG_JSON cid FILE               the CID a file has, without sending it anywhere
//   node deploy/ipfs/admin.mjs CONFIG_JSON add FILE               take a file as the operator's own; prints its CID
//   node deploy/ipfs/admin.mjs CONFIG_JSON remove CID [REASON]    remove a file: served to nobody, taken from nobody again
//   node deploy/ipfs/admin.mjs CONFIG_JSON allow CID              take a removal back (the file is not brought back)
//   node deploy/ipfs/admin.mjs CONFIG_JSON collect                delete the blocks that no held file needs, now
//   node deploy/ipfs/admin.mjs CONFIG_JSON status                 what the service holds and has done
//
// `check` writes one small object under PREFIX/probe/, reads it back whole and in part, lists it and deletes it. It
// touches nothing else in the bucket, and it can run while the service runs.
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cidOfFile, PROFILE } from '../../client-v4/ipfs-unixfs.mjs';
import { contentHashOf, parseCid } from '../../client-v4/ipfs-cid.mjs';
import { validateConfig, openObjects, ADMIN_TOKEN_FILE } from './start.mjs';
import { readConfig } from '../watch/start.mjs';

/// Writes, reads, lists and deletes one object of the store. Returns what it measured; throws at the first step that
/// does not give what was put.
export async function checkStore(objects, { now = () => performance.now() } = {}) {
  const key = `probe/${randomBytes(8).toString('hex')}`, body = new Uint8Array(randomBytes(4096)), steps = [];
  const step = async (name, work) => { const began = now(); const result = await work(); steps.push({ step: name, ms: Math.round(now() - began) }); return result; };
  const same = (a, b) => a.length === b.length && a.every((value, i) => value === b[i]);
  try {
    await step('put', () => objects.put(key, body));
    const whole = await step('get', () => objects.get(key));
    if (!whole || !same(whole.bytes, body)) throw new Error('the store did not give back what was put');
    const part = await step('get a range', () => objects.get(key, { range: [100, 199] }));
    if (!part || !same(part.bytes, body.subarray(100, 200)) || part.size !== body.length) throw new Error('the store did not give back the part that was asked for');
    const head = await step('head', () => objects.head(key));
    if (!head || head.size !== body.length) throw new Error('the store did not say the size of what was put');
    const listed = await step('list', () => objects.list('probe/'));
    if (!listed.entries.some((entry) => entry.key === key && entry.size === body.length)) throw new Error('the store did not list what was put');
  } finally { await step('remove', () => objects.remove(key)).catch(() => {}); }
  if (await objects.get(key) !== null) throw new Error('the store still holds what was removed');
  return { ok: true, steps };
}

async function main(argv) {
  const [file, command, ...rest] = argv;
  const usage = 'Usage: node deploy/ipfs/admin.mjs CONFIG_JSON check | cid FILE | add FILE | remove CID [REASON] | allow CID | collect | status';
  if (!file || !command) throw new Error(usage);
  const config = validateConfig(await readConfig(file));
  const local = async (method, route, { json, body } = {}) => {
    // The token of the service that runs now: without it, coming from this machine opens nothing but the counts.
    const token = (await readFile(path.join(config.data_directory, ADMIN_TOKEN_FILE), 'utf8').catch(() => '')).trim();
    if (!/^[0-9a-f]{64}$/.test(token) && route !== '/v1/health') throw new Error('the service\'s token cannot be read: is the service running, and is this its user?');
    const response = await fetch(`http://127.0.0.1:${config.port}${route}`, { method, headers: { ...(json ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: json ? JSON.stringify(json) : body, signal: AbortSignal.timeout(600000) });
    const answer = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`the service answered ${response.status}: ${answer.error ?? 'no reason given'}`);
    return answer;
  };
  if (command === 'check' && rest.length === 0) return checkStore(await openObjects(config.store));
  if (command === 'cid' && rest.length === 1) { const cid = await cidOfFile(new Uint8Array(await readFile(rest[0])), PROFILE); return { cid, content_hash: contentHashOf(cid) }; }
  if (command === 'add' && rest.length === 1) return local('PUT', '/v1/admin/files', { body: await readFile(rest[0]) });
  if (command === 'remove' && (rest.length === 1 || rest.length === 2)) return local('POST', '/v1/admin/remove', { json: { cid: parseCid(rest[0]).text, reason: rest[1] ?? '' } });
  if (command === 'allow' && rest.length === 1) return local('POST', '/v1/admin/allow', { json: { cid: parseCid(rest[0]).text } });
  if (command === 'collect' && rest.length === 0) return local('POST', '/v1/admin/collect');
  if (command === 'status' && rest.length === 0) return local('GET', '/v1/health');
  throw new Error(usage);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((result) => { console.log(JSON.stringify(result, null, 1)); }, (error) => { console.error(error.message); process.exitCode = 1; });
}
