// The estimate of one bitcoin in US dollars (GET /v1/market/usd, client-v4/api.mjs): the reading of three exchanges'
// answers, the median, the minute between readings, one reading at a time, a stale price for ten minutes and then
// none, the setting that turns it off, and the descriptions of the route. No test reaches the network: the exchanges
// are a fetcher given to the service, or a server on this machine where fetch itself must refuse an answer.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { existsSync } from 'node:fs';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import './time-sdk.js';
import * as verifier from './proof-verifier.mjs';
import { IndexerError } from './indexer.mjs';
import { createApiService, usdCents, medianOf, checkUsdSources, ROUTES, USD_SOURCES, USD_WORD, USD_USER_AGENT, USD_MAX_BYTES } from './api.mjs';
import { validateConfig, start } from '../deploy/api/start.mjs';

const fixture = JSON.parse(await readFile(new URL('../verifier-v4/fixtures/fast-receipt.json', import.meta.url), 'utf8'));
const openapi = JSON.parse(await readFile(new URL('./api/openapi.json', import.meta.url), 'utf8'));
const readme = await readFile(new URL('../deploy/api/README.md', import.meta.url), 'utf8');
const START = Date.UTC(2026, 10, 28, 12, 0, 0);
const [COINBASE, KRAKEN, BITSTAMP] = USD_SOURCES.map((source) => source.url);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/// The three exchanges as a fetcher. `prices` holds what each says: text for a price in its own form, null for no
/// connection, or a function that makes the whole answer. Every request is kept in `calls`.
function exchanges(prices) {
  const calls = [];
  const forms = {
    [COINBASE]: (price) => json({ data: { amount: price, base: 'BTC', currency: 'USD' } }),
    [KRAKEN]: (price) => json({ error: [], result: { XXBTZUSD: { a: ['97130.00000', '1', '1.000'], b: ['97129.90000', '2', '2.000'], c: [price, '0.00100000'], v: ['1', '2'] } } }),
    [BITSTAMP]: (price) => json({ timestamp: '1764331200', open: '96000', high: '98000', low: '95000', last: price, volume: '1000' }),
  };
  const fetcher = async (url, init) => {
    calls.push({ url, init });
    const name = url === COINBASE ? 'coinbase' : url === KRAKEN ? 'kraken' : url === BITSTAMP ? 'bitstamp' : null;
    const said = prices[name];
    if (said === null || name === null) throw new TypeError('fetch failed');
    if (typeof said === 'function') return said(init);
    return forms[url](said);
  };
  return { fetcher, calls, prices };
}
/// A service over no chain at all: its node refuses everything and no state can be read, and both are counted.
async function lab(run, { prices = { coinbase: '97123.45', kraken: '97100.10', bitstamp: '97200' }, ...options } = {}) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'time-api-usd-'));
  const market = exchanges(prices);
  const state = { clock: START, rpcCalls: 0, stateReads: 0, logs: [], market };
  let service;
  try {
    service = await createApiService({
      trust: fixture.trust, verifier, dataFile: path.join(directory, 'index.sqlite'), port: 0, autoStart: false, pollMs: 5,
      rpc: async () => { state.rpcCalls += 1; throw new IndexerError('RPC_REFUSED', 'no node in this test'); },
      readState: async () => { state.stateReads += 1; throw new Error('no state in this test'); },
      now: () => state.clock, log: (level, message, fields) => state.logs.push({ level, message, ...fields }), rateLimit: { perSecond: 1000, burst: 100000 },
      usdFetcher: market.fetcher, usdTiming: { timeoutMs: 100, waitMs: 2000 }, ...options,
    });
    state.get = async (route = '/v1/market/usd', init = {}) => {
      const response = await fetch(service.url + route, init);
      const text = await response.text();
      let body = null; try { body = JSON.parse(text); } catch { /* not JSON */ }
      return { status: response.status, body, headers: response.headers };
    };
    /// The minute passes, the request that comes then starts a reading, and the reading ends.
    state.nextReading = async () => { state.clock += 60000; await state.get(); await service.usdPrice.settled(); };
    await run({ service, state, market });
  } finally { await service?.close(); await rm(directory, { recursive: true, force: true }); }
}
const answer = (cents, sources, at, stale = false) => ({ usd_per_btc_cents: cents, sources, of: 3, as_of: new Date(at).toISOString(), stale, word: USD_WORD });

test('a price is read as whole cents, rounded half up, without floating point; the median takes the lower middle of an even count', () => {
  for (const [text, cents] of [['97123.455', 9712346n], ['97123.454', 9712345n], ['97123.4549999', 9712345n], ['97123.45', 9712345n], ['97123.4', 9712340n], ['97123', 9712300n], ['097123.40000', 9712340n],
    ['999.995', 100000n], ['1000', 100000n], ['100000000', 10000000000n], ['100000000.004', 10000000000n], [`97123.${'4'.repeat(12)}`, 9712344n], ['0.1', null], ['999.994', null], ['100000000.005', null]])
    assert.equal(usdCents(text), cents, text);
  for (const text of ['', '97123.', '.45', '-97123', '+97123', '97,123.45', ' 97123', '97123 ', '9.7e4', '0x17b63', '1234567890', `97123.${'4'.repeat(13)}`, 'NaN', 97123, 97123.45, null, undefined, ['97123'], { amount: '97123' }])
    assert.equal(usdCents(text), null, String(text));
  assert.equal(medianOf([3n, 1n, 2n]), 2n);
  assert.equal(medianOf([5n, 1n]), 1n);
  assert.equal(medianOf([7n]), 7n);
  assert.equal(medianOf([4n, 1n, 3n, 2n]), 2n);
  assert.equal(medianOf([10000000000n, 100000n, 9712345n]), 9712345n);
});

test('the median of three, of two (the lower) and of one; each exchange asked at its fixed address, as nobody in particular', async () => {
  await lab(async ({ service, state, market }) => {
    const first = await state.get();
    assert.equal(first.status, 200);
    assert.deepEqual(first.body, answer('9712345', 3, START));
    assert.deepEqual(Object.keys(first.body), ['usd_per_btc_cents', 'sources', 'of', 'as_of', 'stale', 'word']);
    assert.equal(first.headers.get('cache-control'), 'no-store');
    assert.match(first.headers.get('content-type'), /^application\/json/);
    // Every source once, at the address of the code, without a redirect, with a time limit and a name for the program only.
    assert.deepEqual(market.calls.map((call) => call.url), [COINBASE, KRAKEN, BITSTAMP]);
    for (const { init } of market.calls) {
      assert.deepEqual([init.method, init.redirect, init.signal instanceof AbortSignal, init.headers['user-agent'], Object.keys(init.headers).sort()], ['GET', 'error', true, 'time-network-api', ['accept', 'user-agent']]);
    }
    assert.equal(USD_USER_AGENT, 'time-network-api');
    // Neither the chain nor the index was asked: the index of the market is not ready, and the answer came all the same.
    assert.deepEqual([state.rpcCalls, state.stateReads, service.market.status().ready], [0, 0, false]);

    // Two answer: the lower of the two middle prices.
    market.prices.bitstamp = null;
    await state.nextReading();
    assert.deepEqual((await state.get()).body, answer('9710010', 2, START + 60000));
    // One answers.
    market.prices.coinbase = null;
    await state.nextReading();
    assert.deepEqual((await state.get()).body, answer('9710010', 1, START + 120000));
    // All three again, and the middle one moves the answer.
    Object.assign(market.prices, { coinbase: '97300.005', kraken: '97000', bitstamp: '97250.994' });
    await state.nextReading();
    assert.deepEqual((await state.get()).body, answer('9725099', 3, START + 180000));
    // The log said when sources fell silent and when they came back, never an address.
    const lines = state.logs.filter((entry) => /dollar estimate/.test(entry.message));
    assert.deepEqual(lines.map((entry) => [entry.level, entry.answered ?? null, entry.silent ?? null]), [['warn', 2, ['bitstamp: no_answer']], ['warn', 1, ['coinbase: no_answer', 'bitstamp: no_answer']], ['info', null, null]]);
    assert.doesNotMatch(JSON.stringify(state.logs), /https:|coinbase\.com|kraken\.com|bitstamp\.net/);
  });
});

test('no source answers: 503 usd_unavailable in the shape of every error, with Retry-After', async () => {
  await lab(async ({ state, market }) => {
    const none = await state.get();
    assert.equal(none.status, 503);
    assert.deepEqual(Object.keys(none.body), ['error']);
    assert.deepEqual(Object.keys(none.body.error), ['code', 'message']);
    assert.equal(none.body.error.code, 'usd_unavailable');
    assert.equal(none.headers.get('retry-after'), '60');
    assert.equal(market.calls.length, 3);
    // Within the minute nobody asks again, and the answer says how long to wait.
    state.clock += 20000;
    const later = await state.get();
    assert.deepEqual([later.status, later.headers.get('retry-after'), market.calls.length], [503, '40', 3]);
  }, { prices: { coinbase: null, kraken: null, bitstamp: null } });
});

test('an answer that is not a price in bounds, in its form, counts as no answer', async () => {
  const good = { coinbase: '97123.45', kraken: '97100.10' };
  const raw = (bytes, status = 200) => () => new Response(bytes, { status });
  const refused = {
    'a status other than 200': raw(JSON.stringify({ last: '97200' }), 500),
    'a redirect': () => new Response(null, { status: 302, headers: { location: 'https://elsewhere.example/' } }),
    'text that is not JSON': raw('last: 97200'),
    'a byte that is not UTF-8': raw(Buffer.concat([Buffer.from('{"last": "97200", "x": "'), Buffer.from([0xff]), Buffer.from('"}')])),
    'a price as a JSON number': () => json({ last: 97200 }),
    'a price as a JSON number with a fraction': () => json({ last: 97200.5 }),
    'no price at all': () => json({ open: '97200' }),
    'a list instead of an object': () => json(['97200']),
    'a price below 1,000 dollars': () => json({ last: '999.99' }),
    'a price above 100,000,000 dollars': () => json({ last: '100000001' }),
    'a price of ten digits': () => json({ last: '1234567890' }),
    'a price with an exponent': () => json({ last: '9.72e4' }),
    'a price with a comma': () => json({ last: '97,200' }),
    'an answer longer than 64 KiB, sent at once': () => json({ last: '97200', pad: 'x'.repeat(USD_MAX_BYTES) }),
    'an answer longer than 64 KiB, in pieces': () => new Response(new ReadableStream({ start(controller) { for (let i = 0; i < 20; i++) controller.enqueue(new TextEncoder().encode(i === 0 ? '{"last": "97200", "pad": "' : 'x'.repeat(4096))); controller.close(); } })),
    'an answer that never comes, the signal honoured': (init) => new Promise((resolve, reject) => { init.signal.addEventListener('abort', () => reject(init.signal.reason)); }),
    'an answer that never comes, the signal ignored': () => new Promise(() => {}),
    'a body that never ends': (init) => new Response(new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode('{"last": "97200"')); init.signal.addEventListener('abort', () => controller.error(init.signal.reason)); } })),
  };
  await lab(async ({ state, market }) => {
    assert.equal((await state.get()).body.sources, 3);
    for (const [name, made] of Object.entries(refused)) {
      market.prices.bitstamp = made;
      await state.nextReading();
      const got = await state.get();
      assert.deepEqual([got.status, got.body.sources, got.body.usd_per_btc_cents, got.body.stale], [200, 2, '9710010', false], name);
      // And back to a good answer, so that each case is judged alone.
      market.prices.bitstamp = '97200';
      await state.nextReading();
      assert.equal((await state.get()).body.sources, 3, `after ${name}`);
    }
    // The forms of the other two: Coinbase names the pair, Kraken has no error and one pair.
    const wrong = {
      coinbase: [() => json({ data: { amount: '97123.45', base: 'ETH', currency: 'USD' } }), () => json({ data: { amount: '97123.45', base: 'BTC', currency: 'EUR' } }), () => json({ amount: '97123.45' })],
      kraken: [() => json({ error: ['EGeneral:Too many requests'], result: { XXBTZUSD: { c: ['97100.1', '1'] } } }), () => json({ error: [], result: { XXBTZUSD: { c: ['97100.1', '1'] }, XETHZUSD: { c: ['3000', '1'] } } }), () => json({ result: { XXBTZUSD: { c: ['97100.1', '1'] } } }), () => json({ error: [], result: { XXBTZUSD: { c: '97100.1' } } })],
    };
    for (const [source, cases] of Object.entries(wrong)) for (const [i, made] of cases.entries()) {
      const before = market.prices[source];
      market.prices[source] = made;
      await state.nextReading();
      assert.equal((await state.get()).body.sources, 2, `${source} ${i}`);
      market.prices[source] = before;
    }
    assert.equal(state.logs.filter((entry) => entry.level === 'error').length, 0, JSON.stringify(state.logs));
    assert.ok(state.logs.some((entry) => JSON.stringify(entry.silent) === '["bitstamp: too_long"]'));
    assert.ok(state.logs.some((entry) => JSON.stringify(entry.silent) === '["bitstamp: timeout"]'));
  }, { prices: { ...good, bitstamp: '97200' } });
});

test('with fetch itself: a redirect is not followed and a long answer is cut, from a server on this machine', async () => {
  const seen = [];
  const server = http.createServer((request, response) => {
    seen.push({ path: request.url, agent: request.headers['user-agent'] });
    if (request.url === '/redirect') { response.writeHead(302, { location: '/price' }); response.end(); return; }
    if (request.url === '/price') { response.writeHead(200, { 'content-type': 'application/json' }); response.end('{"last": "50000"}'); return; }
    if (request.url === '/long') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.write('{"last": "97200", "pad": "');
      const more = () => { if (response.writableEnded || response.destroyed) return; if (response.write('x'.repeat(8192))) setImmediate(more); else response.once('drain', more); };
      more(); response.on('close', () => {}); return;
    }
    response.writeHead(200, { 'content-type': 'application/json' }); response.end('{"last": "97200"}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const local = `http://127.0.0.1:${server.address().port}`;
  const ways = { [COINBASE]: '/redirect', [KRAKEN]: '/long', [BITSTAMP]: '/good' };
  try {
    await lab(async ({ state }) => {
      const got = await state.get();
      assert.deepEqual(got.body, answer('9720000', 1, START));
      // The redirect was refused by fetch: its target was never asked.
      assert.deepEqual(seen.map((entry) => entry.path).sort(), ['/good', '/long', '/redirect']);
      assert.ok(seen.every((entry) => entry.agent === 'time-network-api'), JSON.stringify(seen));
      assert.deepEqual(state.logs.find((entry) => entry.silent)?.silent, ['coinbase: no_answer', 'kraken: too_long']);
    }, { usdFetcher: (url, init) => fetch(local + ways[url], init), usdTiming: { timeoutMs: 2000 } });
  } finally { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
});

test('one reading a minute at most, and one at a time: requests share it, and a held price is served while a new one is read', async () => {
  await lab(async ({ service, state, market }) => {
    assert.equal((await state.get()).status, 200);
    assert.equal(market.calls.length, 3);
    // Within the minute nothing is asked again.
    state.clock += 59999;
    assert.deepEqual((await state.get()).body, answer('9712345', 3, START));
    assert.equal(market.calls.length, 3);
    // A minute after the reading began, the next request starts a reading and is answered at once with the held price.
    state.clock += 1;
    let release;
    const held = new Promise((resolve) => { release = resolve; });
    const slow = (price) => async () => { await held; return json({ last: price }); };
    market.prices.bitstamp = slow('97300');
    market.prices.coinbase = async () => { await held; return json({ data: { amount: '97350', base: 'BTC', currency: 'USD' } }); };
    const during = await Promise.all(Array.from({ length: 8 }, () => state.get()));
    assert.ok(during.every((got) => got.status === 200 && got.body.usd_per_btc_cents === '9712345' && got.body.stale === false), JSON.stringify(during.map((got) => got.body)));
    assert.equal(market.calls.length, 6, 'one reading for all of them');
    release();
    await service.usdPrice.settled();
    assert.deepEqual((await state.get()).body, answer('9730000', 3, START + 60000));
    assert.equal(market.calls.length, 6);
  });

  // With nothing held, requests wait for the one reading under way, and all get its price. A minute that passes
  // while the reading still runs starts no second one.
  await lab(async ({ state, market }) => {
    let release;
    const held = new Promise((resolve) => { release = resolve; });
    market.prices.kraken = async () => { await held; return json({ error: [], result: { XXBTZUSD: { c: ['97100.10', '1'] } } }); };
    const waiting = Array.from({ length: 10 }, () => state.get());
    for (let i = 0; i < 200 && market.calls.length < 3; i++) await pause(5);
    await pause(20);
    assert.equal(market.calls.length, 3, 'one reading, whoever asks');
    state.clock += 60000;
    waiting.push(state.get(), state.get());
    await pause(20);
    assert.equal(market.calls.length, 3, 'still one reading after the minute');
    release();
    const answers = await Promise.all(waiting);
    assert.ok(answers.every((got) => got.status === 200 && JSON.stringify(got.body) === JSON.stringify(answer('9712345', 3, START + 60000))), JSON.stringify(answers.map((got) => got.body)));
    assert.equal(market.calls.length, 3);
  });

  // A request with nothing held waits a bounded time for a reading that does not end, and is then answered 503.
  await lab(async ({ state }) => {
    const began = Date.now();
    const got = await state.get();
    assert.deepEqual([got.status, got.body.error.code, got.headers.get('retry-after')], [503, 'usd_unavailable', '2']);
    assert.ok(Date.now() - began < 1500, `waited ${Date.now() - began} ms`);
  }, { prices: { coinbase: () => new Promise(() => {}), kraken: () => new Promise(() => {}), bitstamp: () => new Promise(() => {}) }, usdTiming: { timeoutMs: 5000, waitMs: 300 } });
});

test('when no source answers, the price before is served as stale for ten minutes, then the answer is 503', async () => {
  await lab(async ({ service, state, market }) => {
    assert.deepEqual((await state.get()).body, answer('9712345', 3, START));
    Object.assign(market.prices, { coinbase: null, kraken: null, bitstamp: null });
    // The request that starts the reading gets the held price, not yet stale: no reading has failed.
    state.clock = START + 60000;
    assert.deepEqual((await state.get()).body, answer('9712345', 3, START));
    await service.usdPrice.settled();
    assert.deepEqual((await state.get()).body, answer('9712345', 3, START, true));
    // Ten minutes after its reading the price is still served, stale; a reading starts and fails again.
    state.clock = START + 600000;
    assert.deepEqual((await state.get()).body, answer('9712345', 3, START, true));
    await service.usdPrice.settled();
    assert.equal(market.calls.length, 9);
    // A millisecond later it is too old, no reading is due, and the answer is 503 until the next one may begin.
    state.clock = START + 600001;
    const gone = await state.get();
    assert.deepEqual([gone.status, gone.body.error.code, gone.headers.get('retry-after'), market.calls.length], [503, 'usd_unavailable', '60', 9]);
    // The exchanges answer again: the next request waits for the reading and gets its price.
    Object.assign(market.prices, { coinbase: '98000', kraken: '98100', bitstamp: '97900' });
    state.clock = START + 660000;
    assert.deepEqual((await state.get()).body, answer('9800000', 3, START + 660000));
    // A clock set back does not leave a price of the future standing: a reading starts at once.
    state.clock = START;
    const back = await state.get();
    assert.equal(market.calls.length, 15);
    assert.deepEqual(back.body, answer('9800000', 3, START));
  });
});

test('the route takes no parameter, costs 1, is refused to pages of other sites, and answers 404 usd_off when turned off', async () => {
  await lab(async ({ service, state, market }) => {
    const unknown = await state.get('/v1/market/usd?pair=ETH');
    assert.deepEqual([unknown.status, unknown.body.error.code], [400, 'unknown_parameter']);
    assert.deepEqual([(await state.get('/v1/market/usd', { method: 'POST' })).status, (await state.get('/v1/market/usd/')).status], [405, 404]);
    // fetch writes Sec-Fetch-Mode itself, so the request of an <img> on another site is made by hand, as a browser sends it.
    const embedded = await new Promise((resolve, reject) => {
      http.get(`${service.url}/v1/market/usd`, { headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' } }, (response) => {
        let text = '';
        response.on('data', (chunk) => { text += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, body: JSON.parse(text) }));
      }).on('error', reject);
    });
    assert.deepEqual([embedded.status, embedded.body.error.code], [403, 'cross_site_refused']);
    const foreign = await state.get('/v1/market/usd', { headers: { origin: 'https://elsewhere.example' } });
    assert.deepEqual([foreign.status, foreign.body.error.code], [403, 'origin_not_allowed']);
    assert.equal(market.calls.length, 0, 'a refused request asks no exchange');
    // The budget: three requests of 1, then the fourth waits.
    assert.deepEqual([await state.get(), await state.get(), await state.get()].map((got) => got.status), [200, 200, 200]);
    assert.equal((await state.get()).status, 429);
    assert.deepEqual(ROUTES.find((route) => route.path === '/v1/market/usd'), { method: 'GET', path: '/v1/market/usd', query: {}, cost: 1 });
  }, { rateLimit: { perSecond: 1, burst: 6 } });

  await lab(async ({ state, market }) => {
    const off = await state.get();
    assert.deepEqual([off.status, Object.keys(off.body), off.body.error.code], [404, ['error'], 'usd_off']);
    assert.equal(market.calls.length, 0);
  }, { usdPrice: { enabled: false } });

  // Another list of sources is checked as the config's is, before anything is opened.
  const directory = await mkdtemp(path.join(os.tmpdir(), 'time-api-usd-bad-'));
  try {
    for (const usdPrice of [{ enabled: 'no' }, { sources: [] }, { sources: [{ format: 'kraken', url: 'http://api.kraken.com/' }] }, { refresh: 5 }]) {
      await assert.rejects(createApiService({ trust: fixture.trust, verifier, rpc: async () => ({}), dataFile: path.join(directory, 'index.sqlite'), port: 0, autoStart: false, usdPrice }), /usd/i, JSON.stringify(usdPrice));
      assert.equal(existsSync(path.join(directory, 'index.sqlite')), false);
    }
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('the config: on without the setting, off with "enabled": false, other sources checked strictly and never quoted', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'time-api-usd-start-'));
  const good = { rpc_url: 'http://127.0.0.1:26657/', trust: fixture.trust, data_directory: directory };
  try {
    assert.equal(Object.hasOwn(validateConfig(good), 'usd_price'), false);
    assert.deepEqual(validateConfig({ ...good, usd_price: { enabled: false } }).usd_price, { enabled: false });
    assert.deepEqual(validateConfig({ ...good, usd_price: {} }).usd_price, { enabled: true });
    const two = [{ format: 'kraken', url: 'https://api.kraken.com/0/public/Ticker?pair=XBTUSD' }, { format: 'bitstamp', url: 'https://www.bitstamp.net/api/v2/ticker/btcusd/' }];
    assert.deepEqual(validateConfig({ ...good, usd_price: { sources: two } }).usd_price, { enabled: true, sources: two });
    assert.deepEqual(checkUsdSources(USD_SOURCES), USD_SOURCES);
    const SECRET = 'k7Qz9pVw3';
    const at = (url, format = 'kraken') => ({ ...good, usd_price: { sources: [{ format, url }] } });
    const bad = {
      'not an object': { ...good, usd_price: true }, 'unknown key': { ...good, usd_price: { enabled: true, every_seconds: 30 } }, 'enabled as text': { ...good, usd_price: { enabled: 'false' } },
      'no source': { ...good, usd_price: { sources: [] } }, 'sources not a list': { ...good, usd_price: { sources: 'coinbase' } }, 'nine sources': { ...good, usd_price: { sources: Array.from({ length: 9 }, (_, i) => ({ format: 'kraken', url: `https://p${i}.example/${SECRET}` })) } },
      'unknown format': at(`https://api.example/${SECRET}`, 'binance'), 'plain http': at(`http://api.example/${SECRET}`), 'user and password': at(`https://user:${SECRET}@api.example/`),
      'a fragment': at(`https://api.example/x#${SECRET}`), 'not as a parser writes it': at(`https://API.example/${SECRET}`), 'no url': at(SECRET), 'a key more': { ...good, usd_price: { sources: [{ format: 'kraken', url: `https://api.example/${SECRET}`, weight: 2 }] } },
      'listed twice': { ...good, usd_price: { sources: [{ format: 'kraken', url: `https://api.example/${SECRET}` }, { format: 'bitstamp', url: `https://api.example/${SECRET}` }] } },
    };
    for (const [name, config] of Object.entries(bad)) assert.throws(() => validateConfig(config), (error) => /usd_price/.test(error.message) && !error.message.includes(SECRET), name);
    // The example config says it is on.
    const example = JSON.parse(await readFile(new URL('../deploy/api/config.example.json', import.meta.url), 'utf8'));
    assert.deepEqual(example.usd_price, { enabled: true });

    // As started: on without the setting, through the fetcher given; the start line says so, without an address.
    const freePort = () => new Promise((resolve) => { const probe = net.createServer(); probe.listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => resolve(port)); }); });
    const market = exchanges({ coinbase: '97123.45', kraken: '97100.10', bitstamp: '97200' }), lines = [];
    const inject = { rpc: async () => { throw new IndexerError('RPC_REFUSED', 'no node in this test'); }, readState: async () => { throw new Error('no state here'); }, usdFetcher: market.fetcher, log: (level, message, fields = {}) => lines.push({ level, message, ...fields }), now: () => START };
    let running = await start({ ...good, port: await freePort() }, inject);
    try {
      const got = await (await fetch(`${running.url}/v1/market/usd`)).json();
      assert.deepEqual(got, answer('9712345', 3, START));
      assert.deepEqual(lines.find((entry) => entry.message === 'time api started').usd_price, { sources: 3 });
      assert.doesNotMatch(JSON.stringify(lines), /coinbase\.com|kraken\.com|bitstamp\.net/);
    } finally { await running.close(); }
    lines.length = 0;
    running = await start({ ...good, port: await freePort(), usd_price: { enabled: false } }, inject);
    try {
      const response = await fetch(`${running.url}/v1/market/usd`);
      assert.deepEqual([response.status, (await response.json()).error.code], [404, 'usd_off']);
      assert.equal(lines.find((entry) => entry.message === 'time api started').usd_price, null);
      assert.equal(market.calls.length, 3);
    } finally { await running.close(); }
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('the descriptions say what the route answers', async () => {
  const operation = openapi.paths['/v1/market/usd'].get;
  assert.deepEqual(Object.keys(operation.responses).sort(), ['200', '403', '404', '414', '421', '429', '503']);
  assert.match(operation.description, /Costs 1\.$/);
  assert.match(operation.responses['404'].description, /`usd_off`/);
  assert.match(operation.responses['503'].description, /`usd_unavailable`/);
  const schema = openapi.components.schemas.UsdEstimate;
  assert.equal(operation.responses['200'].content['application/json'].schema.$ref, '#/components/schemas/UsdEstimate');
  // A real answer has the fields of the description, all of them and no more.
  await lab(async ({ state }) => {
    const { body } = await state.get();
    assert.deepEqual(Object.keys(body), schema.required);
    assert.deepEqual(Object.keys(schema.properties), schema.required);
    assert.match(body.usd_per_btc_cents, new RegExp(schema.properties.usd_per_btc_cents.pattern));
  });
  const cents = new RegExp(schema.properties.usd_per_btc_cents.pattern);
  for (const [text, fits] of [['100000', true], ['9712345', true], ['9999999999', true], ['10000000000', true], ['99999', false], ['10000000001', false], ['0100000', false]]) assert.equal(cents.test(text), fits, text);
  // The README shows the answer the route gives, word for word.
  const shown = /\*\*The estimate in dollars\.\*\*[^\n]*\n\n```json\n([^\n]+)\n```/.exec(readme);
  assert.ok(shown, 'the README shows no answer of the route');
  const example = JSON.parse(shown[1]);
  assert.deepEqual(Object.keys(example), schema.required);
  assert.equal(example.word, USD_WORD);
  assert.match(readme, /\| `usd_price` \|/);
});
