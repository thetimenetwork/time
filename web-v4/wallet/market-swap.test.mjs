// What the wallet works out for the Swap of its market without a page (market-swap.mjs): which orders a swap uses and
// in what amounts, on both sides; when it uses fewer payments; what its one button says; dollars, lengths of time and
// the rate line; the swaps this browser keeps; and the steps of a swap's screen.
import test from 'node:test';
import assert from 'node:assert/strict';
import '../../client-v4/time-sdk.js';
import * as M from './market.mjs';
import * as S from './market-swap.mjs';

const sdk = globalThis.TimeSDK;
const RULES = { profile: 'production', ...sdk.MARKET_RULES.production, ...sdk.MARKET_LIMITS };
const sell = (extra = {}) => ({ id: '1', side: 'sell', owner: '5', price: '250000000', amount_micros: '40000000', sats: '10000', min_sats: '1000', confirmations: '3', pay_blocks: '6', deposit_ppm: '50000', min_deposit_micros: '0', bond_micros: '0', open: true, takes_fill: true, open_fills: 0, free_scripts: 2, forms: null, ...extra });
const buy = (extra = {}) => sell({ side: 'buy', free_scripts: null, forms: ['p2tr', 'p2wpkh'], bond_micros: '2000000', ...extra });
const address = (n, form = 'p2wpkh') => ({ script: `0014${String(n).padStart(2, '0').repeat(20)}`, address: `bcrt1q-address-${n}`, form });

test('a purchase takes the best prices first, as one total, and a single order when it costs about the same', () => {
  const book = [sell({ id: '1', price: '250000000', amount_micros: '10000000' }), sell({ id: '2', price: '252000000', amount_micros: '100000000' }), sell({ id: '3', price: '240000000', owner: '9' })];
  // Account 9's own order is never used. Best prices: 10 s at 250, then 40 s at 252.
  const split = S.quoteSwap(sdk, { side: 'buy', orders: book, want: { amountMicros: '50000000' }, rules: RULES, ownAccount: '9', tolerancePpm: '0' });
  assert.deepEqual(split.legs.map(leg => [leg.order, leg.amountMicros, leg.sats]), [['1', '10000000', '2500'], ['2', '40000000', '10080']]);
  assert.deepEqual([split.amountMicros, split.sats, split.payments, split.short, split.fewer, split.best], ['50000000', '12580', 2, '0', false, '250000000']);
  assert.equal(split.depositMicros, (BigInt(M.takeDeposit(book[0], '10000000')) + BigInt(M.takeDeposit(book[1], '40000000'))).toString());
  // The average is 251.6 sats a second, 0.64% above the best price.
  assert.deepEqual([split.average, split.abovePpm], ['251600000', '6400']);
  // Within 1%, one payment to order 2 is chosen instead: 12,600 satoshis against 12,580.
  const one = S.quoteSwap(sdk, { side: 'buy', orders: book, want: { amountMicros: '50000000' }, rules: RULES, ownAccount: '9' });
  assert.deepEqual([one.legs.length, one.legs[0].order, one.sats, one.fewer, one.abovePpm], [1, '2', '12600', true, '0']);
  // "I pay X bitcoin": never more satoshis than X.
  const have = S.quoteSwap(sdk, { side: 'buy', orders: book, want: { sats: '5000' }, rules: RULES, ownAccount: '9', tolerancePpm: '0' });
  assert.equal(have.exact, 'sats'); assert.ok(BigInt(have.sats) <= 5000n); assert.equal(have.short, '0');
  // More than is on offer: what is short is said.
  const most = S.quoteSwap(sdk, { side: 'buy', orders: book, want: { amountMicros: '500000000' }, rules: RULES, ownAccount: '9' });
  assert.deepEqual([most.amountMicros, most.short, most.fewer], ['110000000', '390000000', false]);
  // Nothing on offer.
  const none = S.quoteSwap(sdk, { side: 'buy', orders: [], want: { amountMicros: '1000000' }, rules: RULES });
  assert.deepEqual([none.legs, none.payments, none.average, none.best, none.payBlocks], [[], 0, null, null, null]);
});

test('a quote uses at most four orders, and says the shortest time to pay and the most confirmations', () => {
  const book = Array.from({ length: 6 }, (_, index) => sell({ id: String(index + 1), price: String(250000000 + index * 1000000), amount_micros: '5000000', pay_blocks: String(6 + index), confirmations: String(3 + index) }));
  const quote = S.quoteSwap(sdk, { side: 'buy', orders: book, want: { amountMicros: '30000000' }, rules: RULES });
  assert.deepEqual([quote.payments, quote.amountMicros, quote.short, quote.payBlocks, quote.confirmations], [4, '20000000', '10000000', '6', '6']);
});

test('a sale goes into the highest buy orders first, each to a free address of a kind its buyer can pay to', () => {
  const book = [buy({ id: '1', price: '240000000', amount_micros: '100000000' }), buy({ id: '2', price: '260000000', amount_micros: '8000000', forms: ['p2tr'] }), buy({ id: '3', price: '270000000', owner: '9' }), buy({ id: '4', price: '280000000', open_fills: 16 }), sell({ id: '5', price: '300000000' })];
  assert.deepEqual(S.buyers(book, '9', RULES).map(order => order.id), ['2', '1']);
  const free = [address(1), address(2, 'p2tr')];
  const plan = S.planSale(sdk, book, { amountMicros: '20000000' }, RULES, { ownAccount: '9', free });
  // Order 2 (260) takes 8 s, and only the Taproot address suits it; order 1 takes the other 12 s with the SegWit one.
  assert.deepEqual(plan.legs.map(leg => [leg.order, leg.amountMicros, leg.sats, leg.address]), [['2', '8000000', '2080', 'bcrt1q-address-2'], ['1', '12000000', '2880', 'bcrt1q-address-1']]);
  assert.deepEqual([plan.missing, plan.shortMicros], [0, '0']);
  // Without addresses the plan is the same, and says how many are missing.
  assert.equal(S.planSale(sdk, book, { amountMicros: '20000000' }, RULES, { ownAccount: '9' }).missing, 2);
  // Only a SegWit address: order 2 cannot be paid to it, so one is missing.
  assert.equal(S.planSale(sdk, book, { amountMicros: '20000000' }, RULES, { ownAccount: '9', free: [address(1)] }).missing, 1);
  // "I want X bitcoin": at least X.
  const want = S.planSale(sdk, book, { sats: '3000' }, RULES, { ownAccount: '9', free });
  assert.ok(BigInt(want.sats) >= 3000n, want.sats); assert.equal(want.shortSats, '0');
  const quote = S.quoteSwap(sdk, { side: 'sell', orders: book, want: { amountMicros: '20000000' }, rules: RULES, ownAccount: '9', free, tolerancePpm: '0' });
  assert.deepEqual([quote.side, quote.payments, quote.sats, quote.best, quote.depositMicros], ['sell', 2, '4960', '260000000', '0']);
  // The average of a sale is below the best price: 248 against 260, 4.6% worse.
  assert.deepEqual([quote.average, quote.abovePpm], ['248000000', '46153']);
  // With a wide enough tolerance, one sale into order 1 alone.
  const one = S.quoteSwap(sdk, { side: 'sell', orders: book, want: { amountMicros: '20000000' }, rules: RULES, ownAccount: '9', free, tolerancePpm: '50000' });
  assert.deepEqual([one.payments, one.legs[0].order, one.sats, one.fewer], [1, '1', '4800', true]);
});

test('the one button says what is wrong or what will be done', () => {
  const quote = S.quoteSwap(sdk, { side: 'buy', orders: [sell()], want: { amountMicros: '10000000' }, rules: RULES });
  const base = { side: 'buy', typed: '10', quote, balanceMicros: '10000000', fees: '1000' };
  assert.deepEqual(S.swapButton({ ...base, typed: '' }), { text: 'Enter an amount', ready: false, step: null });
  assert.equal(S.swapButton({ ...base, error: 'Enter bitcoin with up to eight decimals, like 0.0005.' }).text, 'Enter bitcoin with up to eight decimals, like 0.0005.');
  assert.equal(S.swapButton({ ...base, quote: null }).text, 'Finding the best price…');
  assert.equal(S.swapButton({ ...base, quote: null, listError: 'down' }).text, 'The market cannot be read right now');
  assert.equal(S.swapButton({ ...base, halted: true }).ready, false);
  assert.equal(S.swapButton({ ...base, quote: { ...quote, legs: [] } }).text, 'Nobody sells this amount right now');
  assert.equal(S.swapButton({ ...base, balanceMicros: '0' }).text, 'Not enough seconds for the deposit');
  assert.deepEqual(S.swapButton(base), { text: 'Buy 10 s', ready: true, step: 'go' });
  assert.equal(S.swapButton({ ...base, quote: { ...quote, short: '5000000' } }).text, 'Buy 10 s, all there is now');
  const sale = S.quoteSwap(sdk, { side: 'sell', orders: [buy()], want: { amountMicros: '10000000' }, rules: RULES });
  const selling = { side: 'sell', typed: '10', quote: sale, balanceMicros: '20000000', fees: '1000' };
  assert.deepEqual(S.swapButton(selling), { text: 'Add a Bitcoin address to receive', ready: true, step: 'addresses' });
  assert.deepEqual(S.swapButton({ ...selling, quote: { ...sale, missing: 0 } }), { text: 'Sell 10 s', ready: true, step: 'go' });
  assert.equal(S.swapButton({ ...selling, quote: { ...sale, missing: 2 } }).text, 'Add 2 Bitcoin addresses to receive');
  assert.equal(S.swapButton({ ...selling, balanceMicros: '10000000' }).text, 'Not enough seconds');
  assert.equal(S.swapButton({ ...selling, quote: { ...sale, legs: [] } }).text, 'Nobody buys this amount right now');
});

test('dollars, seconds as time, the presets and the rate line', () => {
  // $97,123.45 for one bitcoin.
  assert.deepEqual([S.usdCents('100000000', '9712345'), S.usdCents('120000', '9712345'), S.usdCents('1', '9712345')], ['9712345', '11655', '0']);
  assert.deepEqual([S.usdText('9712345'), S.usdText('11655'), S.usdText('5'), S.usdText('0', '1'), S.usdText('0')], ['$97,123.45', '$116.55', '$0.05', 'under $0.01', '$0.00']);
  // 966 sats a second at that price: 93.8 cents.
  assert.equal(S.usdPerSecond('966000000', '9712345'), '$0.94');
  assert.deepEqual(['12500000', '60000000', '124000000', '3780000000', '90000000000', '86400000000', '1036800000000', '1000000'].map(S.durationWords),
    ['12.5 s', '1 min', '2 min 4 s', '1 h 3 min', '1 day 1 h', '1 day', '12 days', '1 s']);
  assert.deepEqual(S.sellPresets('100000000', '1000000'), [['25%', '24750000'], ['50%', '49500000'], ['75%', '74250000'], ['All', '99000000']]);
  assert.deepEqual(S.sellPresets('1000', '1000'), []);
  assert.deepEqual(S.BUY_PRESETS.map(([label]) => label), ['1 min', '1 hour', '1 day']);
  assert.equal(S.rateText(sdk, '966000000'), '1 s = 966 sats');
  assert.equal(S.rateText(sdk, '966000000', true), '1 BTC = 103,519.66 s');
  assert.equal(S.rateText(sdk, '250000000', true), '1 BTC = 400,000 s');
});

test('the swaps this browser keeps: read back in their form, newest first, twenty at most', () => {
  const swap = (id, extra = {}) => ({ id, side: 'buy', fills: ['7'], amountMicros: '2000000', sats: '1932', at: '2026-11-28T12:00:00.000Z', ...extra });
  let stored = null;
  for (let index = 0; index < 25; index += 1) stored = S.withSwap(stored, swap(`swap${String(index).padStart(4, '0')}`));
  const kept = S.readSwaps(stored);
  assert.equal(kept.length, 20); assert.equal(kept[0].id, 'swap0024');
  stored = S.withSwap(stored, swap('swap0010', { paid: true, fills: ['8', '9'] }));
  assert.deepEqual([S.readSwaps(stored)[0].id, S.readSwaps(stored)[0].paid, S.readSwaps(stored)[0].fills, S.readSwaps(stored).length], ['swap0010', true, ['8', '9'], 20]);
  for (const bad of ['', 'not json', '{"v":2,"swaps":[]}', JSON.stringify({ v: 1, swaps: [swap('x')] }), JSON.stringify({ v: 1, swaps: [swap('abcdefgh', { fills: [] })] }), JSON.stringify({ v: 1, swaps: [swap('abcdefgh', { fills: ['1', '2', '3', '4', '5'] })] }), JSON.stringify({ v: 1, swaps: [swap('abcdefgh', { side: 'steal' })] })]) assert.deepEqual(S.readSwaps(bad), [], bad);
  assert.throws(() => S.withSwap(null, swap('abcdefgh', { fills: ['01'] })), /swap/);
  assert.match(S.swapId({ getRandomValues: bytes => bytes.fill(171) }), /^(ab){8}$/);
});

test('the steps of a swap follow its fills', () => {
  const states = (side, fills, paid) => { const said = S.swapSteps(side, fills, paid); return [said.end, said.steps.map(step => step.state).join(' ')]; };
  const open = { id: '1', open: true, part: false, ended: null };
  assert.deepEqual(states('buy', [open]), [null, 'done now next next']);
  assert.deepEqual(states('buy', [open], true), [null, 'done done now next']);
  assert.deepEqual(states('buy', [{ ...open, part: true }]), [null, 'done done now next']);
  assert.deepEqual(states('buy', [{ id: '1', open: false, ended: 'paid' }, { id: '2', open: false, ended: 'paid' }]), ['done', 'done done done done']);
  assert.deepEqual(states('buy', [{ id: '1', open: false, ended: 'paid' }, open]), [null, 'done done now next']);
  assert.deepEqual(states('buy', [{ id: '1', open: false, ended: 'paid' }, { id: '2', open: false, ended: 'expired' }]), ['part', 'done done done failed']);
  assert.deepEqual(states('buy', [{ id: '1', open: false, ended: 'expired' }]), ['none', 'done failed next next']);
  assert.deepEqual(states('sell', [{ id: '1', open: false, ended: 'unknown' }]), ['unknown', 'done done done now']);
  assert.deepEqual(states('sell', [open], true), [null, 'done now next next']);
  assert.deepEqual(S.swapSteps('sell', [open]).steps.map(step => step.text), ['Seconds locked', 'The buyer pays', 'Confirmations', 'Bitcoin received']);
});
