// The Swap of the wallet's market (market-swap-ui.mjs), on the stand-in page over the stand-in chain
// (tests/market-world.mjs). What is held: the card quotes as a person types, from the list; the one button says what is
// missing; one review covers every order the swap uses, and each is read proven first; a protected account types its
// payment password once; the screen after a swap shows what to pay from proven fills only, and follows it to its end.
import test from 'node:test';
import assert from 'node:assert/strict';
import { world, sdk, W, addressOf, textOf, NET } from './tests/market-world.mjs';
import { addressKey, groupedAddress } from './market.mjs';
import { swapsKey, readSwaps } from './market-swap.mjs';

const sellOrder = (extra = {}) => sdk.marketSellOrder({ amountMicros: '40000000', price: '250000000', scripts: [W('a1'), W('a2')], confirmations: '2', payBlocks: '6', minSats: '1000', depositPpm: '50000', minDepositMicros: '0', ...extra });
const buyOrder = (extra = {}) => sdk.marketBuyOrder({ amountMicros: '10000000', price: '260000000', forms: ['p2wpkh'], confirmations: '2', payBlocks: '6', minSats: '1000', depositPpm: '50000', ...extra });
const fieldsOf = review => Object.fromEntries(review.fields);
/// Two sellers: 10 s at 250 (account 5), and 40 s at 300 (account 8).
function twoSellers(w) {
  w.send(5, 50, sellOrder({ amountMicros: '10000000', scripts: [W('a1')] }));
  w.send(8, 50, sellOrder({ price: '300000000', scripts: [W('b1'), W('b2')] }));
}
async function typeIn(w, id, value) { w.type(id, value); await w.press(w.$(id), 'input'); }

test('the menu offers the Swap first; the card quotes as a person types, as one total, and its button says what will be done', async () => {
  const w = world();
  twoSellers(w);
  await w.open();
  assert.ok(w.$('market-open-swap'), 'the menu has the Swap');
  await w.press(w.$('market-open-swap'));
  assert.equal(w.ui.view(), 'swap');
  assert.equal(w.$('swap-go').textContent, 'Enter an amount'); assert.equal(w.$('swap-go').disabled, true);
  // Before anything is typed, the rate line shows the best price of the list.
  assert.equal(w.$('swap-rate-text').textContent, '1 s = 250 sats');
  await typeIn(w, 'swap-get', '20');
  // The best prices: 10 s at 250, then 10 s at 300; no single order is within 1% of that.
  assert.equal(w.$('swap-pay').value, '0.000055');
  assert.match(w.$('swap-pay-sub').textContent, /^5,500 sats$/); assert.match(w.$('swap-get-sub').textContent, /^20 s$/);
  assert.equal(w.$('swap-go').textContent, 'Buy 20 s'); assert.equal(w.$('swap-go').disabled, false);
  assert.equal(w.$('swap-rate-text').textContent, '1 s = 275 sats');
  await w.press(w.$('swap-more'));
  const details = textOf(w.$('swap-details'));
  assert.match(details, /Price 275 satoshis a second, on average\. Fixed when you confirm\./); assert.match(details, /Above the best price 10%/);
  assert.match(details, /Bitcoin payments 2, from your own Bitcoin wallet: one transaction to 2 addresses if your wallet can\./);
  assert.match(details, /Deposit 1 s, locked until you pay/); assert.match(details, /Network fee 0\.002 s/);
  // Sellers and order numbers are not on the card.
  assert.doesNotMatch(w.text(), /order 1|order 2|account 5|account 8/i);
  // "I pay": typing bitcoin prices the seconds, and never more satoshis than typed.
  // 0.00003 BTC: 10 s at 250 cost 2,500 sats; the 500 left are less than the smallest sale of the seller at 300, so
  // they are not spent, and the card says so. One payment to the seller at 300 alone would cost 20% more: not chosen.
  await typeIn(w, 'swap-pay', '0.00003');
  assert.equal(w.$('swap-get').value, '10');
  assert.match(textOf(w.$('swap-details')), /Not covered 0\.000005 BTC: nobody sells more right now\./);
  // Words, not an error, for what cannot be done.
  await typeIn(w, 'swap-get', '1000');
  assert.equal(w.$('swap-go').textContent, 'Buy 50 s, all there is now');
  await typeIn(w, 'swap-get', 'abc');
  assert.equal(w.$('swap-go').textContent, 'Enter seconds with up to six decimal places.'); assert.equal(w.$('swap-go').disabled, true);
  assert.equal(w.signed.length, 0);
});

test('buy across two sellers: one review, two purchases signed, two payments shown from proven fills, and the swap followed to its end', async () => {
  const w = world();
  twoSellers(w);
  await w.open('swap');
  await typeIn(w, 'swap-get', '20');
  await w.press(w.$('swap-go'));
  const review = w.reviews[0], lines = fieldsOf(review);
  assert.deepEqual([review.title, review.confirm], ['Swap: buy seconds with bitcoin', 'Lock 1 s and show where to pay']);
  assert.deepEqual([lines['You get'], lines['You pay'], lines.Fee, lines.Total], ['20 seconds', '0.00005500 BTC (5,500 satoshis)', '0.002 seconds, for 2 actions', '1.002 seconds leave your balance now']);
  assert.match(lines['Bitcoin payments'], /^2, from your own Bitcoin wallet/); assert.match(review.acknowledge, /the 2 exact amounts in time/);
  // Both orders and their owners were read through the verifier before the review.
  assert.ok(w.reads.some(read => JSON.stringify(read.market_orders) === '["1","2"]' && read.include_security === true));
  assert.deepEqual(w.signed.map(item => [item.kind, item.payload.order, item.payload.amount_micros, item.payload.sats]), [['market_take', '1', '10000000', '2500'], ['market_take', '2', '10000000', '3000']]);
  // The swap's screen: two payments, each address and amount read from its proven fill.
  assert.equal(w.ui.view(), 'swapped');
  const [one, two] = [await addressOf(W('a1')), await addressOf(W('b1'))];
  assert.equal(w.$('swap-pay-0-amount').textContent, '0.00002500 BTC'); assert.equal(w.$('swap-pay-0-address').textContent.replaceAll(' ', ''), one);
  assert.equal(w.$('swap-pay-1-amount').textContent, '0.00003000 BTC'); assert.equal(w.$('swap-pay-1-address').textContent.replaceAll(' ', ''), two);
  assert.equal(w.$('swap-pay-0-link').href, `bitcoin:${one}?amount=0.00002500`);
  assert.equal(w.$('swap-pay-lines').textContent, `${one},0.00002500\n${two},0.00003000`);
  assert.match(textOf(w.$('swap-steps')), /Reserved , done Pay the bitcoin , now Confirmations , next Seconds arrived , next/);
  const kept = readSwaps(w.storage.get(swapsKey(NET, 'carol')));
  assert.deepEqual([kept.length, kept[0].side, kept[0].fills, kept[0].amountMicros, kept[0].sats], [1, 'buy', ['1', '2'], '20000000', '5500']);
  // "I have paid" is this browser's note: the screen then waits for the confirmations.
  await w.press(w.$('swap-paid'));
  assert.match(textOf(w.$('swap-steps')), /Pay the bitcoin , done Confirmations , now/);
  // The payments are proven: the swap is done, and the seconds are in the balance.
  const before = BigInt(w.me().balance);
  w.chain.pay('1', '2500', w.clock.now, w.clock.height); w.chain.pay('2', '3000', w.clock.now, w.clock.height);
  await w.press(w.$('swap-refresh'));
  assert.match(textOf(w.$('swap-state')), /^Done The seconds are in your balance/);
  assert.equal(BigInt(w.me().balance) - before, 20000000n + 1000000n, 'the seconds and the deposit came');
  assert.equal(w.$('swap-pay-0-address'), null, 'no address is shown once the swap has ended');
});

test('within 1%, one seller is used instead of two, so that there is one payment', async () => {
  const w = world();
  w.send(5, 50, sellOrder({ amountMicros: '10000000', scripts: [W('a1')] }));
  w.send(8, 50, sellOrder({ price: '252000000', amountMicros: '100000000', scripts: [W('b1')] }));
  await w.open('swap');
  await typeIn(w, 'swap-get', '50');
  await w.press(w.$('swap-more'));
  assert.match(textOf(w.$('swap-details')), /Bitcoin payments One, from your own Bitcoin wallet\./); assert.match(textOf(w.$('swap-details')), /Fewer payments/);
  // The setting can ask for the best price always.
  await w.press(w.$('swap-fewer-0'), 'change');
  assert.match(textOf(w.$('swap-details')), /Bitcoin payments 2,/);
});

test('an order that changed after the list was read stops the swap before anything is signed, and the card is priced again', async () => {
  const w = world();
  twoSellers(w);
  await w.open('swap');
  await typeIn(w, 'swap-get', '20');
  // The list still says order 1 offers 10 s; on the chain, its seller has cancelled it.
  const stale = w.chain.api('/v1/market/orders', { side: 'sell', limit: '200' }, w.clock.now, w.clock.height);
  w.send(5, 51, sdk.marketCancel({ order: '1' }));
  w.control.api = path => (path === '/v1/market/orders' ? stale : undefined);
  await w.press(w.$('swap-go'));
  assert.equal(w.signed.length, 0); assert.equal(w.reviews.length, 0);
  assert.match(w.lastSaid(), /An offer changed while you looked, so the swap was priced again/);
  // Priced again without that order: 20 s from the seller at 300.
  assert.equal(w.ui.view(), 'swap'); assert.equal(w.$('swap-pay').value, '0.00006');
});

test('a protected account types its payment password once for every purchase of the swap', async () => {
  const w = world({ secured: true });
  twoSellers(w);
  await w.open('swap');
  await typeIn(w, 'swap-get', '20');
  await w.press(w.$('swap-go'));
  assert.equal(w.signed.length, 0); assert.match(w.lastSaid(), /Enter your payment password first/);
  w.$('market-payment').value = 'payment-password';
  await w.press(w.$('swap-go'));
  assert.equal(w.signed.length, 2); assert.match(fieldsOf(w.reviews[0])['Signed by'], /2 times/);
  assert.equal(w.$('market-payment').value, '', 'the password is emptied');
  // Each action was judged against the daily limit on its own when it was signed.
  assert.deepEqual(w.signed.map(item => item.charge.locked.toString()), ['500000', '500000']);
});

test('sell: the card asks for a receiving address in place, then sells into the best buy order, and follows the buyer\'s payment', async () => {
  const w = world();
  w.send(5, 50, buyOrder());
  w.send(8, 50, buyOrder({ price: '240000000' }));
  await w.open('swap');
  await w.press(w.$('swap-flip'));
  assert.match(w.$('swap-box-pay').children.map(textOf).join(' '), /You pay, in seconds \(TIME\)/);
  await typeIn(w, 'swap-pay', '5');
  assert.equal(w.$('swap-get').value, '0.000013');
  assert.equal(w.$('swap-go').textContent, 'Add a Bitcoin address to receive');
  await w.press(w.$('swap-go'));
  assert.equal(w.$('swap-addresses').hidden, false);
  const mine = await addressOf(W('01'));
  w.type('swap-address-input', mine);
  await w.press(w.$('swap-address-add'));
  assert.ok(w.storage.get(addressKey(NET, 'carol')).includes(mine), 'the address is kept in this browser');
  assert.equal(w.$('swap-go').textContent, 'Sell 5 s');
  await w.press(w.$('swap-go'));
  const lines = fieldsOf(w.reviews[0]);
  assert.deepEqual([w.reviews[0].title, lines['You sell'], lines['Paid to']], ['Swap: sell seconds for bitcoin', '5 seconds', groupedAddress(mine)]);
  assert.deepEqual(w.signed.map(item => [item.kind, item.payload.order, item.payload.amount_micros, item.payload.script, item.payload.confirmations]), [['market_sell', '1', '5000000', W('01'), '2']]);
  assert.equal(w.ui.view(), 'swapped');
  assert.match(textOf(w.$('swap-steps')), /Seconds locked , done The buyer pays , now/);
  assert.match(textOf(w.$('swap-sale')), /0\.00001300 BTC/);
  const fill = readSwaps(w.storage.get(swapsKey(NET, 'carol')))[0].fills[0];
  w.chain.pay(fill, '1300', w.clock.now, w.clock.height);
  await w.press(w.$('swap-refresh'));
  assert.match(textOf(w.$('swap-state')), /^Done The buyers paid/);
});

test('dollars: an estimate beside each amount when the service has one, and none when it has not', async () => {
  const w = world();
  twoSellers(w);
  w.control.api = path => (path === '/v1/market/usd' ? { status: 200, body: { usd_per_btc_cents: '9712345', sources: 3, of: 3, as_of: '2026-11-28T12:00:00.000Z', stale: false } } : undefined);
  await w.open('swap');
  await typeIn(w, 'swap-get', '20');
  assert.equal(w.$('swap-pay-sub').textContent, '$5.34 · 5,500 sats');
  assert.equal(w.$('swap-get-sub').textContent, '$5.34 · 20 s');
  assert.equal(w.$('swap-rate-text').textContent, '1 s = 275 sats ($0.27 a second)');
  await w.press(w.$('swap-rate-flip'));
  assert.equal(w.$('swap-rate-text').textContent, '1 BTC = 363,636.36 s ($97,123.45 a bitcoin)');
  assert.match(w.text(), /Dollar amounts are an estimate from public exchange prices\. Nothing is paid or signed on them\. Test bitcoin has no value/);
  // A service without the route: no dollars, and the card works the same.
  const v = world();
  twoSellers(v);
  await v.open('swap');
  await typeIn(v, 'swap-get', '20');
  assert.equal(v.$('swap-pay-sub').textContent, '5,500 sats'); assert.equal(v.$('swap-go').textContent, 'Buy 20 s');
});

test('an amount nobody sells is quoted once someone does: the card is priced again as the wallet reads the account, with what was typed kept', async () => {
  const w = world();
  await w.open('swap');
  await typeIn(w, 'swap-get', '10');
  assert.equal(w.$('swap-go').textContent, 'Nobody sells this amount right now'); assert.equal(w.$('swap-go').disabled, true);
  const card = w.$('market-swap'), input = w.$('swap-get');
  w.send(5, 50, sellOrder({ amountMicros: '10000000', scripts: [W('a1')] }));
  await w.tick();
  assert.equal(w.ui.view(), 'swap');
  assert.equal(w.$('swap-go').textContent, 'Buy 10 s'); assert.equal(w.$('swap-go').disabled, false);
  assert.equal(w.$('swap-pay').value, '0.000025');
  // Priced in place: the same card and the same field, with what the person typed.
  assert.equal(w.$('market-swap'), card); assert.equal(w.$('swap-get'), input); assert.equal(w.$('swap-get').value, '10');
  assert.equal(w.signed.length, 0);
});
