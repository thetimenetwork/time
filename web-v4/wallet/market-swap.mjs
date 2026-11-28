// The Swap of the wallet's market (spec/market.md), as the wallet reasons about it without a page: market-swap-ui.mjs
// draws it. One card, two amounts: a person types what they pay or what they get, and the wallet does the rest. It
// takes the best prices on the market's list, the best first and then the next, and says it as one total: no seller,
// no order number, no terms to choose. Each order it uses is one Bitcoin payment, so it uses few: at most four, and
// one alone when one order can serve the whole amount for about the same price. The traders' view keeps every term.
//
// A quote is made from a LIST (the index's word, market-api.mjs) and is a proposal. Before anything is signed,
// market-swap-ui.mjs reads every order of the quote through the wallet's own verifier, and the swap stops where one
// differs (market.mjs, planChanged). The dollar figures are an estimate from public exchange prices that the market's
// service reads (GET /v1/market/usd): they are only shown, and nothing is paid or signed on them.
//
// Numbers as in market.mjs: seconds in microseconds, bitcoin in satoshis, a price in millionths of a satoshi for one
// second; decimal strings or BigInt, never a floating-point number.
import { planPurchase, takeable, fitAmount, leastAmountFor, secondsText, grouped, priceText, BITCOIN_DUST_SATS } from './market.mjs';

const MICROS = 1000000n, PPM = 1000000n, SATS_PER_BTC = 100000000n, PRICE_SCALE = 1000000000000n;
const DECIMAL = /^(0|[1-9][0-9]{0,19})$/;
const assert = (value, message) => { if (!value) throw new Error(message); };
const big = (value) => { assert(typeof value === 'bigint' || (typeof value === 'string' && DECIMAL.test(value)), 'A whole number was expected.'); return BigInt(value); };
const sum = (items, field) => items.reduce((total, item) => total + BigInt(item[field] ?? '0'), 0n);

/// The most orders one swap uses: each is one Bitcoin payment (and, for a sale, one receiving address).
export const SWAP_MOST = 4;
/// How much more a swap may cost, or how much less it may bring, to be made with fewer Bitcoin payments: 1%, in
/// millionths. Each payment costs the payer a Bitcoin fee and a step; the person can change it under "Swap settings".
export const FEWER_PPM = '10000';
export const FEWER_CHOICES = Object.freeze([['0', 'Always the best price'], ['10000', 'Up to 1% for fewer payments'], ['30000', 'Up to 3% for fewer payments']]);

// ---------------------------------------------------------------- the two sides of the book
/// The buy orders of a list that a sale could go into, best first: highest price, then the older order. Left out:
/// closed or empty orders, the account's own, and those with as many open sales as a buy order can have.
export function buyers(orders, ownAccount, rules) {
  return orders.filter(order => order.side === 'buy' && order.open === true && order.takes_fill !== false && BigInt(order.amount_micros) > 0n && order.owner !== String(ownAccount)
      && (order.open_fills === undefined || order.open_fills < Number(rules.buyFills)))
    .sort((a, b) => (BigInt(a.price) > BigInt(b.price) ? -1 : BigInt(a.price) < BigInt(b.price) ? 1 : BigInt(a.id) < BigInt(b.id) ? -1 : 1));
}

/// A plan for a sale of seconds into buy orders: "I sell N seconds" (`want.amountMicros`) or "I want X bitcoin"
/// (`want.sats`, at least that many satoshis). The best prices first, at most `most` orders. Each sale needs one free
/// receiving address of a kind the buyer can pay to: `free` is the person's free addresses ([{ script, address, form }],
/// proven free by the page), given out in their order; a sale without one counts in `missing`.
/// Gives `{ legs: [{ order, owner, price, amountMicros, sats, confirmations, payBlocks, minSats, forms, script, address, form }],
/// amountMicros, sats, missing, shortMicros | shortSats }`.
export function planSale(sdk, orders, want, rules, { ownAccount = '', skip = [], most = SWAP_MOST, free = [] } = {}) {
  const byAmount = want.amountMicros !== undefined;
  let left = big(String(byAmount ? want.amountMicros : want.sats));
  assert(left >= 1n, byAmount ? 'Enter how many seconds you sell.' : 'Enter how much bitcoin you want.');
  const legs = [], given = new Set();
  let missing = 0;
  for (const order of buyers(orders, ownAccount, rules)) {
    if (left < 1n || legs.length >= most) break;
    if (skip.includes(order.id)) continue;
    // "At least X bitcoin": a rest smaller than the buyer's smallest sale, or than Bitcoin sends, is sold as that much.
    const need = byAmount ? null : [left, BigInt(order.min_sats), BITCOIN_DUST_SATS].reduce((a, b) => (b > a ? b : a));
    const wanted = byAmount ? left : BigInt(leastAmountFor(sdk, need.toString(), order.price));
    const amount = BigInt(fitAmount(sdk, order, wanted, rules));
    if (amount < 1n) continue;
    const sats = BigInt(sdk.marketSats(amount.toString(), order.price));
    const address = free.find(item => !given.has(item.script) && (!Array.isArray(order.forms) || order.forms.includes(item.form))) ?? null;
    if (address) given.add(address.script); else missing += 1;
    legs.push({ order: order.id, owner: order.owner, price: order.price, amountMicros: amount.toString(), sats: sats.toString(), confirmations: order.confirmations, payBlocks: order.pay_blocks, minSats: order.min_sats,
      forms: Array.isArray(order.forms) ? order.forms.slice() : null, script: address?.script ?? null, address: address?.address ?? null, form: address?.form ?? null });
    left -= byAmount ? amount : (sats < left ? sats : left);
  }
  return { legs, amountMicros: sum(legs, 'amountMicros').toString(), sats: sum(legs, 'sats').toString(), missing, ...(byAmount ? { shortMicros: left.toString() } : { shortSats: left.toString() }) };
}

// ---------------------------------------------------------------- a quote
/// The first order of a best-first list that serves the WHOLE of what is wanted on its own: by the lists' order, the
/// best single order. Null when none can.
function bestSingle(sdk, side, orders, want, rules, options) {
  const one = { ...options, most: 1 };
  const candidates = side === 'buy' ? takeable(orders, options.ownAccount) : buyers(orders, options.ownAccount, rules);
  for (const order of candidates) {
    if ((options.skip ?? []).includes(order.id)) continue;
    const plan = side === 'buy' ? planPurchase(sdk, [order], want, rules, one) : planSale(sdk, [order], want, rules, one);
    const legs = side === 'buy' ? plan.takes : plan.legs;
    if (legs.length === 1 && (plan.shortMicros ?? plan.shortSats) === '0') return plan;
  }
  return null;
}
/// Whether a plan of one payment is close enough to the plan of the best prices: its price, all told, is at most
/// `tolerancePpm` worse than the average of the best prices (dearer for a purchase, lower for a sale). By price and not
/// by amount: when bitcoin is typed, both plans may bring the same seconds for different sums.
function closeEnough(side, single, split, tolerancePpm) {
  const tol = big(String(tolerancePpm)), average = plan => (big(plan.sats) * PRICE_SCALE) / big(plan.amountMicros);
  if (big(single.amountMicros) === 0n || big(split.amountMicros) === 0n) return false;
  return side === 'buy' ? average(single) * PPM <= average(split) * (PPM + tol) : average(single) * PPM >= average(split) * (PPM - tol);
}
/// The quote of a swap from the market's list.
/// - `side`: 'buy' (pay bitcoin, get seconds: sell orders are taken) or 'sell' (pay seconds, get bitcoin: buy orders
///   are sold into);
/// - `want`: `{ amountMicros }` (the seconds are what was typed) or `{ sats }` (the bitcoin is);
/// - `free`: for a sale, the person's free receiving addresses.
/// Gives `{ side, exact, legs, amountMicros, sats, depositMicros, payments, short, shortWhat, missing, fewer, average,
/// best, abovePpm, payBlocks, confirmations }`. `legs` are the orders used, in the shape market-swap-ui.mjs signs from;
/// `average` is the price of the whole, `best` that of the best order, and `abovePpm` how much worse the average is
/// than the best, in millionths. `payBlocks` is the shortest time to pay of the legs, `confirmations` the most asked.
export function quoteSwap(sdk, { side, orders, want, rules, ownAccount = '', skip = [], most = SWAP_MOST, free = [], tolerancePpm = FEWER_PPM }) {
  assert(side === 'buy' || side === 'sell', 'A swap buys or sells.');
  const byAmount = want.amountMicros !== undefined, options = { ownAccount, skip, most, free };
  const plan = (input) => {
    if (side === 'buy') { const made = planPurchase(sdk, orders, want, rules, input); return { legs: made.takes, amountMicros: made.amountMicros, sats: made.sats, missing: 0, short: made.shortMicros ?? made.shortSats }; }
    const made = planSale(sdk, orders, want, rules, input);
    return { legs: made.legs, amountMicros: made.amountMicros, sats: made.sats, missing: made.missing, short: made.shortMicros ?? made.shortSats };
  };
  let chosen = plan(options), fewer = false;
  if (chosen.legs.length > 1) {
    const single = bestSingle(sdk, side, orders, want, rules, options);
    if (single) {
      const one = side === 'buy' ? { legs: single.takes, amountMicros: single.amountMicros, sats: single.sats, missing: 0, short: '0' } : { legs: single.legs, amountMicros: single.amountMicros, sats: single.sats, missing: single.missing, short: '0' };
      if (closeEnough(side, one, chosen, tolerancePpm)) { chosen = one; fewer = true; }
    }
  }
  const legs = chosen.legs;
  const prices = legs.map(leg => big(leg.price));
  const best = prices.length ? prices.reduce((a, b) => (side === 'buy' ? (b < a ? b : a) : (b > a ? b : a))).toString() : null;
  const average = big(chosen.amountMicros) > 0n ? ((big(chosen.sats) * PRICE_SCALE) / big(chosen.amountMicros)).toString() : null;
  const abovePpm = best && average ? (side === 'buy' ? ((big(average) - big(best)) * PPM) / big(best) : ((big(best) - big(average)) * PPM) / big(best)) : 0n;
  return { side, exact: byAmount ? 'seconds' : 'sats', legs, amountMicros: chosen.amountMicros, sats: chosen.sats, depositMicros: side === 'buy' ? sum(legs, 'depositMicros').toString() : '0',
    payments: legs.length, short: chosen.short, shortWhat: byAmount ? 'seconds' : 'sats', missing: chosen.missing, fewer, average, best, abovePpm: (abovePpm > 0n ? abovePpm : 0n).toString(),
    payBlocks: legs.length ? legs.map(leg => big(leg.payBlocks)).reduce((a, b) => (b < a ? b : a)).toString() : null,
    confirmations: legs.length ? legs.map(leg => big(leg.confirmations)).reduce((a, b) => (b > a ? b : a)).toString() : null };
}

// ---------------------------------------------------------------- the one button
/// What the swap's one button says, and whether it can be pressed. Its words carry the state, so that a person never
/// presses into an error: an amount to enter, a list that could not be read, a market that cannot start a trade,
/// nothing on offer, not enough seconds, an address still needed, or what will be done.
/// `fees`: the network fees of the actions the swap signs, in microseconds. Gives `{ text, ready, step }`, `step` being
/// 'go' (review and sign) or 'addresses' (ask for receiving addresses first), or null.
export function swapButton({ side, typed = '', error = '', loading = false, listError = '', halted = false, quote = null, balanceMicros = '0', fees = '0', seconds = secondsText }) {
  const off = text => ({ text, ready: false, step: null });
  if (typed === '') return off('Enter an amount');
  if (error) return off(error);
  if (loading || (!quote && !listError)) return off('Finding the best price…');
  if (listError) return off('The market cannot be read right now');
  if (halted) return off('The market cannot start a trade right now');
  if (!quote.legs.length) return off(side === 'buy' ? 'Nobody sells this amount right now' : 'Nobody buys this amount right now');
  const balance = big(String(balanceMicros)), fee = big(String(fees));
  if (side === 'buy' && big(quote.depositMicros) + fee > balance) return off('Not enough seconds for the deposit');
  if (side === 'sell' && big(quote.amountMicros) + fee > balance) return off('Not enough seconds');
  if (side === 'sell' && quote.missing > 0) return { text: `Add ${quote.missing === 1 ? 'a Bitcoin address' : `${quote.missing} Bitcoin addresses`} to receive`, ready: true, step: 'addresses' };
  const amount = seconds(quote.amountMicros), part = quote.short !== '0';
  if (side === 'buy') return { text: part ? `Buy ${amount} s, all there is now` : `Buy ${amount} s`, ready: true, step: 'go' };
  return { text: part ? `Sell ${amount} s, all buyers want now` : `Sell ${amount} s`, ready: true, step: 'go' };
}

// ---------------------------------------------------------------- dollars, and seconds as time
/// US cents from satoshis at `centsPerBtc` (whole cents for one bitcoin), rounded half up.
export function usdCents(sats, centsPerBtc) { return ((big(String(sats)) * big(String(centsPerBtc)) + SATS_PER_BTC / 2n) / SATS_PER_BTC).toString(); }
/// "$1,234.56"; an amount above nothing that rounds to no cent is "under $0.01".
export function usdText(cents, sats = null) {
  const value = big(String(cents));
  if (value === 0n && sats !== null && big(String(sats)) > 0n) return 'under $0.01';
  return `$${grouped((value / 100n).toString())}.${(value % 100n).toString().padStart(2, '0')}`;
}
/// What a price of the market is in dollars for one second: "$0.94".
export function usdPerSecond(price, centsPerBtc) { return usdText(((big(String(price)) * big(String(centsPerBtc)) + PRICE_SCALE * 50n) / (PRICE_SCALE * 100n)).toString()); }
/// Seconds as a length of time, its two largest parts: "2 min 4 s", "1 h 3 min", "3 days 2 h". Under a minute, the
/// seconds as they are: "12.5 s".
export function durationWords(micros) {
  const value = big(String(micros));
  if (value < 60n * MICROS) return `${secondsText(value)} s`;
  const total = value / MICROS, days = total / 86400n, hours = (total % 86400n) / 3600n, minutes = (total % 3600n) / 60n, rest = total % 60n;
  const parts = [[days, days === 1n ? 'day' : 'days'], [hours, 'h'], [minutes, 'min'], [rest, 's']];
  const first = parts.findIndex(([count]) => count > 0n);
  return parts.slice(first, first + 2).filter(([count]) => count > 0n).map(([count, unit]) => `${grouped(count.toString())} ${unit}`).join(' ');
}
/// The amounts a person can pick with one touch: lengths of time to buy; shares of the balance to sell. "All" is the
/// balance less the fees of the sale, so that it can be signed.
export const BUY_PRESETS = Object.freeze([['1 min', '60000000'], ['1 hour', '3600000000'], ['1 day', '86400000000']]);
export function sellPresets(balanceMicros, fees) {
  const usable = big(String(balanceMicros)) - big(String(fees));
  if (usable <= 0n) return [];
  return [['25%', usable / 4n], ['50%', usable / 2n], ['75%', (usable * 3n) / 4n], ['All', usable]].filter(([, value]) => value > 0n).map(([label, value]) => [label, value.toString()]);
}
/// The swap's rate line, one way or the other: "1 s = 966 sats" or "1 BTC = 103,519.66 s".
export function rateText(sdk, price, flipped = false) {
  if (!flipped) return `1 s = ${priceText(price)} sats`;
  const micros = big(sdk.marketBought(SATS_PER_BTC.toString(), String(price))), cents = ((micros % MICROS) / 10000n).toString().padStart(2, '0').replace(/0+$/, '');
  return `1 BTC = ${grouped((micros / MICROS).toString())}${cents ? '.' + cents : ''} s`;
}

// ---------------------------------------------------------------- the swaps this browser made
// Kept in this browser, like the notes of purchases (market.mjs, NOTES_PREFIX): which fills one swap made, so that its
// screen can follow them together. Nothing in it is trusted for paying: every fill is read proven when it is shown.
export const SWAPS_PREFIX = 'timecurrency.market-swaps.v1:';
export const SWAPS_KEPT = 20;
export const swapsKey = (networkId, name) => `${SWAPS_PREFIX}${networkId}:${name}`;
const swapShape = item => item && typeof item === 'object' && typeof item.id === 'string' && /^[0-9a-z]{6,40}$/.test(item.id) && (item.side === 'buy' || item.side === 'sell')
  && Array.isArray(item.fills) && item.fills.length >= 1 && item.fills.length <= SWAP_MOST && item.fills.every(id => typeof id === 'string' && DECIMAL.test(id))
  && typeof item.amountMicros === 'string' && DECIMAL.test(item.amountMicros) && typeof item.sats === 'string' && DECIMAL.test(item.sats) && typeof item.at === 'string' && item.at.length <= 40;
/// The swaps kept, newest first; anything not in the form is left out.
export function readSwaps(stored) {
  let body = null;
  try { body = JSON.parse(typeof stored === 'string' ? stored : 'null'); } catch { body = null; }
  if (!body || body.v !== 1 || !Array.isArray(body.swaps)) return [];
  return body.swaps.filter(swapShape).slice(0, SWAPS_KEPT).map(item => ({ id: item.id, side: item.side, fills: item.fills.slice(), amountMicros: item.amountMicros, sats: item.sats, at: item.at, paid: item.paid === true }));
}
/// The record with one more swap at its top (or a swap of the same id replaced), at most SWAPS_KEPT.
export function withSwap(stored, swap) {
  assert(swapShape(swap), 'A swap was expected.');
  const rest = readSwaps(stored).filter(item => item.id !== swap.id);
  return JSON.stringify({ v: 1, swaps: [{ id: swap.id, side: swap.side, fills: swap.fills.slice(), amountMicros: swap.amountMicros, sats: swap.sats, at: swap.at, paid: swap.paid === true }, ...rest].slice(0, SWAPS_KEPT) });
}
/// A new id for a swap, from 8 random bytes: lowercase hexadecimal.
export function swapId(random = globalThis.crypto) { const bytes = new Uint8Array(8); random.getRandomValues(bytes); return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join(''); }

// ---------------------------------------------------------------- where a swap stands
/// The steps of a swap's screen, from its fills as the page read them: each `{ id, open, part, ended }`, `ended` being
/// how the market's list says it ended ('paid', 'expired', 'released', 'settled', 'unknown') or null while it is open.
/// `paid`: the person said they have sent the bitcoin (a note of this browser only; the chain does not know it).
/// A purchase: Reserved, Pay, Confirmations, Seconds arrived. A sale: Seconds locked, The buyer pays, Confirmations,
/// Bitcoin received. Each step is 'done', 'now', 'next' or 'failed'. `end` is null while anything is open, else
/// 'done' (every fill paid), 'none' (none paid), 'part' (some paid) or 'unknown' (ended, and the list does not say how).
export function swapSteps(side, fills, paid = false) {
  assert(side === 'buy' || side === 'sell', 'A swap buys or sells.');
  const open = fills.filter(fill => fill.open), ended = fills.filter(fill => !fill.open), gotPaid = ended.filter(fill => fill.ended === 'paid' || fill.ended === 'settled');
  const unknown = ended.some(fill => fill.ended === null || fill.ended === undefined || fill.ended === 'unknown');
  const end = open.length ? null : gotPaid.length === fills.length ? 'done' : unknown ? 'unknown' : gotPaid.length === 0 ? 'none' : 'part';
  const counted = fills.some(fill => fill.part) || gotPaid.length > 0;
  const waiting = side === 'buy' ? paid || counted : counted;
  const words = side === 'buy' ? ['Reserved', 'Pay the bitcoin', 'Confirmations', 'Seconds arrived'] : ['Seconds locked', 'The buyer pays', 'Confirmations', 'Bitcoin received'];
  const STATES = { done: ['done', 'done', 'done', 'done'], part: ['done', 'done', 'done', 'failed'], none: ['done', 'failed', 'next', 'next'], unknown: ['done', 'done', 'done', 'now'] };
  const states = end === null ? (waiting ? ['done', 'done', 'now', 'next'] : ['done', 'now', 'next', 'next']) : STATES[end];
  return { end, steps: words.map((text, index) => ({ key: ['start', 'pay', 'confirm', 'end'][index], text, state: states[index] })) };
}
