// The Swap of the wallet's market (spec/market.md): the simple way to trade seconds against bitcoin. One card with
// what you pay and what you get; type either, and the wallet quotes the best prices on the market's list as you type;
// one button whose words say what is missing or what will be done; one review; and then one screen that follows the
// swap to its end: where to pay, the confirmations, the seconds or the bitcoin arriving. Sellers, orders and terms
// stay out of sight: the traders' view and the two forms of the simple part keep every one of them.
//
// It is drawn into the market's panel by market-ui.mjs, with its tools (`kit`): the same proven reads, the same review
// and the same signing. THE RULE of the market holds here unchanged (market.mjs): a quote comes from the LIST and is
// only a proposal; before the review, every order the swap uses is read through the wallet's own verifier and must be
// what the list said, and the review and the signed actions take their numbers from those proven rows. The screen that
// follows a swap reads each of its purchases proven; the addresses and amounts to pay come from there and nowhere else.
// Dollars are an estimate the market's service reads from public exchanges (market-api.mjs, usd): shown, never used.
import { quoteSwap, swapButton, usdCents, usdText, usdPerSecond, durationWords, BUY_PRESETS, sellPresets, rateText, readSwaps, withSwap, swapsKey, swapId, swapSteps, FEWER_PPM, FEWER_CHOICES, SWAP_MOST } from './market-swap.mjs';
import { priceText, btcText, grouped, groupedAddress, parseBtc, blocksDuration, takeDeposit, planChanged, ownerStands, headerChain, sizeRefusal, payWindow, purchaseState, bitcoinLink,
  PAY_WORDS, SELL_WORDS, pastedAddresses, checkAddresses, withAddresses } from './market.mjs';

const assert = (value, message) => { if (!value) throw new Error(message); };
const SVG = 'http://www.w3.org/2000/svg';
const LIST_FRESH_MS = 20000;
export const SWAP_WORDS = Object.freeze({
  lede: 'Type what you pay or what you get. The wallet takes the best prices on the market and does the rest.',
  usd: 'Dollar amounts are an estimate from public exchange prices. Nothing is paid or signed on them.',
  testUsd: 'Test bitcoin has no value: the dollars say what the same amount of real bitcoin would be worth.',
  fixed: 'Fixed when you confirm.',
  addresses: 'Where should your bitcoin go? Paste a receiving address of your own Bitcoin wallet (use "Receive" there). Each sale needs an address of its own, used once.',
  payAll: 'Some Bitcoin wallets pay several addresses in one transaction ("Pay to many" in Electrum, several recipients in Sparrow or Bitcoin Core). One line per payment, address and amount in BTC:',
  afterPay: 'After your payment: its confirmations, then the seconds arrive by themselves. You can close this page and come back.',
  changed: 'An offer changed while you looked, so the swap was priced again with what is on offer now. Nothing was signed. Look at it again.',
});

/// `kit`: market-ui.mjs's tools. `c`: what app.js handed market-ui.mjs.
export function createSwapView(kit, c) {
  const { $, el, p, button, warnings, addressNode, checkedAt, proven, me, rules, seconds, actSeveral, go, freshnessWarning, indexWarningsOf, paymentBox, freeScript, toAddress, noteFill, readBook, writeBook, codec, bitcoin, freeAddresses, name, net } = kit;
  const sdk = c.sdk, doc = c.doc ?? globalThis.document, formatDate = c.formatDate ?? (date => date.toLocaleString());
  const svg = (tag, attrs = {}, ...children) => { const node = doc.createElementNS(SVG, tag); for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value)); node.append(...children); return node; };
  // What the card keeps between two drawings: the side, what was typed and where, the lists, and the settings.
  const swap = { side: 'buy', typedIn: 'get', text: '', flipped: false, details: false, addressesOpen: false, chart: false, tolerance: FEWER_PPM, most: SWAP_MOST, skip: [],
    orders: { buy: null, sell: null }, index: null, listedAt: 0, listError: '', usd: null, usdAt: 0, halted: false, fresh: null, free: null, freeAt: 0 };
  // The nodes the card changes as a person types; set by each drawing.
  let ui = null;

  // ---------------------------------------------------------------- the lists, the dollars and the addresses
  const bookSide = side => (side === 'buy' ? 'sell' : 'buy');
  async function loadLists(force = false) {
    const now = Date.now();
    if (!force && swap.orders[swap.side] && now - swap.listedAt < LIST_FRESH_MS) return;
    try {
      const listed = await c.api.orders(bookSide(swap.side));
      swap.orders[swap.side] = listed.items; swap.index = listed.index; swap.listError = ''; swap.listedAt = Date.now();
    } catch (error) { swap.listError = error instanceof Error ? error.message : 'The market\'s list could not be read.'; swap.orders[swap.side] = null; }
    try { const said = await c.api.bitcoin(); swap.halted = said.halted; swap.fresh = said.fresh; } catch { swap.halted = false; swap.fresh = null; }
    if (now - swap.usdAt > 60000 && typeof c.api.usd === 'function') { swap.usd = await c.api.usd().catch(() => null); swap.usdAt = Date.now(); }
  }
  /// The person's free receiving addresses, by proven rows (market-ui.mjs, freeAddresses), with their kind.
  async function loadFree(force = false) {
    if (!force && swap.free && Date.now() - swap.freeAt < LIST_FRESH_MS) return;
    const { free } = await freeAddresses();
    swap.free = free.map(item => ({ script: item.script, address: item.address, form: item.form ?? sdk.marketScriptForm?.(item.script) ?? null })); swap.freeAt = Date.now();
  }

  // ---------------------------------------------------------------- the quote of what is typed
  const assets = side => (side === 'buy' ? { pay: 'btc', get: 'time' } : { pay: 'time', get: 'btc' });
  /// What was typed, as the chain counts it: `{ want, error }`. The amount is in the asset of the box it was typed in.
  function wanted() {
    const text = swap.text.trim();
    if (text === '') return { want: null, error: '' };
    const asset = assets(swap.side)[swap.typedIn];
    try { return { want: asset === 'time' ? { amountMicros: c.parseSeconds(text) } : { sats: parseBtc(text) }, error: '' }; }
    catch (error) { return { want: null, error: error instanceof Error ? error.message : 'Enter an amount.' }; }
  }
  function quoteNow() {
    const { want, error } = wanted(), orders = swap.orders[swap.side];
    if (!want || !orders) return { want, error, quote: null };
    try {
      const account = me(), r = rules();
      const quote = quoteSwap(sdk, { side: swap.side, orders, want, rules: r, ownAccount: account.id, skip: swap.skip, most: swap.most, free: swap.free ?? [], tolerancePpm: swap.tolerance });
      return { want, error: '', quote };
    } catch (problem) { return { want, error: problem instanceof Error ? problem.message : 'This amount cannot be priced.', quote: null }; }
  }
  /// The network fees of the actions a quote would sign, in microseconds.
  const SOME_SCRIPT = `0014${'00'.repeat(20)}`;
  function feesOf(quote) {
    if (!quote) return 0n;
    const account = me();
    return quote.legs.reduce((total, leg) => total + BigInt(swap.side === 'buy'
      ? sdk.marketActionFee(sdk.MARKET_KINDS.take, sdk.marketTake({ order: leg.order, amountMicros: leg.amountMicros, price: leg.price, to: account.id }), c.fee())
      : sdk.marketActionFee(sdk.MARKET_KINDS.sell, sdk.marketSell({ order: leg.order, amountMicros: leg.amountMicros, price: leg.price, confirmations: leg.confirmations, script: leg.script ?? SOME_SCRIPT }), c.fee())), 0n);
  }
  const trimBtc = sats => btcText(sats).replace(/\.?0+$/, '');
  /// Millionths as a percentage to one decimal at most: 20833 -> "2.1", 100000 -> "10".
  const tenths = ppm => { const value = (BigInt(ppm) + 500n) / 1000n; return `${value / 10n}${value % 10n ? `.${value % 10n}` : ''}`; };
  const dollars = sats => (swap.usd ? usdText(usdCents(sats, swap.usd.centsPerBtc), sats) : '');
  /// The best price on the list for this side, for the rate line before anything is typed.
  function bestListed() {
    const orders = (swap.orders[swap.side] ?? []).filter(order => order.side === bookSide(swap.side) && order.open && order.takes_fill !== false && order.owner !== me().id);
    if (!orders.length) return null;
    return orders.map(order => BigInt(order.price)).reduce((a, b) => (swap.side === 'buy' ? (b < a ? b : a) : (b > a ? b : a))).toString();
  }

  // ---------------------------------------------------------------- drawing the card again as a person types
  function update() {
    if (!ui) return;
    const { quote, error } = quoteNow(), side = swap.side, a = assets(side), r = rules(), account = me();
    const fees = feesOf(quote);
    // The box that was not typed in shows what the quote makes of it.
    const other = swap.typedIn === 'pay' ? 'get' : 'pay', otherInput = ui[other];
    if (doc.activeElement !== otherInput) otherInput.value = quote && quote.legs.length ? (a[other] === 'time' ? seconds(quote.amountMicros) : trimBtc(quote.sats)) : '';
    // A long number gets a smaller size, so that it is read whole on a narrow phone.
    for (const input of [ui.pay, ui.get]) input.className = `swap-amount${String(input.value).length > 12 ? ' longer' : String(input.value).length > 8 ? ' long' : ''}`;
    for (const box of ['pay', 'get']) {
      const asset = a[box], sub = ui[`${box}Sub`];
      if (!quote || !quote.legs.length) sub.textContent = asset === 'time' && box === 'pay' ? `Balance: ${seconds(account.balance)} s` : '';
      else if (asset === 'btc') sub.textContent = [dollars(quote.sats), `${grouped(quote.sats)} sats`].filter(Boolean).join(' · ');
      else sub.textContent = [dollars(quote.sats), durationWords(quote.amountMicros), box === 'pay' ? `balance ${seconds(account.balance)} s` : ''].filter(Boolean).join(' · ');
    }
    const said = swapButton({ side, typed: swap.text.trim(), error, listError: swap.listError, halted: swap.halted, quote, balanceMicros: account.balance, fees: fees.toString(), seconds });
    ui.go.textContent = said.text; ui.go.disabled = !said.ready; ui.step = said.step;
    ui.addresses.hidden = !(said.step === 'addresses' && swap.addressesOpen);
    // The rate line: the average of the quote, or the best price of the list before anything is typed.
    const price = quote?.average ?? bestListed();
    ui.rate.hidden = price === null;
    if (price !== null) ui.rateText.textContent = `${rateText(sdk, price, swap.flipped)}${swap.usd ? ` (${swap.flipped ? `${usdText(swap.usd.centsPerBtc)} a bitcoin` : `${usdPerSecond(price, swap.usd.centsPerBtc)} a second`})` : ''}`;
    ui.more.hidden = !(quote && quote.legs.length);
    ui.details.hidden = !(swap.details && quote && quote.legs.length);
    ui.more.setAttribute('aria-expanded', String(!ui.details.hidden));
    if (quote && quote.legs.length) ui.details.replaceChildren(...detailRows(quote, fees, r));
    const notes = [...(swap.listError ? [swap.listError] : []), ...(swap.index ? indexWarningsOf(swap.index) : []), ...(swap.fresh === false ? ['The market\'s service says the chain is not receiving Bitcoin\'s block headers right now: a new trade would be refused until it does. A refused trade locks nothing.'] : [])];
    ui.why.replaceChildren(...notes.map(text => p(text)));
    ui.why.hidden = notes.length === 0;
  }
  function detailRows(quote, fees, r) {
    const buy = quote.side === 'buy', n = quote.payments, rows = [];
    const pair = (key, value) => rows.push(el('dt', { text: key }), el('dd', { text: value }));
    pair('Price', `${priceText(quote.average)} satoshis a second${n > 1 ? ', on average' : ''}. ${SWAP_WORDS.fixed}`);
    if (BigInt(quote.abovePpm) >= 5000n) pair(buy ? 'Above the best price' : 'Below the best price', `${tenths(quote.abovePpm)}%: a larger amount reaches ${buy ? 'dearer' : 'lower'} offers.`);
    pair('Bitcoin payments', buy ? (n === 1 ? 'One, from your own Bitcoin wallet.' : `${n}, from your own Bitcoin wallet: one transaction to ${n} addresses if your wallet can.`) : (n === 1 ? 'One, to your own Bitcoin address.' : `${n}, each to an address of your own.`));
    if (buy) pair('Deposit', `${seconds(quote.depositMicros)} s, locked until you pay. You lose it if you do not pay in time.`);
    pair('Network fee', `${seconds(fees)} s`);
    pair(buy ? 'Time to pay' : 'The buyer pays within', `${quote.payBlocks} Bitcoin blocks, ${blocksDuration(quote.payBlocks, r.blockMicros)}`);
    pair('Confirmations', `${quote.confirmations}, ${blocksDuration(quote.confirmations, r.blockMicros)}; then ${buy ? 'the seconds arrive by themselves' : 'the sale is final'}.`);
    if (quote.short !== '0') pair('Not covered', quote.shortWhat === 'seconds' ? `${seconds(quote.short)} s: ${buy ? 'nobody sells' : 'nobody buys'} more right now.` : `${trimBtc(quote.short)} BTC: ${buy ? 'nobody sells' : 'nobody buys'} more right now.`);
    if (quote.fewer) pair('Fewer payments', 'One payment instead of several, for a price within your swap settings.');
    return rows;
  }

  // ---------------------------------------------------------------- the card
  async function view() {
    await loadLists();
    if (swap.side === 'sell') await loadFree();
    const side = swap.side, a = assets(side);
    const root = el('div', { id: 'market-swap', class: 'swap' }, el('h2', { text: 'Swap', id: 'market-view-title', tabIndex: -1 }), p(SWAP_WORDS.lede, 'subtle'));
    const amountInput = (box) => el('input', { id: box === 'pay' ? 'swap-pay' : 'swap-get', class: 'swap-amount', inputMode: 'decimal', autocomplete: 'off', spellcheck: false, placeholder: '0', value: swap.typedIn === box ? swap.text : '',
      attrs: { 'aria-describedby': `swap-${box}-sub`, autocapitalize: 'off', maxlength: '24' }, on: { input: event => typed(box, event.target.value) } });
    const pill = asset => el('span', { class: `swap-asset swap-${asset}`, text: asset === 'btc' ? 'BTC' : 'TIME', attrs: { 'aria-hidden': 'true' } });
    const label = (box, asset) => el('label', { class: 'swap-label', htmlFor: `swap-${box}`, text: `${box === 'pay' ? 'You pay' : 'You get'}, in ${asset === 'btc' ? 'bitcoin (BTC)' : 'seconds (TIME)'}` });
    const pay = amountInput('pay'), get = amountInput('get');
    const paySub = el('p', { class: 'swap-sub', id: 'swap-pay-sub' }), getSub = el('p', { class: 'swap-sub', id: 'swap-get-sub' });
    const box = (key, input, sub) => el('div', { class: 'swap-box', id: `swap-box-${key}` }, label(key, a[key]), el('div', { class: 'swap-row' }, input, pill(a[key])), sub);
    const flip = el('button', { type: 'button', class: 'swap-flip', id: 'swap-flip', attrs: { 'aria-label': side === 'buy' ? 'Sell seconds for bitcoin instead' : 'Buy seconds with bitcoin instead' }, on: { click: () => flipSides() } });
    const card = el('div', { class: 'swap-card' }, box('pay', pay, paySub), flip, box('get', get, getSub));
    const presets = el('div', { class: 'chips swap-presets', id: 'swap-presets', attrs: { role: 'group', 'aria-label': 'Amounts with one touch' } });
    if (side === 'buy') for (const [text, micros] of BUY_PRESETS) presets.append(el('button', { type: 'button', class: 'chip', text, on: { click: () => preset('get', seconds(micros)) } }));
    else for (const [text, micros] of sellPresets(me().balance, (BigInt(sdk.marketActionFee(sdk.MARKET_KINDS.sell, sdk.marketSell({ order: '1', amountMicros: '1000000', price: '1', confirmations: '1', script: SOME_SCRIPT }), c.fee())) * BigInt(SWAP_MOST)).toString())) presets.append(el('button', { type: 'button', class: 'chip', text, on: { click: () => preset('pay', seconds(micros)) } }));
    const addresses = addressForm();
    const go = el('button', { type: 'button', class: 'swap-go', id: 'swap-go', text: 'Enter an amount', disabled: true, on: { click: () => pressed() } });
    const why = el('div', { class: 'nudge', id: 'swap-why', hidden: true, attrs: { role: 'status' } });
    const rateNode = el('span', { id: 'swap-rate-text' });
    const rate = el('div', { class: 'swap-rate', id: 'swap-rate' }, el('button', { type: 'button', class: 'link', id: 'swap-rate-flip', attrs: { 'aria-label': 'Show the price the other way round' }, on: { click: () => { swap.flipped = !swap.flipped; update(); } } }, rateNode));
    const more = el('button', { type: 'button', class: 'link swap-more', id: 'swap-more', text: 'Details', attrs: { 'aria-controls': 'swap-details', 'aria-expanded': 'false' }, on: { click: () => { swap.details = !swap.details; update(); } } });
    rate.append(more);
    const details = el('dl', { class: 'market-facts swap-details', id: 'swap-details', hidden: true });
    root.append(...[card, presets, addresses, paymentBox(), go, why, rate, details].filter(Boolean));
    root.append(p(`${SWAP_WORDS.usd}${bitcoin() === 'mainnet' ? '' : ` ${SWAP_WORDS.testUsd}`}`, 'field-note'));
    root.append(...[await chartPart(), settingsPart(), recentPart()].filter(Boolean));
    ui = { pay, get, paySub, getSub, go, why, rate, rateText: rateNode, more, details, addresses, step: null };
    update();
    return root;
  }
  function typed(box, value) {
    swap.typedIn = box; swap.text = value; swap.skip = [];
    update();
    // A list older than its freshness is read again in the background; the quote follows when it is back.
    if (Date.now() - swap.listedAt > LIST_FRESH_MS) loadLists(true).then(() => update()).catch(() => {});
  }
  function preset(box, value) { if (!ui) return; ui[box].value = value; typed(box, value); }
  async function flipSides() {
    // What was typed stays with its asset: seconds typed as "you get" become seconds "you pay", and so on.
    const { want } = wanted();
    swap.side = swap.side === 'buy' ? 'sell' : 'buy'; swap.skip = []; swap.details = false;
    if (want) swap.typedIn = swap.typedIn === 'pay' ? 'get' : 'pay';
    await go('swap');
    $('swap-flip')?.focus?.();
  }

  // ---------------------------------------------------------------- receiving addresses, in the card
  function addressForm() {
    const input = el('textarea', { id: 'swap-address-input', rows: 3, spellcheck: false, autocomplete: 'off', attrs: { autocapitalize: 'none', maxlength: '20000', 'aria-describedby': 'swap-address-note' } });
    const result = el('div', { id: 'swap-address-result', attrs: { role: 'status' } });
    const add = async () => {
      const network = bitcoin(), checked = await checkAddresses(pastedAddresses(input.value), network, codec());
      const book = await readBook(), next = withAddresses(book.items, checked), bad = checked.filter(entry => !entry.ok);
      if (next.added) writeBook(next.items);
      input.value = bad.map(entry => entry.text).join('\n');
      result.replaceChildren(p(`${next.added} address${next.added === 1 ? '' : 'es'} added. Nothing was published.`), ...bad.map(entry => p(`Not added: ${entry.text.slice(0, 100)}. ${entry.reason}`, 'warning')));
      await loadFree(true); update();
      if (ui && ui.step !== 'addresses') { ui.addresses.hidden = true; swap.addressesOpen = false; }
      c.notice(next.added ? 'The address was checked and kept in this browser. It becomes public only when a sale uses it.' : 'No address was added. See below the field.');
    };
    return el('div', { class: 'swap-addresses', id: 'swap-addresses', hidden: true },
      el('label', { htmlFor: 'swap-address-input', text: 'Your Bitcoin receiving address' }), p(SWAP_WORDS.addresses, 'field-note'), input,
      p(`Addresses of ${bitcoin()} only. Each one is checked: its form, its network and its checksum.`, 'field-note', ), el('div', { class: 'button-row' }, button('Check and add', add, 'secondary', 'swap-address-add')), result);
  }

  // ---------------------------------------------------------------- the button
  function pressed() {
    if (!ui) return;
    if (ui.step === 'addresses') { swap.addressesOpen = true; ui.addresses.hidden = false; $('swap-address-input')?.focus?.(); return; }
    if (ui.step === 'go') c.run(() => (swap.side === 'buy' ? reviewBuy() : reviewSell()));
  }
  /// The quote made again from a list read just now: what the review starts from.
  async function freshQuote() {
    await loadLists(true);
    if (swap.side === 'sell') await loadFree(true);
    const { quote, error } = quoteNow();
    assert(!error, error);
    assert(quote && quote.legs.length, swap.listError || (swap.side === 'buy' ? 'Nobody sells this amount right now.' : 'Nobody buys this amount right now.'));
    return quote;
  }
  /// A swap stopped before anything was signed: the orders that are not what the list said are left out, the card is
  /// priced again, and the person is told.
  async function stopAndPriceAgain(orders, words = SWAP_WORDS.changed) {
    swap.skip.push(...orders);
    await go('swap');
    throw new Error(words);
  }
  const fullAmount = quote => (quote.short !== '0' ? (quote.side === 'buy' ? 'all that is on offer now' : 'all that buyers want now') : '');

  // ---------------------------------------------------------------- buying seconds
  async function reviewBuy() {
    const quote = await freshQuote(), account = me();
    const state = await proven({ market_orders: quote.legs.map(leg => leg.order), ids: [...new Set(quote.legs.map(leg => leg.owner))], include_security: true, market_accounts: [account.id] });
    assert(!headerChain(state).halted, 'The chain has stopped following Bitcoin, so no purchase can start. Nothing was signed.');
    const r = rules(state), steps = [], bad = [];
    let sats = 0n, deposit = 0n, amount = 0n, payBlocks = null, confirmations = 0n;
    for (const leg of quote.legs) {
      // Every number of the review and of the signed action is the proven order's (market.mjs, planChanged).
      const order = sdk.marketOrder(state, leg.order);
      if (planChanged(leg, order).length || ownerStands(sdk, state, order, c.frozen) === false || !freeScript(order) || sizeRefusal(sdk, order, leg.amountMicros, r) !== null) { bad.push(leg.order); continue; }
      const legDeposit = takeDeposit(order, leg.amountMicros);
      steps.push({ kind: 'market_take', payload: sdk.marketTake({ order: order.id, amountMicros: leg.amountMicros, price: order.price, to: account.id }), label: `Swap: buy ${seconds(leg.amountMicros)} s for bitcoin`, charge: { locked: legDeposit } });
      sats += BigInt(sdk.marketSats(leg.amountMicros, order.price)); deposit += BigInt(legDeposit); amount += BigInt(leg.amountMicros);
      payBlocks = payBlocks === null || BigInt(order.pay_blocks) < payBlocks ? BigInt(order.pay_blocks) : payBlocks;
      if (BigInt(order.confirmations) > confirmations) confirmations = BigInt(order.confirmations);
    }
    if (bad.length) return stopAndPriceAgain(bad);
    const stale = await freshnessWarning(), before = sdk.marketAccount(state, account.id).fills, n = steps.length;
    const done = await actSeveral({ steps, title: 'Swap: buy seconds with bitcoin', what: 'The deposit and the fees',
      confirm: `Lock ${seconds(deposit)} s and show where to pay`,
      acknowledge: `I will pay ${n === 1 ? 'the exact amount' : `the ${n} exact amounts`} in time, from a Bitcoin wallet I control. If I do not, I lose the deposit.`,
      fields: [['You get', `${seconds(amount)} seconds${fullAmount(quote) ? `, ${fullAmount(quote)}` : ''}`], ['You pay', `${btcText(sats.toString())} BTC (${grouped(sats.toString())} satoshis)${dollars(sats.toString()) ? `, about ${dollars(sats.toString())}` : ''}`],
        ['Price', `${priceText(((sats * 1000000000000n) / amount).toString())} satoshis a second${n > 1 ? ', on average' : ''}. ${SWAP_WORDS.fixed}`],
        ['Bitcoin payments', n === 1 ? 'One, from your own Bitcoin wallet, to an address shown next' : `${n}, from your own Bitcoin wallet, to ${n} addresses shown next (one transaction can pay them all)`],
        ['Time to pay', `${payBlocks} Bitcoin blocks, ${blocksDuration(payBlocks.toString(), r.blockMicros)}. Then ${confirmations} confirmations.`],
        ...(stale ? [['Warning', stale]] : []),
        ['Deposit', `${seconds(deposit)} seconds, locked now. It comes back when your payment is proven. You lose it if you do not pay in time.`]],
      total: fee => `${seconds(deposit + fee)} seconds leave your balance now` });
    if (!done) return;
    await finish('buy', done, steps.length, async () => {
      // The fills this swap made: those the account's proven row holds now and did not hold before.
      for (let tries = 0; tries < 8; tries++) {
        if (tries) await new Promise(resolve => setTimeout(resolve, 1000));
        const now = sdk.marketAccount(await proven({ market_accounts: [account.id] }), account.id).fills, made = now.filter(id => !before.includes(id));
        if (made.length >= done.receipts.length) return made;
      }
      const now = sdk.marketAccount(await proven({ market_accounts: [account.id] }), account.id).fills;
      return now.filter(id => !before.includes(id));
    }, { amountMicros: amount, sats });
  }

  // ---------------------------------------------------------------- selling seconds
  async function reviewSell() {
    const quote = await freshQuote(), account = me();
    assert(quote.missing === 0, 'Add a Bitcoin address to receive first.');
    const scripts = quote.legs.map(leg => leg.script);
    const state = await proven({ market_orders: quote.legs.map(leg => leg.order), market_scripts: scripts, ids: [...new Set(quote.legs.map(leg => leg.owner))], include_security: true });
    assert(!headerChain(state).halted, 'The chain has stopped following Bitcoin, so no sale can start. Nothing was signed.');
    const r = rules(state), steps = [], bad = [], kept = [];
    let sats = 0n, amount = 0n, payBlocks = null, confirmations = 0n;
    for (const leg of quote.legs) {
      const order = sdk.marketOrder(state, leg.order);
      assert(sdk.marketScript(state, leg.script).status === 'free', `The address ${leg.address} is no longer free. Nothing was signed. Remove it under "My Bitcoin addresses", or add another.`);
      const same = order && order.side === 'buy' && order.open && order.owner === leg.owner && order.price === leg.price && BigInt(order.amount_micros) >= BigInt(leg.amountMicros) && order.forms.includes(sdk.marketScriptForm(leg.script));
      if (!same || ownerStands(sdk, state, order, c.frozen) === false || Number(order.fills) >= r.buyFills || sizeRefusal(sdk, order, leg.amountMicros, r) !== null) { bad.push(leg.order); continue; }
      // The seller asks the most confirmations the buyer accepts: the safest for the one who hands over the seconds.
      steps.push({ kind: 'market_sell', payload: sdk.marketSell({ order: order.id, amountMicros: leg.amountMicros, price: order.price, confirmations: order.confirmations, script: leg.script }), label: `Swap: sell ${seconds(leg.amountMicros)} s for bitcoin`, charge: { locked: leg.amountMicros } });
      kept.push(leg); sats += BigInt(sdk.marketSats(leg.amountMicros, order.price)); amount += BigInt(leg.amountMicros);
      payBlocks = payBlocks === null || BigInt(order.pay_blocks) < payBlocks ? BigInt(order.pay_blocks) : payBlocks;
      if (BigInt(order.confirmations) > confirmations) confirmations = BigInt(order.confirmations);
    }
    if (bad.length) return stopAndPriceAgain(bad);
    const stale = await freshnessWarning(), n = steps.length;
    const done = await actSeveral({ steps, title: 'Swap: sell seconds for bitcoin', what: 'The seconds you sell and the fees',
      confirm: `Sell ${seconds(amount)} seconds`, acknowledge: `${n === 1 ? 'This address is' : 'These addresses are'} in my own Bitcoin wallet, and I use ${n === 1 ? 'it' : 'them'} for nothing else.`,
      fields: [['You sell', `${seconds(amount)} seconds${fullAmount(quote) ? `, ${fullAmount(quote)}` : ''}`], ['You get', `${btcText(sats.toString())} BTC (${grouped(sats.toString())} satoshis)${dollars(sats.toString()) ? `, about ${dollars(sats.toString())}` : ''}, when the buyers pay`],
        ['Price', `${priceText(((sats * 1000000000000n) / amount).toString())} satoshis a second${n > 1 ? ', on average' : ''}. ${SWAP_WORDS.fixed}`],
        ...kept.map((leg, index) => [n === 1 ? 'Paid to' : `Payment ${index + 1} to`, groupedAddress(leg.address)]),
        ['The buyers pay within', `${payBlocks} Bitcoin blocks, ${blocksDuration(payBlocks.toString(), r.blockMicros)}. Then ${confirmations} confirmations.`],
        ['If a buyer does not pay', 'Those seconds come back to you, with the buyer\'s deposit for them.'], ['Public', SELL_WORDS.publicNow], ...(stale ? [['Warning', stale]] : [])],
      total: fee => `${seconds(amount + fee)} seconds leave your balance now` });
    if (!done) return;
    await finish('sell', done, steps.length, async () => {
      // The fill of each sale is the one the chain now names for its address.
      const signed = kept.slice(0, done.receipts.length).map(leg => leg.script);
      for (let tries = 0; tries < 8; tries++) {
        if (tries) await new Promise(resolve => setTimeout(resolve, 1000));
        const now = await proven({ market_scripts: signed }), made = signed.map(script => sdk.marketScript(now, script)).filter(row => row.status === 'in_use').map(row => String(row.fill));
        if (made.length >= signed.length) return made;
        if (tries === 7) return made;
      }
      return [];
    }, { amountMicros: amount, sats });
  }

  /// After the actions of a swap were signed: its fills are found and noted, the swap is kept in this browser, and its
  /// screen is shown. A swap whose second action failed is kept with what was signed, and the person is told.
  async function finish(side, done, planned, findFills, totals) {
    swap.text = ''; swap.skip = []; swap.listedAt = 0; swap.freeAt = 0;
    await c.refresh();
    if (!done.receipts.length) {
      const words = done.error?.wallet ?? (done.error instanceof Error ? done.error.message : 'The chain refused this.');
      await go('swap'); c.notice(`${words} Nothing was signed.`, 'error'); return;
    }
    const fills = (await findFills()).slice(0, SWAP_MOST);
    if (!fills.length) { await go('mine'); c.notice('The swap was signed and is in a block, but this browser does not see its purchases yet. Look under "My purchases and orders" in a moment.'); return; }
    const state = await proven({ market_fills: fills });
    let amountMicros = 0n, sats = 0n;
    for (const id of fills) { const row = sdk.marketFill(state, id); if (row) { noteFill(id, row); amountMicros += BigInt(row.amount_micros); sats += BigInt(row.sats); } }
    const id = swapId(), record = { id, side, fills, amountMicros: (amountMicros || totals.amountMicros).toString(), sats: (sats || totals.sats).toString(), at: new Date().toISOString() };
    c.storage.setItem(swapsKey(net(), name()), withSwap(c.storage.getItem(swapsKey(net(), name())), record));
    await go('swapped', { swap: id });
    const partly = done.error ? ` Only ${done.receipts.length} of the ${planned} parts of this swap were signed; the next was refused: ${done.error.wallet ?? (done.error instanceof Error ? done.error.message : 'the chain refused it.')}` : '';
    c.notice(side === 'buy' ? `Reserved. Now pay the bitcoin from your own Bitcoin wallet: the ${fills.length === 1 ? 'address and the exact amount are' : 'addresses and exact amounts are'} below, read from the chain.${partly}`
      : `Your seconds are locked for the buyer${fills.length === 1 ? '' : 's'}. The bitcoin comes to your address${fills.length === 1 ? '' : 'es'}; this screen follows it.${partly}`);
  }

  // ---------------------------------------------------------------- the screen that follows a swap
  async function track(params) {
    const id = String(params.swap ?? ''), record = readSwaps(c.storage.getItem(swapsKey(net(), name()))).find(item => item.id === id);
    const root = el('div', { id: 'market-swapped', class: 'swap' });
    if (!record) { root.append(el('h2', { text: 'Swap', id: 'market-view-title', tabIndex: -1 }), p('This browser keeps no swap with this number.', 'subtle'), button('New swap', () => go('swap'), '', 'swap-new')); return root; }
    const buying = record.side === 'buy', account = me();
    const state = await proven({ market_fills: record.fills }), r = rules(state), rows = [];
    for (const fillId of record.fills) {
      const row = sdk.marketFill(state, fillId);
      let ended = null;
      if (!row) { try { ended = (await c.api.fillNote(fillId)).ended ?? 'unknown'; } catch { ended = 'unknown'; } }
      rows.push({ id: fillId, row, open: row !== null, part: row !== null && purchaseState(row, kit.readNote(fillId)).key === 'part', ended });
    }
    const { end, steps } = swapSteps(record.side, rows, record.paid);
    root.append(el('h2', { text: buying ? `You get ${seconds(record.amountMicros)} seconds` : `You sell ${seconds(record.amountMicros)} seconds`, id: 'market-view-title', tabIndex: -1 }),
      p(`For ${btcText(record.sats)} BTC${dollars(record.sats) ? `, about ${dollars(record.sats)}` : ''}. Swap of ${formatDate(new Date(record.at))}.`, 'subtle'));
    root.append(el('ol', { class: 'swap-steps', id: 'swap-steps' }, ...steps.map(step => el('li', { class: `swap-step ${step.state}`, attrs: step.state === 'now' ? { 'aria-current': 'step' } : {} },
      el('span', { class: 'swap-step-mark', attrs: { 'aria-hidden': 'true' } }), el('span', { text: step.text }), el('span', { class: 'visually-hidden', text: { done: ', done', now: ', now', next: ', next', failed: ', did not happen' }[step.state] })))));
    root.append(el('p', { class: 'market-state', id: 'swap-state' }, el('span', { class: `tag ${end === 'done' ? 'market-free' : end === null ? 'market-in_use' : 'market-used'}`, text: endTag(end, record, steps) }), el('span', { text: endWords(end, buying, record, account) })));
    const open = rows.filter(item => item.open);
    if (buying && open.length) root.append(await payPart(open, state, r, record));
    if (!buying && open.length) root.append(await salePart(open, state, r));
    if (rows.some(item => !item.open)) root.append(el('details', { class: 'market-terms' }, el('summary', { text: 'Each payment' }), ...rows.map((item, index) => p(`${record.fills.length > 1 ? `Payment ${index + 1}` : 'Payment'} (purchase ${item.id}): ${item.open ? (item.part ? 'a part is counted, the rest is still to pay' : 'open') : HOW[item.ended] ?? HOW.unknown}`, 'subtle'))));
    root.append(checkedAt(state));
    const actions = el('div', { class: 'button-row' }, button('Check again', async () => { await go('swapped', { swap: id }); c.notice('The swap was read again from the chain.'); }, 'secondary', 'swap-refresh'));
    if (end !== null) actions.append(button('New swap', () => go('swap'), '', 'swap-new'));
    actions.append(button('My purchases and orders', () => go('mine'), 'secondary'));
    root.append(actions);
    return root;
  }
  const HOW = Object.freeze({ paid: 'paid and proven.', settled: 'handed over by the seller without a proof.', expired: 'ended unpaid: its time had passed.', released: 'given up.', unknown: 'ended; the market\'s list does not say how.' });
  function endTag(end, record, steps) {
    if (end === 'done') return 'Done';
    if (end === 'part') return 'Partly done';
    if (end === 'none') return 'Not done';
    if (end === 'unknown') return 'Ended';
    return steps.find(step => step.state === 'now')?.text ?? 'Open';
  }
  function endWords(end, buying, record, account) {
    if (end === 'done') return buying ? `The seconds are in your balance: ${seconds(account.balance)} s now.` : 'The buyers paid: the bitcoin is in your Bitcoin wallet.';
    if (end === 'part') return buying ? 'Some payments were proven and their seconds arrived; the others ended unpaid, and their deposit went to the seller.' : 'Some buyers paid; the others did not, and those seconds came back to you with their deposit.';
    if (end === 'none') return buying ? 'It ended unpaid: the deposit went to the seller.' : 'The buyer did not pay: your seconds came back, with the buyer\'s deposit.';
    if (end === 'unknown') return `It has ended. Your balance, checked by this browser: ${seconds(account.balance)} s.`;
    return buying ? (record.paid ? SWAP_WORDS.afterPay : 'Pay the bitcoin below, then come back or wait here.') : 'Waiting for the buyer to pay. Nothing to do: this screen follows it.';
  }
  async function payPart(open, state, r, record) {
    const part = el('section', { class: 'swap-pay', id: 'swap-pay' });
    const lines = [], n = open.length;
    for (const [index, item] of open.entries()) {
      const row = item.row, address = await toAddress(row.script, state), time = payWindow(sdk, state, row);
      lines.push(`${address},${btcText(row.sats)}`);
      part.append(el('div', { class: 'market-pay', id: `swap-payment-${index}` }, el('p', { class: 'eyebrow', text: n === 1 ? 'Pay exactly' : `Payment ${index + 1} of ${n}: pay exactly` }),
        el('p', { class: 'market-amount', id: `swap-pay-${index}-amount`, text: `${btcText(row.sats)} BTC` }, el('small', { text: `${grouped(row.sats)} satoshis${item.part ? ', still to pay' : ''}${dollars(row.sats) ? ` · about ${dollars(row.sats)}` : ''}` })),
        el('p', { class: 'eyebrow', text: 'To this address' }), addressNode(address, `swap-pay-${index}-address`),
        el('div', { class: 'button-row' }, el('button', { type: 'button', class: 'secondary', text: 'Copy the address', on: { click: () => c.run(async () => { await c.copy(address); c.notice('The address was copied. Compare it in your Bitcoin wallet before you send.'); }) } }),
          el('button', { type: 'button', class: 'secondary', text: 'Copy the amount', on: { click: () => c.run(async () => { await c.copy(btcText(row.sats)); c.notice('The amount in BTC was copied.'); }) } }),
          el('a', { class: 'button-link secondary', id: `swap-pay-${index}-link`, href: bitcoinLink(address, row.sats), text: 'Open in my Bitcoin wallet' })),
        p(time.halted ? PAY_WORDS.halted : time.over ? PAY_WORDS.over : `Pay by Bitcoin block ${time.payBy}: ${time.blocksLeft} block${time.blocksLeft === '1' ? '' : 's'} left, ${blocksDuration(time.blocksLeft, r.blockMicros)}.`, time.halted || time.over ? 'warning' : 'field-note')));
    }
    if (n > 1) part.append(el('details', { class: 'market-terms', id: 'swap-pay-all' }, el('summary', { text: 'Pay all in one transaction' }), p(SWAP_WORDS.payAll, 'field-note'),
      el('pre', { class: 'swap-lines', id: 'swap-pay-lines', text: lines.join('\n') }), button('Copy the lines', async () => { await c.copy(lines.join('\n')); c.notice('The lines were copied. Compare each address in your Bitcoin wallet before you send.'); }, 'secondary')));
    if (!record.paid) part.append(el('div', { class: 'button-row' }, button('I have paid', async () => { c.storage.setItem(swapsKey(net(), name()), withSwap(c.storage.getItem(swapsKey(net(), name())), { ...record, paid: true })); await go('swapped', { swap: record.id }); c.notice(SWAP_WORDS.afterPay); }, '', 'swap-paid')));
    part.append(p(PAY_WORDS.compare), el('details', { class: 'market-terms' }, el('summary', { text: 'Before you pay' }), warnings(PAY_WORDS.exact, PAY_WORDS.exchange, PAY_WORDS.late, PAY_WORDS.proof, PAY_WORDS.publicNote)));
    part.append(p(`Giving up costs the deposit. To give up a payment, open it under "My purchases and orders".`, 'field-note'));
    return part;
  }
  async function salePart(open, state, r) {
    const part = el('section', { class: 'swap-pay', id: 'swap-sale' });
    for (const [index, item] of open.entries()) {
      const row = item.row, address = await toAddress(row.script, state), time = payWindow(sdk, state, row);
      part.append(el('div', { class: 'market-pay', id: `swap-sale-${index}` }, el('p', { class: 'eyebrow', text: open.length === 1 ? 'The buyer pays' : `Payment ${index + 1} of ${open.length}` }),
        el('p', { class: 'market-amount', text: `${btcText(row.sats)} BTC` }, el('small', { text: `${grouped(row.sats)} satoshis${item.part ? ', still to come' : ''}${dollars(row.sats) ? ` · about ${dollars(row.sats)}` : ''}` })),
        el('p', { class: 'eyebrow', text: 'To your address' }), addressNode(address),
        p(time.halted ? 'The chain has stopped following Bitcoin: a payment cannot be proven now.' : time.over ? 'The buyer\'s time to pay is over: the sale ends and your seconds come back, with the deposit.' : `The buyer has until Bitcoin block ${time.payBy}: ${time.blocksLeft} block${time.blocksLeft === '1' ? '' : 's'} left, ${blocksDuration(time.blocksLeft, r.blockMicros)}.`, 'field-note')));
    }
    part.append(p(SELL_WORDS.final, 'field-note'));
    return part;
  }

  // ---------------------------------------------------------------- around the card: the chart, the settings, the swaps
  async function chartPart() {
    const holder = el('div', { class: 'swap-chart', id: 'swap-chart', hidden: !swap.chart });
    const toggle = el('button', { type: 'button', class: 'quiet', id: 'swap-chart-toggle', text: swap.chart ? 'Hide the price chart' : 'Price chart', attrs: { 'aria-expanded': String(swap.chart), 'aria-controls': 'swap-chart' },
      on: { click: () => { swap.chart = !swap.chart; go('swap').catch(() => {}); } } });
    if (swap.chart) {
      try {
        const listed = await c.api.candles('hour', 48), closes = listed.items.slice().reverse().map(candle => BigInt(candle.close));
        if (closes.length < 2) holder.append(p('Too few trades are recorded yet to draw a line.', 'subtle'));
        else {
          const W = 320, H = 96, high = closes.reduce((a, b) => (b > a ? b : a)), low = closes.reduce((a, b) => (b < a ? b : a)), span = high - low || 1n;
          const points = closes.map((value, index) => `${Math.round((index * W) / (closes.length - 1))},${(4 + Number(((high - value) * BigInt(H - 8)) / span)).toString()}`).join(' ');
          holder.append(p(`${priceText(closes[closes.length - 1].toString())} sats a second, last recorded`, 'swap-chart-last'),
            svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'swap-line', role: 'img', 'aria-label': `Recorded prices of the last ${closes.length} hours with trades, from ${priceText(low.toString())} to ${priceText(high.toString())} satoshis a second.` }, svg('polyline', { points, class: 'swap-polyline' })),
            p(`Highest ${priceText(high.toString())}, lowest ${priceText(low.toString())}, in the last ${closes.length} hours with trades. A record of trades, not a quote.`, 'field-note'));
        }
      } catch { holder.append(p('The recorded prices could not be read right now.', 'subtle')); }
    }
    return el('div', { class: 'swap-extra' }, toggle, holder);
  }
  function settingsPart() {
    const radios = FEWER_CHOICES.map(([value, text]) => el('label', { class: 'market-check', htmlFor: `swap-fewer-${value}` },
      el('input', { type: 'radio', name: 'swap-fewer', id: `swap-fewer-${value}`, value, checked: swap.tolerance === value, on: { change: () => { swap.tolerance = value; update(); } } }), el('span', { text })));
    const most = el('select', { id: 'swap-most', on: { change: event => { swap.most = Number(event.target.value); update(); } } }, ...[1, 2, 3, 4].map(count => el('option', { value: String(count), text: count === 1 ? 'One' : String(count), selected: swap.most === count })));
    return el('details', { class: 'market-terms', id: 'swap-settings' }, el('summary', { text: 'Swap settings and more ways to trade' }),
      el('fieldset', { class: 'kinds' }, el('legend', { text: 'Fewer Bitcoin payments' }), ...radios),
      el('label', { htmlFor: 'swap-most', text: 'Most Bitcoin payments in one swap' }), most, p('Each payment is one step in your Bitcoin wallet and one Bitcoin fee.', 'field-note'),
      el('h3', { text: 'More ways to trade' }),
      el('div', { class: 'button-row' }, button('Buy from one offer, with every term', () => go('buy'), 'secondary', 'swap-open-buy'), button('Sell at your own price', () => go('sell'), 'secondary', 'swap-open-sell'),
        ...(c.trade ? [button('For traders', () => go('trade'), 'secondary', 'swap-open-trade')] : [])));
  }
  function recentPart() {
    const kept = readSwaps(c.storage.getItem(swapsKey(net(), name()))).slice(0, 3);
    if (!kept.length) return null;
    return el('section', { class: 'swap-recent', id: 'swap-recent' }, el('h3', { text: 'Your recent swaps' }),
      ...kept.map(item => el('div', { class: 'row' }, el('div', {}, el('strong', { text: `${item.side === 'buy' ? 'Buy' : 'Sell'} ${seconds(item.amountMicros)} s` }), el('small', { text: `${btcText(item.sats)} BTC · ${formatDate(new Date(item.at))}` })),
        el('button', { type: 'button', class: 'secondary', text: 'Open', on: { click: () => { go('swapped', { swap: item.id }).catch(() => {}); } } }))));
  }

  /// From market-ui.mjs while the card is on the page and the wallet is idle, as it reads the account again (at most
  /// every twenty seconds): the list is read again and the card priced again in place. It is not drawn anew, so what a
  /// person types stays as it is; an amount nobody served a minute ago is quoted once someone does.
  async function refresh() {
    if (!ui) return;
    await loadLists(true);
    update();
  }

  return { view, track: () => track(kit.viewParams()), refresh };
}
