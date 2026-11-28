// The pictures of the main page that play: the wallet on a phone, the Swap, a website that signs you in, the owner's
// controls, the calendar of the dates, a file that proves itself and the watch. Each is drawn by the stylesheet, step by step; this script only says which step a picture
// is at, by two attributes on it: data-step (the step) and data-done (every step reached, "0 1 2"). It writes no
// markup and no style, loads nothing and asks nothing.
// A picture plays only while it is in view, the page is shown, and the reader has neither asked the system for less
// movement nor pressed the button that stops the pictures. The page is written at each picture's last step, so
// without this script every picture shows its finished state.
// The functions above the line `if (typeof document ...)` run under Node too (client-v4/site-page.test.mjs).

/// How long each step of a picture is shown, in milliseconds: the list written on it ("1500,900"), each value held
/// between 300 ms and 10 s; a step the list does not name, or names wrongly, takes `fallback`.
export function beatsOf(text, steps, fallback = 1500) {
  const given = typeof text === 'string' ? text.split(',').map(part => Number(part.trim())) : [];
  return Array.from({ length: steps }, (_, i) => (Number.isFinite(given[i]) && given[i] > 0 ? Math.min(10000, Math.max(300, Math.round(given[i]))) : fallback));
}
/// The steps reached at `step`: "0 1 2" for 2.
export const reached = step => Array.from({ length: step + 1 }, (_, i) => i).join(' ');
/// What a picture says of itself: how many steps (2 to 12), the step it rests at, and its beats. Null when the
/// attributes are not a picture's.
export function sceneOf({ steps, rest, beats } = {}) {
  const count = Number(steps), still = Number(rest);
  if (!Number.isInteger(count) || count < 2 || count > 12 || !Number.isInteger(still) || still < 0 || still >= count) return null;
  return { steps: count, rest: still, beats: beatsOf(beats, count) };
}
/// One picture, played. `show(step)` draws a step; `later` and `cancel` are the timers. play() starts at the first
/// step when the picture was at rest, and goes on from where it stood when it was only held; hold() stops it where
/// it is; settle() stops it at its resting step.
export function createPlayer(scene, { show, later = setTimeout, cancel = clearTimeout }) {
  let step = scene.rest, timer = null, playing = false, held = false;
  const draw = n => { step = n; show(n); };
  const wait = () => { timer = later(() => { timer = null; draw((step + 1) % scene.steps); wait(); }, scene.beats[step]); };
  const stop = () => { playing = false; if (timer !== null) cancel(timer); timer = null; };
  return {
    play() { if (playing) return; playing = true; if (!held) draw(0); held = false; wait(); },
    hold() { if (!playing) return; stop(); held = true; },
    settle() { stop(); held = false; draw(scene.rest); },
    get step() { return step; }, get playing() { return playing; },
  };
}

if (typeof document !== 'undefined' && typeof IntersectionObserver === 'function' && typeof matchMedia === 'function') {
  const root = document.documentElement, less = matchMedia('(prefers-reduced-motion: reduce)');
  const button = document.getElementById('motion-toggle'), words = document.getElementById('motion-toggle-words');
  let stopped = false;
  const pictures = [...document.querySelectorAll('[data-scene]')].map(element => {
    const scene = sceneOf(element.dataset);
    if (!scene) return null;
    const player = createPlayer(scene, { show: step => { element.dataset.step = String(step); element.dataset.done = reached(step); } });
    return { element, player, inView: false };
  }).filter(Boolean);
  const may = () => !less.matches && !stopped && !document.hidden;
  const update = () => {
    for (const picture of pictures) {
      if (less.matches) picture.player.settle();
      else if (may() && picture.inView) picture.player.play();
      else picture.player.hold();
    }
    root.classList.toggle('motion-paused', stopped || less.matches);
    if (button) { button.hidden = less.matches || pictures.length === 0; button.setAttribute('aria-pressed', String(stopped)); words.textContent = stopped ? 'Play the pictures' : 'Pause the pictures'; }
  };
  const watcher = new IntersectionObserver(entries => {
    for (const entry of entries) { const picture = pictures.find(p => p.element === entry.target); if (picture) picture.inView = entry.isIntersecting; }
    update();
  }, { threshold: 0.35 });
  for (const picture of pictures) watcher.observe(picture.element);
  if (button) button.addEventListener('click', () => { stopped = !stopped; update(); });
  document.addEventListener('visibilitychange', update);
  less.addEventListener('change', update);

  // A part of the page rises once, as it enters the window: the stylesheet plays that when this script marks the
  // part as seen, a little before its top edge comes in. A part that waits below is never hidden, and a reader who
  // asked for less movement gets none.
  if (!less.matches) {
    const seen = new IntersectionObserver(entries => {
      for (const entry of entries) if (entry.isIntersecting) { entry.target.classList.add('seen'); seen.unobserve(entry.target); }
    }, { threshold: 0, rootMargin: '0px 0px 6% 0px' });
    root.classList.add('motion-ready');
    for (const part of document.querySelectorAll('.reveal')) seen.observe(part);
  }
  update();
}
