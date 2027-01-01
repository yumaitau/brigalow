// On a phone the groups above a list are a row that scrolls. This brings the chosen one into view.
for (const row of document.querySelectorAll(".filters")) {
  const chosen = row.querySelector("[aria-current]");
  if (!chosen || row.scrollWidth <= row.clientWidth) continue;
  row.scrollLeft = chosen.offsetLeft - (row.clientWidth - chosen.offsetWidth) / 2;
}
// The filters close with Escape, or when someone goes on with something else. Their button still opens and closes them
// without this.
const open = () => document.querySelectorAll(".filter[open]");
addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  for (const filter of open()) {
    if (filter.contains(document.activeElement)) filter.querySelector("summary").focus();
    filter.open = false;
  }
});
// A click, not the press before it: on a phone, closing moves the page up, and the finger would land on another file.
addEventListener("click", (event) => {
  for (const filter of open()) if (!filter.contains(event.target)) filter.open = false;
});
// A page that nobody is using locks. The server decides, and this hides what's on the screen. Reading sends nothing by
// itself, so this says every half minute whether somebody has used the page since. Another tab may be in use, so it asks.
const app = document.querySelector("[data-lock]");
if (app) {
  const limit = app.dataset.lock * 1000;
  let used = Date.now();
  let told = used;
  // Somebody was away for too long, even if they're back now. The computer may have been asleep.
  let away = false;
  const ask = (headers) => fetch(app.dataset.active, { headers });
  const hide = () => location.replace(location.pathname + location.search);
  // Two minutes before, it says so. Somebody who listens to a page with a screen reader may not have pressed a key that
  // reaches it. An alert is only read out when its words arrive, so they're put in then.
  const warning = document.querySelector("[data-lock-warning]");
  const words = document.querySelector("[data-lock-words]");
  const warn = (soon) => {
    if (soon === !!warning.firstChild) return;
    warning.replaceChildren(...(soon ? [words.content.cloneNode(true)] : []));
  };
  const using = () => {
    const now = Date.now();
    away ||= now - used >= limit;
    used = now;
    if (!away) warn(false);
  };
  // Not scrolling by itself: a page that refreshes can scroll without anybody there.
  for (const kind of ["pointerdown", "pointermove", "click", "keydown", "wheel", "touchmove"]) {
    addEventListener(kind, using, { passive: true, capture: true });
  }
  setInterval(() => {
    const now = Date.now();
    away ||= now - used >= limit;
    warn(now - used >= limit - Math.min(120000, limit / 2));
    if (away) {
      // Without an answer, nobody knows, so it hides.
      ask({ "HX-Request": "true" }).then((answer) => {
        if (answer.status === 401) hide();
        else away = Date.now() - used >= limit;
      }, hide);
    } else if (used > told && now - told >= 30000) {
      told = now;
      // Once the hour is over, what somebody is typing stays on the screen until they leave it.
      ask({}).catch(() => {});
    }
  }, 10000);
}
