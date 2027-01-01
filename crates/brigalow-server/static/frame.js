// What every page does: the filters above a list, and locking a page that nobody is using.
(() => {
  // On a phone the groups above a list are a row that scrolls. This brings the chosen one into view.
  for (const row of document.querySelectorAll(".filters")) {
    const chosen = row.querySelector("[aria-current]");
    if (!chosen || row.scrollWidth <= row.clientWidth) continue;
    row.scrollLeft = chosen.offsetLeft - (row.clientWidth - chosen.offsetWidth) / 2;
  }
  // Browsers leave a link where it is when a few pixels of it show. Somebody using a keyboard has to see all of it.
  addEventListener("focusin", ({ target }) => {
    if (target.closest?.(".filters")) target.scrollIntoView({ block: "nearest", inline: "nearest" });
  });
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
    // reaches it. An alert is only read out when its words arrive, so they're put in then. It's a popover so that it's above
    // a box that asks for a reason.
    const warning = document.querySelector("[data-lock-warning]");
    const words = document.querySelector("[data-lock-words]");
    const aloud = document.querySelector("[data-lock-aloud]");
    let before;
    const warn = (soon) => {
      if (soon === !!warning.firstChild) return;
      if (soon) {
        aloud.textContent = "";
        before = document.activeElement;
        warning.showPopover();
        warning.append(words.content.cloneNode(true));
        return;
      }
      const inside = warning.contains(document.activeElement);
      warning.replaceChildren();
      warning.hidePopover();
      aloud.textContent = away ? "" : "This page will stay open.";
      // Back to where they were, without moving the page.
      if (inside) (before?.isConnected && before !== document.body ? before : document.querySelector("main")).focus({ preventScroll: true });
    };
    // Somebody used this site in another tab, and the server counts that too.
    const tabs = new BroadcastChannel(app.dataset.active);
    tabs.addEventListener("message", ({ data }) => {
      if (away || data <= used || data > Date.now()) return;
      used = data;
      told = Math.max(told, data);
      warn(false);
    });
    const tell = () => {
      told = Date.now();
      tabs.postMessage(used);
      return ask({});
    };
    const using = (event) => {
      const now = Date.now();
      away ||= now - used >= limit;
      used = now;
      if (away || !warning.firstChild) return;
      // The button takes the warning away when it's let go, or there'd be nothing left to press.
      if (event.type !== "click" && warning.contains(event.target)) return;
      warn(false);
      // The server hears at once. If it has already ended the session, they shouldn't go on typing.
      tell().then((answer) => answer.status === 401 && hide(), () => {});
    };
    // Not scrolling by itself: a page that refreshes can scroll without anybody there.
    for (const kind of ["pointerdown", "pointermove", "click", "keydown", "wheel", "touchmove"]) {
      addEventListener(kind, using, { passive: true, capture: true });
    }
    setInterval(() => {
      const now = Date.now();
      away ||= now - used >= limit;
      // Only until it locks. If the server then says that it's still in use, there's nothing to warn about.
      warn(!away && now - used >= limit - Math.min(120000, limit / 2));
      if (away) {
        // Without an answer, nobody knows, so it hides.
        ask({ "HX-Request": "true" }).then((answer) => {
          if (answer.status === 401) hide();
          else away = Date.now() - used >= limit;
        }, hide);
      } else if (used > told && now - told >= 30000) {
        // Once the hour is over, what somebody is typing stays on the screen until they leave it.
        tell().catch(() => {});
      }
    }, 10000);
  }
})();
