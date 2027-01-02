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
  const lists = () => document.querySelectorAll(".filter[open]");
  addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    for (const filter of lists()) {
      if (filter.contains(document.activeElement)) filter.querySelector("summary").focus();
      filter.open = false;
    }
  });
  // A click, not the press before it: on a phone, closing moves the page up, and the finger would land on another file.
  // composedPath keeps what the click started inside even if another listener (such as clearing the lock or news notice)
  // removed the target from the page before the event reached window.
  addEventListener("click", (event) => {
    const path = event.composedPath();
    if (path.some((node) => node.matches?.(".lock-warning"))) return;
    for (const filter of lists()) if (!path.includes(filter)) filter.open = false;
  });
  // A page that nobody is using locks. The server decides, and this hides what's on the screen. Reading sends nothing by
  // itself, so this says every half minute whether somebody has used the page since. Another tab may be in use, so it asks.
  const app = document.querySelector("[data-lock]");
  if (!app) return;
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
  const home = warning.parentElement;
  const aloud = document.querySelector("[data-lock-aloud]");
  const words = (which) => document.querySelector(`[data-lock-${which}]`).content.cloneNode(true);
  // "soon" while it warns. "kept" once somebody is back, until they've had time to see that.
  let shows = "";
  let before;
  let leaving;
  const warn = () => {
    aloud.textContent = "";
    before = document.activeElement;
    // A browser closes an open box when somebody presses outside it, and this has to be inside for that.
    (document.querySelector(".dialog:popover-open") ?? home).prepend(warning);
    warning.showPopover();
    warning.append(words("words"));
    shows = "soon";
  };
  const clear = () => {
    clearTimeout(leaving);
    shows = "";
    const inside = warning.contains(document.activeElement);
    warning.replaceChildren();
    warning.hidePopover();
    home.prepend(warning);
    // Back to where they were, without moving the page.
    if (inside) (before?.checkVisibility() && before !== document.body ? before : document.querySelector("main")).focus({ preventScroll: true });
  };
  // Never while somebody may be about to press it, or they'd press what's under it.
  const leave = () => {
    if (warning.matches(":hover") || warning.contains(document.activeElement)) leaving = setTimeout(leave, 1000);
    else clear();
  };
  const stay = (pressed) => {
    if (!shows) return;
    if (pressed) {
      clear();
      aloud.textContent = "This page will stay open.";
    } else if (shows === "soon") {
      shows = "kept";
      const old = warning.querySelector("p");
      const { width, height } = old.getBoundingClientRect();
      old.replaceWith(words("kept"));
      // The button stays where it is, because somebody may be on the way to it.
      Object.assign(warning.querySelector("p").style, { minWidth: `${width}px`, minHeight: `${height}px` });
      leaving = setTimeout(leave, 5000);
    }
  };
  // Somebody used this site in another tab, and the server counts that too.
  const tabs = new BroadcastChannel(app.dataset.active);
  tabs.addEventListener("message", ({ data }) => {
    if (away || data <= used || data > Date.now()) return;
    used = data;
    told = Math.max(told, data);
    stay(false);
  });
  let telling = false;
  let pressed = false;
  // When the server last didn't answer.
  let failed = 0;
  const tell = async () => {
    if (telling) return;
    const warned = shows === "soon";
    telling = true;
    told = Date.now();
    tabs.postMessage(used);
    try {
      const { ok, status } = await ask({});
      if (ok) stay(pressed);
      // If it has already ended the session, they shouldn't go on typing. Without a warning, what somebody is typing stays
      // on the screen until they leave it.
      else if (status === 401 && warned) hide();
      else failed = Date.now();
    } catch {
      failed = Date.now();
    }
    telling = pressed = false;
  };
  const using = (event) => {
    const now = Date.now();
    away ||= now - used >= limit;
    used = now;
    // The server hears at once. The warning only says that the page stays open once the server has said so.
    if (!away && shows === "soon" && (event.type === "click" || now - failed >= 5000)) tell();
  };
  // Not scrolling by itself: a page that refreshes can scroll without anybody there.
  for (const kind of ["pointerdown", "pointermove", "click", "keydown", "wheel", "touchmove"]) {
    addEventListener(kind, using, { passive: true, capture: true });
  }
  warning.addEventListener("click", ({ target }) => {
    if (!target.closest("button")) return;
    if (telling) pressed = true;
    else if (shows === "kept") stay(true);
  });
  // Pressing it doesn't take somebody out of what they're typing.
  warning.addEventListener("mousedown", (event) => event.preventDefault());
  // If a box opens or closes now, somebody is using the page, and the warning would be on the wrong side of it.
  addEventListener("toggle", ({ target }) => shows && target.matches?.(".dialog") && clear(), true);
  // The server counts every file of a folder that it's sent. So this page is in use, and so are the others.
  addEventListener("brigalow:sent", () => {
    if (away) return;
    used = told = Date.now();
    tabs.postMessage(used);
    stay(false);
  });
  setInterval(() => {
    const now = Date.now();
    away ||= now - used >= limit;
    if (away) {
      // Only until it locks. If the server then says that it's still in use, there's nothing to warn about.
      if (shows) clear();
      // Without an answer, nobody knows, so it hides.
      ask({ "HX-Request": "true" }).then((answer) => {
        if (answer.status === 401) hide();
        else away = Date.now() - used >= limit;
      }, hide);
    } else if (now - used >= limit - Math.min(120000, limit / 2)) {
      if (shows === "kept") clear();
      if (!shows) warn();
    } else if (used > told && now - told >= 30000) {
      tell();
    } else if (shows === "soon" && now - used < 30000) {
      // Somebody is back, and the server didn't answer. Not for long, because asking counts as use.
      tell();
    }
  }, 10000);
})();
