// A page that waits for a reviewer shows the decision by itself. It asks a small question, and only gets the page again when
// the answer has changed. None of this counts as using the page. If this doesn't run, refreshing does the same.
(() => {
  const box = document.querySelector("[data-news]");
  const aloud = document.querySelector("[data-news-aloud]");
  const waiting = () => document.querySelector("[data-ask]");
  const heading = () => document.querySelector("[data-news-heading]")?.textContent ?? "";
  // Often at first, and then less, because people leave pages open. The times differ a little, so that pages that were
  // opened together don't all ask together.
  const [sooner, later, longest] = [30000, 120000, 300000];
  let wait = sooner;
  let asked = Date.now();
  let timer;
  let asking = false;
  let over = false;
  // When they chose to see it, whatever they were doing.
  let chosen = 0;

  const home = box.parentElement;
  const words = (which) => document.querySelector(`[data-news-${which}]`).content.cloneNode(true);
  const close = () => {
    const inside = box.contains(document.activeElement);
    box.replaceChildren();
    box.hidePopover();
    home.prepend(box);
    if (inside) document.querySelector("main").focus({ preventScroll: true });
  };
  // In the corner, so that nothing moves. The warning before a page locks uses the same one, and goes first.
  const show = (which) => {
    if (box.firstChild || document.querySelector("[data-lock-warning]:popover-open")) return false;
    // A browser closes an open box when somebody presses outside it, and this has to be inside for that.
    document.querySelector(".dialog:popover-open")?.prepend(box);
    box.showPopover();
    box.append(words(which));
    return true;
  };
  addEventListener("toggle", ({ target }) => {
    // The box that this was in has closed, and this with it.
    if (!target.matches?.(".dialog") || !target.contains(box)) return;
    const full = [...box.childNodes];
    box.replaceChildren();
    box.hidePopover();
    home.prepend(box);
    if (!full.length) return;
    box.showPopover();
    box.append(...full);
  }, true);

  // Somebody who's typing, or about to decide. Changing the page then would take it away from them.
  const typed = (field) => !["hidden", "file"].includes(field.type) && field.value !== field.defaultValue;
  const busy = (page) => page.querySelector(".dialog:popover-open") || [...page.querySelectorAll("textarea, input")].some(typed);
  const deciding = (page) => page.matches("[data-ask]") && page.querySelector(".decide");

  const plan = () => {
    clearTimeout(timer);
    if (!over) timer = setTimeout(look, wait * (0.8 + Math.random() * 0.4));
  };
  async function look() {
    const page = waiting();
    // Nobody sees a tab that's hidden. It asks as soon as somebody does.
    if (!page || document.hidden || box.firstChild || asking) return plan();
    asking = true;
    asked = Date.now();
    wait = Math.min(wait * 1.5, later);
    try {
      const answer = await fetch(page.dataset.ask, { headers: { "HX-Request": "true" }, redirect: "error" });
      if (answer.ok) {
        const now = await answer.text();
        if (page.isConnected && now !== page.dataset.now) page.dispatchEvent(new CustomEvent("news"));
      } else if (answer.status >= 500 || answer.status === 429) {
        throw answer.status;
      } else {
        over = show(answer.status === 401 ? "signed-out" : "stopped");
      }
    } catch {
      wait = Math.min(wait * 2, longest);
    }
    asking = false;
    plan();
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !waiting() || Date.now() - asked < 10000) return;
    wait = sooner;
    look();
  });

  let was;
  let told = heading();
  document.addEventListener("htmx:before:swap", (event) => {
    const page = event.target;
    if (Date.now() - chosen > 60000 && (busy(page) || deciding(page))) {
      event.preventDefault();
      if (page.matches("[data-ask]")) show("words");
      return;
    }
    chosen = 0;
    was = document.activeElement;
  });
  document.addEventListener("htmx:after:swap", () => {
    wait = sooner;
    plan();
    // What they were on has gone.
    if (was && was !== document.body && !was.isConnected) document.querySelector("main").focus({ preventScroll: true });
    // Not while it's counting files, or somebody would hear a number every ten seconds.
    const now = heading();
    if (now === told || document.querySelector('[hx-trigger^="every"]')) return;
    told = now;
    if (aloud) aloud.textContent = now;
  });
  box.addEventListener("mousedown", (event) => event.preventDefault());
  box.addEventListener("click", ({ target }) => {
    if (!target.closest("button")) return;
    close();
    chosen = Date.now();
    waiting()?.dispatchEvent(new CustomEvent("news"));
  });
  plan();
})();
