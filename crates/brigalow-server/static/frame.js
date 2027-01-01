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
// A page that nobody is using locks. The server decides, and this hides what's on the screen. While somebody is reading, it
// tells the server now and then, because reading sends nothing by itself. Another tab may still be in use, so it asks first.
const app = document.querySelector("[data-lock]");
if (app) {
  const limit = app.dataset.lock * 1000;
  let used = Date.now();
  let told = used;
  const ask = (headers) => fetch(app.dataset.active, { headers });
  const hide = () => location.replace(location.pathname + location.search);
  const using = () => {
    used = Date.now();
    if (used - told < limit / 5) return;
    told = used;
    ask({}).then((answer) => answer.status === 401 && hide(), () => {});
  };
  for (const kind of ["pointerdown", "pointermove", "keydown", "wheel", "scroll", "touchmove"]) {
    addEventListener(kind, using, { passive: true, capture: true });
  }
  setInterval(() => {
    if (Date.now() - used < limit) return;
    ask({ "HX-Request": "true" }).then((answer) => answer.status === 401 && hide(), hide);
  }, 10000);
}
