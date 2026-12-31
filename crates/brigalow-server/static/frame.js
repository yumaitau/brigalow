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
