// On a phone the menu and the groups above a list are rows that scroll. This brings the chosen one into view.
for (const row of document.querySelectorAll(".nav, .filters")) {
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
addEventListener("pointerdown", (event) => {
  for (const filter of open()) if (!filter.contains(event.target)) filter.open = false;
});
