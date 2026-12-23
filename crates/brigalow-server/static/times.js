// Shows times in the reader's own time zone. If this doesn't run, they stay in UTC.
const format = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
function localise() {
  for (const time of document.querySelectorAll("time[datetime]")) {
    const text = format.format(new Date(time.dateTime));
    if (time.textContent !== text) {
      time.title = time.textContent;
      time.textContent = text;
    }
  }
}
localise();
// Pages that update themselves bring in new times.
new MutationObserver(localise).observe(document.body, { childList: true, subtree: true });
// A chosen date means the whole day here, not in UTC.
for (const form of document.querySelectorAll("form[data-dates]")) {
  form.addEventListener("submit", () => {
    for (const day of form.querySelectorAll("input[type=date]")) {
      const at = new Date(`${day.value}T00:00`);
      if ("end" in day.dataset) at.setDate(at.getDate() + 1);
      form.elements[`${day.name}_at`].value = day.value ? at.getTime() / 1000 : "";
    }
  });
}
