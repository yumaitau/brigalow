// Shows times in the reader's own time zone. If this doesn't run, they stay in UTC.
(() => {
  const format = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  function localise() {
    for (const time of document.querySelectorAll("time[datetime]:not([data-localised])")) {
      const date = new Date(time.dateTime);
      if (Number.isNaN(date.getTime())) continue;
      const text = format.format(date);
      time.dataset.localised = "1";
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
        const target = form.elements[`${day.name}_at`];
        if (!target) continue;
        if (!day.value) {
          target.value = "";
          continue;
        }
        const at = new Date(`${day.value}T00:00`);
        if (Number.isNaN(at.getTime())) {
          target.value = "";
          continue;
        }
        if ("end" in day.dataset) at.setDate(at.getDate() + 1);
        target.value = String(Math.floor(at.getTime() / 1000));
      }
    });
  }
})();
