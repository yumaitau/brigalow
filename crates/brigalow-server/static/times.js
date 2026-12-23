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
