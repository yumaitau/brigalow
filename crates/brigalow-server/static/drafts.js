// Keeps a reason someone is typing, in this tab only. A session can end while they read a long script, and signing in
// again would lose it. It's forgotten once the page no longer asks for one, and when the tab closes.
(() => {
  const start = `draft:${location.pathname}#`;
  const boxes = [...document.querySelectorAll('textarea[name="reason"][id]')];
  try {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith(start) && !boxes.some((box) => start + box.id === key)) sessionStorage.removeItem(key);
    }
    for (const box of boxes) {
      box.value ||= sessionStorage.getItem(start + box.id) ?? '';
      box.addEventListener('input', () => sessionStorage.setItem(start + box.id, box.value));
    }
  } catch {
    // Some browsers don't let pages keep anything. Then it works as it did before.
  }
})();
