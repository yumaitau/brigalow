// Keeps the reason someone is typing for a rejection, in this tab only. A session can end while they read a long script,
// and signing in again would lose it. It's forgotten once the file has been decided, when they sign out, when someone
// else signs in, and when the tab closes.
(() => {
  const who = document.querySelector('.topbar-person')?.textContent ?? '';
  const key = `draft:${location.pathname}`;
  const box = document.querySelector('textarea#reason');
  try {
    const forget = (which) => Object.keys(sessionStorage).filter(which).forEach((k) => sessionStorage.removeItem(k));
    document.querySelector('form[action$="/logout"]')?.addEventListener('submit', () => forget((k) => k.startsWith('draft:')));
    if (sessionStorage.getItem('draft:who') !== who) forget((k) => k.startsWith('draft:'));
    if (!box) return forget((k) => k === key);
    box.value ||= sessionStorage.getItem(key) ?? '';
    box.addEventListener('input', () => {
      sessionStorage.setItem('draft:who', who);
      sessionStorage.setItem(key, box.value);
    });
  } catch {
    // Some browsers don't let pages keep anything. Then it works as it did before.
  }
})();
