// Buttons that copy what's in another part of the page. Without this, people can still select it themselves.
// A screen reader doesn't notice that a button's words changed, so the same words go into a part it reads out.
(() => {
  const aloud = document.createElement("p");
  aloud.className = "unseen";
  aloud.setAttribute("role", "status");
  document.querySelector("main")?.append(aloud);
  for (const button of document.querySelectorAll("button[data-copy]")) {
    const from = document.getElementById(button.dataset.copy);
    if (!from || !navigator.clipboard) continue;
    const label = button.textContent;
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(from.textContent);
        button.textContent = "Copied";
      } catch {
        button.textContent = "Select it and press Ctrl+C";
        const folded = from.closest("details");
        if (folded) folded.open = true;
        getSelection().selectAllChildren(from);
      }
      aloud.textContent = button.textContent;
      setTimeout(() => {
        button.textContent = label;
        aloud.textContent = "";
      }, 4000);
    });
  }
})();
