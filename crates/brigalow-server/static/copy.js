// Buttons that copy what's in another part of the page. Without this, people can still select it themselves.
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
    setTimeout(() => (button.textContent = label), 4000);
  });
}
