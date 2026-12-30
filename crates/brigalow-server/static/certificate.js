// Reads the certificate files someone was sent into the box, so they don't have to open them and copy the text. Files made on
// Windows are often not text at all. A file with a private key in it never leaves this page: Brigalow doesn't need one.
(() => {
  const files = document.getElementById("chain-files");
  const box = document.getElementById("chain_pem");
  const said = document.getElementById("chain-said");
  if (!files || !box || !said) return;
  files.closest("[data-files]").hidden = false;
  files.addEventListener("change", async () => {
    const parts = [];
    const secret = (name) => {
      files.value = "";
      said.textContent = `${name} has a private key in it, so it wasn\u2019t used. Brigalow makes its own key and never needs yours. Choose only the certificate, which usually ends in .cer, .crt or .p7b.`;
    };
    for (const file of files.files) {
      if (/\.(pfx|p12|key)$/i.test(file.name)) return secret(file.name);
      if (file.size > 1000000) {
        files.value = "";
        said.textContent = `${file.name} is too big to be a certificate.`;
        return;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      // A .pfx file can have any name. It starts with a sequence and version 3, which no certificate does.
      const start = bytes[1] < 0x80 ? 2 : 2 + (bytes[1] & 0x7f);
      const pfx = bytes[0] === 0x30 && bytes[start] === 2 && bytes[start + 1] === 1 && bytes[start + 2] === 3;
      if (pfx || text.includes("PRIVATE KEY-----")) return secret(file.name);
      if (text.includes("-----BEGIN ")) {
        parts.push(text.trim());
      } else {
        let raw = "";
        for (const b of bytes) raw += String.fromCharCode(b);
        const lines = btoa(raw).match(/.{1,64}/g) ?? [];
        parts.push(["-----BEGIN CERTIFICATE-----", ...lines, "-----END CERTIFICATE-----"].join("\n"));
      }
    }
    if (!parts.length) return;
    box.value = parts.join("\n");
    said.textContent = parts.length === 1 ? "1 file read. Now load it." : `${parts.length} files read. Now load them.`;
  });
})();
