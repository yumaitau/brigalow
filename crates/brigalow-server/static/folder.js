// Sends a folder's files one at a time, so a big folder never needs one huge upload. If this doesn't run, the
// form says so and points to the ordinary upload page.
(() => {
  const form = document.querySelector("form[data-folder]");
  const part = (name) => form.querySelector(name);
  const input = part("input[webkitdirectory]");
  const [button, says, aloud, box, bar, open] = ["button", "[data-says]", "[data-aloud]", "[data-progress]", "progress", "[data-open]"].map(part);
  const csrf = form.elements.csrf.value;
  const [endings, noted] = [form.dataset.endings, form.dataset.noted].map((list) => new Set(list.split(",")));
  const most = Number(form.dataset.max);
  const biggest = 20 * 1024 * 1024;
  // Other people's code, with thousands of files nobody here wrote.
  const skipped = new Set(["node_modules", ".git"]);
  const wait = (seconds) => new Promise((done) => setTimeout(done, seconds * 1000));
  const count = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
  const tidy = (name) => name.replace(/\s+/g, " ").trim();
  let busy = false;

  // Screen readers hear only what's worth interrupting for. Everyone else sees every step.
  function say(text, loud = true) {
    says.textContent = text;
    if (loud) aloud.textContent = text;
  }
  // Everything Brigalow can sign, everything its report should mention, and how many others there were.
  function sort() {
    const found = { files: [], others: 0, name: "" };
    for (const file of input.files) {
      const [top, ...rest] = file.webkitRelativePath.split("/");
      found.name = top;
      const ending = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "";
      const send = endings.has(ending);
      // Office leaves files starting like this behind while one is open.
      if ((send || noted.has(ending)) && !file.name.startsWith("~$") && !rest.some((name) => skipped.has(name))) {
        found.files.push({ file, send, path: rest.join("/") });
      } else {
        found.others += 1;
      }
    }
    found.files.sort((a, b) => (a.path < b.path ? -1 : 1));
    return found;
  }
  function choose() {
    const { files, others, name } = sort();
    const send = files.filter((f) => f.send).length;
    const wanted = form.dataset.carryOn;
    button.disabled = true;
    delete box.dataset.tone;
    part("[data-chosen]").textContent = name || "No folder chosen";
    if (!input.files.length) {
      say("");
    } else if (wanted && wanted !== "Folder" && tidy(name) !== wanted) {
      say(`You chose ${name}, but this page is for ${wanted}. Choose ${wanted}, or send this one as a new folder.`);
    } else if (!send) {
      say(`There’s nothing in ${name} that Brigalow can sign.`);
    } else if (files.length > most) {
      say(`${name} has ${count(files.length, "file", "files")} to check or list, and the most is ${most.toLocaleString()}. Choose one of the folders inside it instead.`);
    } else {
      const extra = files.length - send;
      const more = extra ? ` ${count(extra, "other", "others")} can’t be signed here, so the report will only list ${extra === 1 ? "it" : "them"}.` : "";
      const rest = others ? ` ${count(others, "file", "files")} of other kinds won’t be sent, checked or listed.` : "";
      say(`${name}: ${count(send, "file", "files")} to check.${more}${rest}`);
      button.disabled = false;
    }
  }
  class Stop extends Error {}
  // Signing in again gives the browser another session, so this page can't send anything more.
  class SignedOut extends Stop {}
  const sofar = () => `Sent ${bar.value.toLocaleString()} of ${bar.max.toLocaleString()} files.`;
  // Asks again while Brigalow is busy or the network is down. Anything else stops, with a reason to show.
  async function ask(url, options) {
    for (let failed = 0, paused = false; ; ) {
      let answer;
      try {
        answer = await fetch(url, { redirect: "error", ...options });
      } catch {
        answer = { status: 0 };
      }
      // So that the page doesn't lock, or say that it's about to, while it sends.
      if (answer.ok || answer.status === 413 || answer.status === 429) dispatchEvent(new Event("brigalow:sent"));
      if (answer.ok) return answer.json();
      if (answer.status === 413) return { result: "too big" };
      if (answer.status === 429) {
        say(`${sofar()} Brigalow is checking earlier ones before it takes more. Keep this page open.`, !paused);
        paused = true;
        await wait(10);
      } else if (answer.status === 401 || answer.status === 403) {
        throw new SignedOut();
      } else if ((answer.status === 0 || answer.status >= 500) && failed < 6) {
        failed += 1;
        await wait(5 * failed);
      } else {
        throw new Stop("Brigalow stopped answering.");
      }
    }
  }
  const post = (url, fields) => ask(url, { method: "POST", body: new URLSearchParams({ csrf, ...fields }) });
  async function hash(content) {
    const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", content));
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  async function sendOne(folder, { file, send, path }, done) {
    const body = (name, ...value) => {
      const data = new FormData();
      data.append("csrf", csrf);
      data.append("path", path);
      if (name) data.append(name, ...value);
      return { method: "POST", body: data };
    };
    const url = `${folder}/files`;
    if (!send) return ask(url, body());
    if (file.size > biggest) return ask(url, body("skipped", "big"));
    let content;
    try {
      content = await file.arrayBuffer();
    } catch {
      return ask(url, body("skipped", "unreadable"));
    }
    if (done[path] && done[path] === (await hash(content))) return { result: "same" };
    const answer = await ask(url, body("file", new Blob([content]), file.name));
    // Something between here and Brigalow has a lower limit.
    return answer.result === "too big" ? ask(url, body("skipped", "big")) : answer;
  }
  async function sendAll() {
    const { files, name } = sort();
    bar.max = files.length;
    bar.value = 0;
    let folder = form.dataset.folder;
    let done = {};
    if (form.dataset.carryOn) {
      done = await ask(`${folder}/sent`);
      await post(folder, { files: files.length });
    } else {
      const { project, reference } = Object.fromEntries(new FormData(form));
      const made = await post(folder, { project, reference, name, files: files.length });
      folder += `/${made.id}`;
      // If it stops, or some need fixing, choosing the folder again here carries on with this one.
      form.dataset.folder = folder;
      form.dataset.carryOn = tidy(name);
      button.textContent = "Send what’s new";
      history.replaceState(null, "", folder);
    }
    open.href = folder;
    bar.hidden = false;
    const tally = { sent: 0, same: 0 };
    const kept = [];
    let tenth = 0;
    for (const file of files) {
      const next = Math.floor((bar.value / bar.max) * 10);
      say(`${sofar()} Keep this page open.`, next > tenth || bar.value === 0);
      tenth = next;
      const { result, message } = await sendOne(folder, file, done);
      if (result === "full") throw new Stop("This folder is full. Send the rest as another folder.");
      if (result === "kept") kept.push(`${file.path}: ${message}`);
      else if (result in tally) tally[result] += 1;
      bar.value += 1;
    }
    await post(folder, {});
    busy = false;
    if (!kept.length) {
      location.assign(Object.keys(done).length ? `${folder}?sent=${tally.sent}&same=${tally.same}` : folder);
      return;
    }
    open.hidden = false;
    const more = kept.length > 5 ? ` And ${count(kept.length - 5, "other", "others")}.` : "";
    say(`${count(tally.sent, "file", "files")} sent. ${count(kept.length, "file wasn’t", "files weren’t")} replaced. ${kept.slice(0, 5).join(" ")}${more}`);
  }
  input.addEventListener("change", choose);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    open.hidden = true;
    delete box.dataset.tone;
    button.disabled = input.disabled = true;
    // The button that had it can't keep it.
    box.focus();
    try {
      await sendAll();
    } catch (error) {
      const started = form.dataset.carryOn;
      box.dataset.tone = "bad";
      if (error instanceof SignedOut) {
        const rest = started ? `${sofar()} Nothing you sent is lost. Sign in again, then choose the same folder. It carries on where it stopped.` : "Nothing was sent. Sign in again, then choose the folder again.";
        say(`You’ve been signed out, or your access has changed. ${rest}`);
        // Back to this folder, or to the page for starting one.
        open.href = form.dataset.folder;
        open.textContent = started ? "Sign in and carry on" : "Sign in";
        open.hidden = false;
        busy = false;
        return;
      }
      const why = error instanceof Stop ? error.message : "Something went wrong.";
      const lost = started ? ` ${sofar()} Nothing you sent is lost. Choose the folder again to send the rest.` : "";
      say(`${why}${lost}`);
      open.hidden = !open.href;
    }
    busy = false;
    input.disabled = false;
  });
  window.addEventListener("beforeunload", (event) => {
    if (busy) event.preventDefault();
  });
  // A browser can remember the folder from before a refresh.
  choose();
})();
