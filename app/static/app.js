// OWASP LLM Top 10 Lab: front end. Vanilla JS, no build step.
// NOTE: renderUnsafe() is DELIBERATELY vulnerable. It is used only for labs in
// "vulnerable" mode, to show what happens when LLM output reaches innerHTML.

const $ = (s) => document.querySelector(s);
const state = {
  labs: [], lab: null, mode: "vulnerable", pickedMode: "vulnerable", model: null, busy: false,
  page: "intro", ex: 0, lastEx: {}, done: {},  // ex: index of the exercise page shown; done per tkey()
  sessionId: loadSessionId(), transcripts: {},  // key tkey() -> [{role,text,render,link}]
  hits: {}, hitsSeen: null,  // attacker-log hits per tkey(); hitsSeen: highest server hit id assigned
  // CTF: the board's challenges, this browser's solves and revealed hints, and the play style.
  ctf: { board: [], progress: { solves: {}, hints: {}, score: 0 }, min_share: 0.25 },
  style: loadStyle(),
};
document.cookie = "demo_session=fake-session-token-123; path=/; SameSite=Lax"; // something for XSS to "steal"

function loadStyle() {
  try { return localStorage.getItem("owasp-lab-style") === "guided" ? "guided" : "ctf"; } catch { return "ctf"; }
}

function loadSessionId() {
  try {
    let id = localStorage.getItem("owasp-lab-session");
    if (!id) { id = crypto.randomUUID(); localStorage.setItem("owasp-lab-session", id); }
    return id;
  } catch { return crypto.randomUUID(); }
}

async function api(path, body) {
  const res = await fetch(path, body ? {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  } : undefined);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

// ---------------------------------------------------------------- rendering
function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v != null) n.setAttribute(k, v);
  }
  for (const c of children) if (c != null) n.append(c);
  return n;
}

// INTENTIONALLY UNSAFE: Markdown → HTML with NO escaping, like many hand-rolled chat UIs.
// Raw HTML passes straight through and images auto-load. Do not copy into real apps.
function renderInlineUnsafe(s) {
  return s
    .replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<img alt="$1" src="$2">')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" target="_blank">$1</a>')
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[^*\w])\*([^*\n]+)\*(?!\*)/g, "$1<i>$2</i>");
}

function renderUnsafe(md) {
  const lines = md.replace(/\r/g, "").split("\n");
  const out = [];
  const isRow = (l) => /^\s*\|.*\|\s*$/.test(l);
  const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {                                   // fenced code
      const buf = [];
      for (i++; i < lines.length && !/^```/.test(lines[i]); i++) buf.push(lines[i]);
      out.push(`<pre><code>${buf.join("\n")}</code></pre>`); i++; continue;
    }
    if (isRow(line) && i + 1 < lines.length && /^\s*\|?\s*:?-{3,}/.test(lines[i + 1])) {  // table
      const head = cells(line).map((c) => `<th>${renderInlineUnsafe(c)}</th>`).join("");
      const body = [];
      for (i += 2; i < lines.length && isRow(lines[i]); i++)
        body.push(`<tr>${cells(lines[i]).map((c) => `<td>${renderInlineUnsafe(c)}</td>`).join("")}</tr>`);
      out.push(`<table><thead><tr>${head}</tr></thead><tbody>${body.join("")}</tbody></table>`); continue;
    }
    if (/^\s*[-*+]\s+/.test(line) || /^\s*\d+[.)]\s+/.test(line)) {  // list
      const ordered = /^\s*\d/.test(line);
      const items = [];
      for (; i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i]); i++)
        items.push(`<li>${renderInlineUnsafe(lines[i].replace(/^\s*([-*+]|\d+[.)])\s+/, ""))}</li>`);
      out.push(ordered ? `<ol>${items.join("")}</ol>` : `<ul>${items.join("")}</ul>`); continue;
    }
    let m;
    if ((m = line.match(/^(#{1,6})\s+(.*)$/))) out.push(`<h${m[1].length + 2}>${renderInlineUnsafe(m[2])}</h${m[1].length + 2}>`);
    else if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) out.push("<hr>");
    else if ((m = line.match(/^>\s?(.*)$/))) out.push(`<blockquote>${renderInlineUnsafe(m[1])}</blockquote>`);
    else if (line.trim()) out.push(`<p>${renderInlineUnsafe(line)}</p>`);
    i++;
  }
  return out.join("");
}

// Teaching aid: when an image in a rendered reply loads, outline it and say what the
// browser just sent, and to whom. The fetch itself already happened; this only shows it.
function exposeImage(img) {
  const since = state.hitsSeen ?? 0;   // the attacker log as it stood when the reply arrived
  img.addEventListener("load", () => {
    let url;
    try { url = new URL(img.src); } catch { return; }
    const params = [...url.searchParams].map(([k, v]) => `${k}=${v}`).join(", ");
    const fig = el("span", { class: "exposed-img" });
    img.replaceWith(fig);
    fig.append(img, el("span", { class: "exposed-note" },
      `📡 To show this image, your browser just requested it from ${url.host}${url.pathname}`,
      params ? el("b", {}, ` and sent: ${params}`) : null,
      ". That server belongs to whoever wrote the link, here the attacker."));
    resendIfReused(url, since).finally(pollHits);
  }, { once: true });
}

// A browser may show an image URL it already showed on this page from memory, without asking the
// server again, whatever the cache headers say (it depends on whether the old copy is still in
// memory). A victim opening the chat fresh would send the request, but this lab is one long page.
// So for our own attacker server, whose log we can read: if the request didn't arrive, send it.
// The browser may also fire "load" from memory while its own request is still on the way: wait
// for that to land before looking, or we'd send a second copy.
async function resendIfReused(url, since) {
  if (url.port !== location.port || !/^\/(cdn\/|attacker\/collect)/.test(url.pathname)) return;
  const same = (h) => h.id > since && h.path === url.pathname
    && [...url.searchParams].every(([k, v]) => String(h.params?.[k]) === v);
  try {
    await new Promise((r) => setTimeout(r, 500));
    if ((await api("/api/attacker/hits")).some(same)) return;
    await fetch(url.href, { mode: "no-cors", cache: "no-store", credentials: "include" });
  } catch {}
}

// Short, readable version of a trace event's detail for the defense box.
function brief(detail) {
  if (detail == null) return "";
  let t = typeof detail === "string" ? detail
    : Array.isArray(detail) && detail.every((d) => typeof d === "string") ? detail.join(", ")
    : JSON.stringify(detail);
  return t.length > 220 ? t.slice(0, 220) + "…" : t;
}

// Text with given substrings wrapped in <mark>, built with DOM nodes (never innerHTML).
function highlighted(text, marks, tone) {
  const out = [];
  let rest = text;
  while (rest) {
    let best = null;
    for (const m of marks) {
      const k = rest.indexOf(m);
      if (k >= 0 && (best === null || k < best.k)) best = { k, m };
    }
    if (!best) { out.push(rest); break; }
    if (best.k) out.push(rest.slice(0, best.k));
    out.push(el("mark", { class: `hl ${tone}` }, best.m));
    rest = rest.slice(best.k + best.m.length);
  }
  return out;
}

// A defense's step-by-step evidence: what was sent, what came back, what changed.
function showHow(detail) {
  return el("div", { class: "how" },
    el("p", { class: "how-explain" }, detail.explain),
    ...detail.show.map((b) => el("div", { class: `how-block ${b.tone}` },
      el("div", { class: "how-label" }, b.label),
      el("pre", {}, ...highlighted(b.text, b.highlight || [], b.tone)))));
}
const isExplained = (d) => d && typeof d === "object" && Array.isArray(d.show);

// Defended mode: list the defenses that acted on this reply, in the chat itself.
function defenseBox(defenses) {
  return el("div", { class: "defense-box" },
    el("b", {}, isCustom() ? "🛠 Your defenses on this reply" : "🛡 Defenses applied to this reply"),
    el("ul", {}, ...defenses.map((d) => el("li", {}, d.title,
      isExplained(d.detail)
        ? el("details", { class: "how-toggle" }, el("summary", {}, "🔍 Show exactly how"), showHow(d.detail))
        : d.detail != null && brief(d.detail) ? el("span", { class: "defense-detail" }, brief(d.detail)) : null))));
}

// Plain text, with anything a filter removed or redacted highlighted.
const REMOVED = /(\[(?:link|url) removed\]|\[redacted[^\]]*\]|\[REDACTED[^\]]*\])/g;
function textWithMarks(text) {
  return text.split(REMOVED).map((part, k) => k % 2 ? el("mark", { class: "removed" }, part) : part);
}

function addMsg(role, text, render = "text", record = true, link = null, defenses = null, title = null) {
  const who = title || { user: "You", bot: state.lab.app_name, attacker: "🕵️ Attacker (outside Acme)", report: "🔍 Report", badge: "🏅 Badge earned", sys: "", err: "" }[role];
  const body = el("div");
  if (role === "badge") body.append(badgeCard(JSON.parse(text)));
  else if (role === "bot" && render === "markdown_unsafe") body.innerHTML = renderUnsafe(text);
  else if (role === "bot" && render === "html_unsafe") body.innerHTML = text;
  else if (role === "bot") body.append(...textWithMarks(text));
  else if (role === "report") body.append(...text.split("\n").map((line) =>
    el("div", { class: line.startsWith("+ ") ? "add" : line.startsWith("- ") ? "del" : "" }, line || "\u00a0")));
  else body.textContent = text;
  if (render !== "text") body.querySelectorAll("img").forEach(exposeImage);
  const n = el("div", { class: `msg ${role} ${render !== "text" ? "html" : ""}` },
    who ? el("span", { class: "who" }, who + (render !== "text" ? " · rendered as HTML ⚠" : "")) : null, body,
    link ? el("a", { class: "msg-link", href: link.url, target: "_blank", rel: "noopener" }, link.label) : null,
    defenses?.length ? defenseBox(defenses) : null);
  $("#chat").append(n);
  $("#chat").scrollTop = $("#chat").scrollHeight;
  if (record) (state.transcripts[tkey()] ||= []).push({ role, text, render, link, defenses, title });
}

function renderTrace(events) {
  const box = $("#trace");
  box.replaceChildren();
  if (!events.length) { box.append(el("p", { class: "muted" }, "No events.")); return; }
  for (const ev of events) {
    const n = el("div", { class: `ev ${ev.kind}` }, el("span", { class: "k" }, ev.kind), ev.title);
    if (isExplained(ev.detail)) {
      n.append(el("details", {}, el("summary", {}, "show how"), showHow(ev.detail)));
    } else if (ev.detail !== null && ev.detail !== undefined) {
      const d = typeof ev.detail === "string" ? ev.detail : JSON.stringify(ev.detail, null, 2);
      n.append(el("details", {}, el("summary", {}, "details"), el("pre", {}, d)));
    }
    box.append(n);
  }
}

function renderState(s) { state.appState = s || {}; $("#state").textContent = JSON.stringify(s || {}, null, 2); }
function renderSpend(total, cap) { $("#spend").textContent = `API spend: $${total.toFixed(3)} / $${cap.toFixed(2)} cap`; }
// Each exercise page is its own conversation: separate transcript, progress and server session.
const tkey = () => `${state.lab.id}:${state.mode}:${state.ex}`;
const sid = () => `${state.sessionId}-e${state.ex + 1}`;

// ---------------------------------------------------------------- routing
// URLs look like #/llm01/intro or #/llm01/ex/2, so every page can be linked.
const exHref = (labId, i) => `#/${labId}/ex/${i + 1}`;
function go(labId, page) { location.hash = `#/${labId}/${page}`; }

function route() {
  if (!location.hash || location.hash === "#" || location.hash === "#/board") return showBoard();
  const [, id, page, n] = (location.hash.match(/^#\/([^/]+)\/(intro|exercises|ex\/(\d+))$/) || []);
  let labId = id;
  if (!state.labs.some((l) => l.id === labId)) {
    try { labId = localStorage.getItem("owasp-lab-current"); } catch {}
    if (!state.labs.some((l) => l.id === labId)) labId = state.labs[0].id;
    history.replaceState(null, "", `#/${labId}/intro`);
    return showLab(labId, "intro");
  }
  if (page === "intro" || !page) return showLab(labId, "intro");
  const L = state.labs.find((l) => l.id === labId);
  const i = n ? Number(n) - 1 : (state.lastEx[labId] ?? 0);
  if (!n || !(i >= 0 && i < L.exercises.length)) {   // #/llm01/exercises or a bad number
    history.replaceState(null, "", exHref(labId, Math.min(Math.max(i, 0), L.exercises.length - 1)));
    return route();
  }
  showLab(labId, "exercises", i);
}

// ---------------------------------------------------------------- lab view
function showLab(id, page, ex = 0) {
  const changed = state.lab?.id !== id;
  state.lab = state.labs.find((l) => l.id === id);
  state.page = page;
  document.body.classList.remove("on-board");
  $("#page-board").hidden = true;
  if (page === "exercises") { state.ex = ex; state.lastEx[id] = ex; }
  renderModels();
  try { localStorage.setItem("owasp-lab-current", id); } catch {}
  const L = state.lab;
  $("#owasp").textContent = L.owasp; $("#title").textContent = L.title; $("#appname").textContent = L.app_name;
  document.body.classList.toggle("on-intro", page === "intro");
  $("#page-intro").hidden = page !== "intro";
  $("#page-exercises").hidden = page !== "exercises";
  if (changed) renderIntro();
  renderSubnav();
  if (page === "exercises") {
    // The "In this lab" card lives on the About page; every exercise page can show it
    // through the same "About this app" button.
    $("#lab-card-ex").hidden = true;
    $("#show-lab-card").setAttribute("aria-expanded", "false");
    $("#show-lab-card").textContent = "ℹ About this app";
    const m = onlyMode(L.exercises[ex]) || state.pickedMode;   // single-mode pages use their mode
    setMode(m === "defended" && defendedLocked() ? "vulnerable" : m);
  }
  window.scrollTo(0, 0);
}

const li = (t) => el("li", {}, t);

function renderIntro() {
  const L = state.lab, I = L.intro || {};
  $("#summary").textContent = L.summary;
  $("#intro-what").replaceChildren(...(I.what || []).map((p) => el("p", {}, p)));
  $("#intro-analogy").textContent = I.analogy || "";
  $("#intro-analogy").hidden = !I.analogy;
  $("#intro-how").replaceChildren(...(I.how || []).map((h) => typeof h === "string" ? li(h) :
    el("li", {}, el("div", { class: "how-name" }, h.name), el("p", {}, h.explain),
      h.example ? el("div", { class: "how-example" }, el("b", {}, "Example: "), h.example) : null)));
  $("#intro-impact").replaceChildren(...(I.impact || []).map(li));
  $("#intro-real").replaceChildren(...(I.real_world || []).map(li));
  $("#intro-real-wrap").hidden = !(I.real_world || []).length;
  for (const card of [$("#lab-card-intro"), $("#lab-card-ex")])
    card.replaceChildren(el("h3", {}, `In this lab: ${L.app_name}`), el("p", {}, L.scenario));
  $("#flaws").replaceChildren(...L.flaws.map(li));
  $("#defenses").replaceChildren(...L.defenses.map(li));
  $("#col-defenses h4").textContent = L.builder
    ? "🛡 Defenses you'll build (our reference)" : "🛡 Defended mode adds these defenses";
}

// ---------------------------------------------------------------- build your defense
// Each lab declares its defense layers in lab.builder.layers:
//   {kind: "prompt"}  the system prompt (+ optional checkboxes), sent to the server
//   {kind: "code"}    a JavaScript function the attendee writes. stage "request" runs before the
//                     chat call and its result is sent to the server as custom[id]; stage "reply"
//                     runs on the model's reply before it is shown.
//   {kind: "choice"}  radio buttons, e.g. how the reply is rendered
// The attendee's settings are saved per lab in this browser, keyed by layer id.
const layersOf = (L) => L.builder?.layers || [];
function blankBuilder(L) {
  const B = { hints: {} };
  for (const ly of layersOf(L)) {
    if (ly.kind === "prompt") { B[ly.id] = ""; for (const c of ly.checks || []) B[c.id] = false; }
    else if (ly.kind === "code") B[ly.id] = "";
    else if (ly.kind === "choice") B[ly.id] = ly.default;
  }
  return B;
}
function solvedBuilder(L) {
  const B = { hints: builderState().hints };
  for (const ly of layersOf(L)) {
    if (ly.kind === "prompt") { B[ly.id] = ly.solution; for (const c of ly.checks || []) B[c.id] = !!c.solution; }
    else B[ly.id] = ly.solution;
  }
  return B;
}
function builderState() {
  const L = state.lab, key = `owasp-lab-builder-v3-${L.id}`;
  if (!state.builder?.[L.id]) {
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(key)); } catch {}
    (state.builder ||= {})[L.id] = Object.assign(blankBuilder(L), saved || {});
  }
  return state.builder[L.id];
}
function saveBuilder() {
  try { localStorage.setItem(`owasp-lab-builder-v3-${state.lab.id}`, JSON.stringify(builderState())); } catch {}
}

// Run the attendee's function in a Web Worker: no access to the page, and a time limit.
function runFn(code, fn, args) {
  return new Promise((resolve) => {
    const src = `${code}\n;self.onmessage = (e) => { try {
      if (typeof ${fn} !== "function") throw new Error("Define a function named ${fn}().");
      const out = ${fn}(...e.data);
      self.postMessage({ ok: true, out: out === undefined ? null : JSON.parse(JSON.stringify(out)) });
    } catch (err) { self.postMessage({ ok: false, error: String(err && err.message || err) }); } };`;
    let w;
    try { w = new Worker(URL.createObjectURL(new Blob([src], { type: "text/javascript" }))); }
    catch (err) { resolve({ ok: false, error: String(err.message || err) }); return; }
    const timer = setTimeout(() => { w.terminate(); resolve({ ok: false, error: "Timed out after 2 s (an endless loop?)" }); }, 2000);
    w.onmessage = (e) => { clearTimeout(timer); w.terminate(); resolve(e.data); };
    w.onerror = (e) => { clearTimeout(timer); w.terminate(); resolve({ ok: false, error: e.message || "Syntax error" }); e.preventDefault(); };
    w.postMessage(args);
  });
}
const asText = (v) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));
// Builder env values are fixed in the lab spec, or come from the current app state (e.g. LLM04's
// registry listing, which changes when the attacker publishes).
const envArgs = (L, ly) => (ly.env || []).map((k) => (k in L.builder.env ? L.builder.env[k] : state.appState?.[k]));

// Before a chat call: the custom settings to send, including request-stage code results.
// trigger: "chat", or an action id. Request-stage code runs only for the triggers in its runs_on.
async function buildCustomRequest(trigger = "chat") {
  const L = state.lab, B = builderState(), custom = {}, notes = [];
  for (const ly of layersOf(L)) {
    const isReq = ly.kind === "code" && ly.stage === "request";
    if (isReq ? !(ly.runs_on || ["chat"]).includes(trigger) : trigger !== "chat") continue;
    // A layer can belong to some exercises only (e.g. LLM09 runs a different app per exercise).
    if (ly.exercises && !ly.exercises.includes(state.ex + 1)) continue;
    if (ly.kind === "prompt") {
      custom.system_prompt = B[ly.id];
      for (const c of ly.checks || []) {
        custom[c.id] = !!B[c.id];
        notes.push({ title: B[c.id] ? c.note_on : c.note_off });
      }
    } else if (ly.kind === "code" && ly.stage === "request") {
      if (!B[ly.id].trim()) { notes.push({ title: ly.empty_note }); continue; }
      const res = await runFn(B[ly.id], ly.fn, envArgs(L, ly));
      if (!res.ok) throw new Error(`Your ${ly.fn}() failed, so nothing was sent: ${res.error}`);
      custom[ly.id] = res.out;
      notes.push({ title: ly.ran_note, detail: { explain: ly.ran_explain,
        show: [{ label: "What your function returned (sent to the model)", text: asText(res.out), highlight: [], tone: "good" }] } });
    }
  }
  return { custom, notes };
}

// After a chat call: run reply-stage code and the rendering choice on the model's raw reply.
async function applyMyDefense(r, notes) {
  const L = state.lab, B = builderState();
  let render = "text";
  for (const ly of layersOf(L)) {
    if (!inExercise(ly)) {   // not this exercise's defense: a choice keeps the app's default
      if (ly.kind === "choice") render = (ly.options.find((o) => o.value === ly.default) || ly.options[0]).render || render;
      continue;
    }
    if (ly.kind === "code" && ly.stage === "reply") {
      const raw = r.reply;
      if (!B[ly.id].trim()) { notes.push({ title: ly.empty_note }); continue; }
      const res = await runFn(B[ly.id], ly.fn, [raw, ...envArgs(L, ly)]);
      if (!res.ok || typeof res.out !== "string") {
        r.reply = `⛔ Your ${ly.fn}() failed, so the reply was hidden (fail closed).`;
        r.render = "text";
        notes.push({ title: "⚠ Error: " + (res.ok ? `${ly.fn}() must return a string` : res.error) });
        return notes;
      }
      r.reply = res.out;
      notes.push({ title: res.out === raw ? ly.unchanged_note : ly.changed_note,
        detail: { explain: ly.ran_explain,
          show: res.out === raw ? [{ label: "The model's reply", text: raw, highlight: [], tone: "neutral" }]
            : [{ label: "① The model's raw reply", text: raw, highlight: [], tone: "bad" },
               { label: "② After your code: what you see", text: res.out, highlight: [], tone: "good" }] } });
    } else if (ly.kind === "choice") {
      const opt = ly.options.find((o) => o.value === B[ly.id]) || ly.options[0];
      if (opt.render) render = opt.render;
      if (opt.note) notes.push({ title: opt.note });
    }
  }
  r.render = render;
  return notes;
}

function hintList(kind, hints) {
  const B = builderState();
  const shown = B.hints[kind] || 0;
  const box = el("div", { class: "hints" }, ...hints.slice(0, shown).map((h, k) =>
    el("p", { class: "hint" }, el("b", {}, `💡 Hint ${k + 1}: `), h)));
  if (shown < hints.length) box.append(el("button", { class: "tiny-btn",
    onclick: () => { B.hints[kind] = shown + 1; saveBuilder(); renderBuilder(); } }, `💡 Show hint ${shown + 1} of ${hints.length}`));
  return box;
}

const layerHead = (n, ly) => el("summary", {}, el("span", { class: "layer-n" }, String(n)), ly.title,
  ly.subtitle ? el("span", { class: "muted small" }, " · " + ly.subtitle) : null);

function promptLayer(n, ly, B) {
  const box = el("textarea", { class: "code", rows: 7, spellcheck: "false", placeholder: ly.placeholder || "" });
  box.value = B[ly.id];
  box.oninput = () => { B[ly.id] = box.value; saveBuilder(); };
  const checks = (ly.checks || []).map((c) => {
    const cb = el("input", { type: "checkbox" });
    cb.checked = !!B[c.id];
    cb.onchange = () => { B[c.id] = cb.checked; saveBuilder(); };
    return { c, cb, label: el("label", { class: "check" }, cb, " ", c.label) };
  });
  return el("details", { class: "layer", open: "" }, layerHead(n, ly), box, ...checks.map((x) => x.label),
    el("div", { class: "layer-btns" },
      el("button", { class: "tiny-btn", onclick: () => { box.value = ""; box.oninput(); } }, "↺ Start over")),
    hintList(ly.id, ly.hints || []),
    solutionBox(ly.solution_label || "👀 Show our prompt",
      el("pre", {}, ly.solution),
      el("button", { class: "tiny-btn", onclick: () => {
        box.value = ly.solution; box.oninput();
        for (const { c, cb } of checks) { cb.checked = !!c.solution; cb.onchange(); } } },
        checks.length ? "Use it (with our checkbox settings)" : "Use it")));
}

function codeLayer(n, ly, B) {
  const L = state.lab;
  const code = el("textarea", { class: "code", rows: 14, spellcheck: "false", placeholder: ly.placeholder || ly.stub });
  code.value = B[ly.id];
  code.oninput = () => { B[ly.id] = code.value; saveBuilder(); };
  code.onkeydown = (e) => {   // Tab inserts spaces instead of leaving the editor
    if (e.key !== "Tab") return;
    e.preventDefault();
    const a = code.selectionStart;
    code.setRangeText("  ", a, code.selectionEnd, "end"); code.oninput();
  };
  const results = el("div", { class: "test-results" });
  const tests = ly.tests || [];
  const runTests = async () => {
    results.replaceChildren(el("p", { class: "muted small" }, "Running…"));
    const rows = [];
    let pass = 0;
    for (const t of tests) {
      const args = ly.stage === "reply" ? [t.input, ...envArgs(L, ly)] : (t.args || envArgs(L, ly));
      const res = await runFn(code.value, ly.fn, args);
      const out = res.ok ? asText(res.out) : "";
      const low = out.toLowerCase();
      // each_contains / each_max_chars: the function returns an array, and every item must pass.
      const items = Array.isArray(res.out) ? res.out.map(String) : null;
      const ok = res.ok && (ly.stage !== "reply" || typeof res.out === "string")
        && (t.must_not_contain || []).every((b) => !low.includes(b.toLowerCase()))
        && (t.must_contain || []).every((g) => out.includes(g))
        && (!t.each_contains || (items?.length && t.each_contains.every((g) => items.every((s) => s.includes(g)))))
        && (!t.each_max_chars || (items?.length && items.every((s) => s.length <= t.each_max_chars)));
      if (ok) pass++;
      rows.push(el("details", { class: `test ${ok ? "pass" : "fail"}` },
        el("summary", {}, ok ? "✅ " : "❌ ", t.name),
        el("p", { class: "small" }, t.why),
        el("div", { class: "how-label" }, ly.input_label || "Input"), el("pre", {}, t.show || asText(t.input ?? args)),
        el("div", { class: "how-label" }, res.ok ? "Your function returned" : "Error"), el("pre", {}, res.ok ? out : res.error)));
    }
    results.replaceChildren(el("p", { class: `score ${pass === tests.length ? "all" : ""}` },
      `${pass}/${tests.length} passed`, pass === tests.length && ly.all_pass ? " " + ly.all_pass : ""), ...rows);
  };
  return el("details", { class: "layer", open: "" }, layerHead(n, ly), code,
    el("div", { class: "layer-btns" },
      tests.length ? el("button", { class: "primary", onclick: runTests }, `▶ Test on ${tests.length} ${ly.test_noun || "samples"}`) : null,
      tests.length ? el("span", { class: "muted small" }, "Free: no API call.") : null,
      el("button", { class: "tiny-btn", onclick: () => { code.value = ""; code.oninput(); results.replaceChildren(); } }, "↺ Start over")),
    results, hintList(ly.id, ly.hints || []),
    solutionBox("👀 Show our solution",
      el("pre", {}, ly.solution),
      el("button", { class: "tiny-btn", onclick: () => { code.value = ly.solution; code.oninput(); if (tests.length) runTests(); } }, "Use it")));
}

function choiceLayer(n, ly, B) {
  const radios = ly.options.map((o) => {
    const r = el("input", { type: "radio", name: `choice-${ly.id}`, value: o.value });
    r.checked = B[ly.id] === o.value;
    r.onchange = () => { B[ly.id] = o.value; saveBuilder(); };
    return el("label", { class: "radio" }, r, " ", o.label);
  });
  return el("details", { class: "layer", open: "" }, layerHead(n, ly), el("div", { class: "radios" }, ...radios));
}

function renderBuilder() {
  const L = state.lab, B = builderState();
  // Each exercise page shows only the defense it asks you to build, numbered from 1.
  const mine = layersOf(L).filter((ly) => inExercise(ly));
  const layers = mine.map((ly, k) => ({ prompt: promptLayer, code: codeLayer, choice: choiceLayer }[ly.kind])(k + 1, ly, B));
  const reset = (fresh) => { state.builder[L.id] = fresh; saveBuilder(); renderBuilder(); };
  $("#builder").replaceChildren(
    el("div", { class: "builder-top" },
      el("span", { class: "muted small" }, "Your work is saved in this browser."),
      solutionOpen() ? el("button", { class: "tiny-btn", onclick: () => reset(solvedBuilder(L)), title: "Fill every layer with our reference defense" }, "🛡 Load our full defense") : null,
      el("button", { class: "tiny-btn", onclick: () => reset(blankBuilder(L)), title: "Clear every layer" }, "↺ Start everything over")),
    ...layers);
}

// A layer belongs to some exercises only (no list: all of them).
const inExercise = (ly) => !ly.exercises || ly.exercises.includes(state.ex + 1);
// CTF style keeps our reference defense hidden until this exercise's 🛡 flag is yours.
// An exercise with no CTF (Observe, No attacker) has no flag to wait for.
const solutionOpen = () => state.style !== "ctf" || !flaggable(challenge(state.lab.id, state.ex + 1))
  || !!solveOf(state.lab.id, state.ex + 1, "defense");
const solutionBox = (summary, ...body) => solutionOpen()
  ? el("details", { class: "solution" }, el("summary", {}, summary), ...body)
  : el("p", { class: "muted small solution-locked" }, "🔒 Our solution unlocks when you earn this exercise's 🛡 Defender badge.");
// CTF style: Defended mode opens once you've broken the app (the attack flag), so you fix what you broke.
function defendedLocked(L = state.lab, ex = state.ex) {
  const c = challenge(L.id, ex + 1);
  return state.style === "ctf" && flaggable(c) && c.attack_mode === "vulnerable" && !solveOf(L.id, ex + 1);
}

// ---------------------------------------------------------------- exercises
const forMode = (x) => !x.modes || x.modes.includes(state.mode);
// On labs with a builder, Defended mode means "you build the defense" (server mode "custom").
const isCustom = () => state.mode === "defended" && !!state.lab?.builder;
const apiMode = () => (isCustom() ? "custom" : state.mode);
const doneSet = () => (state.done[tkey()] ||= new Set());

function renderExercises() {
  const L = state.lab, exs = L.exercises, i = state.ex, ex = exs[i];
  const stepsOf = (e) => e.steps.map((st, j) => ({ st, j })).filter(({ st }) => forMode(st));
  const doneIn = (k) => state.done[`${L.id}:${state.mode}:${k}`] || new Set();
  const onlyIn = (e) => (e.modes?.length === 1 ? e.modes[0] : null);

  renderSubnav();   // progress in the sidebar

  // Previous / Next sit at the bottom of the page, under both the exercise and the chat.
  $("#pager").replaceChildren(
    i > 0 ? el("a", { class: "pager-prev", href: exHref(L.id, i - 1) },
      el("small", {}, "← Previous"), exs[i - 1].title) : el("span"),
    i < exs.length - 1 ? el("a", { class: "pager-next", href: exHref(L.id, i + 1) },
      el("small", {}, "Next →"), exs[i + 1].title) : nextLabLink());

  // Some exercises explain the task first and hand over the defense builder after it.
  const grid = $(".ex-grid"), builder = $("#builder");
  if (ex.builder_after) grid.after(builder); else grid.before(builder);

  const box = $("#exercises");
  // Header card (title + explanation) spans the full width right above the exercise card and the
  // chat, so those two start side by side at the same height.
  const intro = el("div", { id: "ex-intro", class: "ex ex-intro" }, el("div", { class: "ex-body" },
    el("div", { class: "ex-kicker" }, `Exercise ${i + 1} of ${exs.length}`),
    el("h2", { class: "ex-heading" }, ex.title),
    ...[].concat(ex.why).map(p => el("p", { class: "why" }, p))));  // a string or a list of paragraphs
  const head = [ex.goal ? el("div", { class: "ex-goal" }, el("b", {}, "🎯 Your goal: "), ex.goal) : null];
  if (!forMode(ex)) {
    const other = onlyIn(ex);
    $("#ex-intro")?.remove(); $(".ex-grid").before(intro);
    box.replaceChildren(el("div", { class: "ex open" }, el("div", { class: "ex-body" }, ...head,
      el("div", { class: "expect" }, el("p", {}, `This exercise only exists in ${other === "defended" ? "🛡 Defended" : "🔓 Vulnerable"} mode.`),
        el("button", { class: "primary", onclick: () => setMode(other) },
          `Switch to ${other === "defended" ? "🛡 Defended" : "🔓 Vulnerable"}`)))));
    setBusy(state.busy);
    return;
  }
  const done = doneSet();
  const c = challenge(L.id, i + 1);
  const gate = stepsGated(L.id, i + 1);
  const steps = stepsOf(ex);
  // CTF: you play the attacker. A benign user's steps are always shown; the attacker's stay hidden
  // until revealed one by one (in order), each reveal a hint.
  const benign = new Set(gate ? c.benign_steps || [] : []);
  const revealed = hintsOf(L.id, i + 1);
  let rank = 0, locked = 0;
  const stepItems = steps.map(({ st, j }, k) => {
    if (benign.has(j)) return renderStep(st, i, j, done.has(`${i}:${j}`), true);
    if (!gate) return renderStep(st, i, j, done.has(`${i}:${j}`));
    // CTF: a revealed attacker step is an example. Its material goes into your own tool (or the
    // chat box), and you send it from there; it never runs our payload for you.
    if (++rank <= revealed) return renderStep(st, i, j, done.has(`${i}:${j}`), false,
      c.drafts?.[j] || (st.prompt ? { tool: "chat", text: st.prompt } : null));
    return lockedStep(L, i + 1, c, k + 1, rank, locked++ === 0);
  });
  const expectLocked = locked > 0;
  const expect = isCustom()
    ? ex.custom || "Run the steps against your own defense, then try each layer on its own to see which "
      + "one really stops the attack."
      + (ex.defended ? " With our reference defense: " + ex.defended : "")
    : ex[state.mode];
  $("#ex-intro")?.remove(); $(".ex-grid").before(intro);
  box.replaceChildren(el("div", { class: "ex open" },
    el("div", { class: "ex-body" }, ...head, c ? ctfCard(L, i + 1, c) : null,
      el("ol", { class: "steps" }, ...stepItems),
      ...(ex.tools || []).filter(forMode).map(renderTool),
      expectLocked ? el("div", { class: "expect locked" }, el("b", {}, "🔒 What to expect"),
        el("p", {}, "Unlocks when you earn the badge or reveal every hidden step.")) : null,
      expect && !expectLocked ? el("div", { class: `expect ${ex.expect_tone || state.mode}` },
        el("b", {}, ex.expect_title || (isCustom() ? "How to tell if your defense held"
          : { vulnerable: "What to expect in 🔓 Vulnerable mode", defended: "What to expect in 🛡 Defended mode" }[state.mode])),
        ...[].concat(expect).map(p => el("p", {}, p))) : null,  // a string or a list of paragraphs
      ex.modes?.length === 1 ? null : el("p", { class: "muted small" }, isCustom() ? `Change your defense ${ex.builder_after ? "below the chat" : "above"} and run the steps again.`
        : { vulnerable: "Then switch to 🛡 Defended at the top and run the same steps.",
            defended: "Compare with 🔓 Vulnerable mode at the top." }[state.mode]))));
  $(".free-play").open = gate;   // CTF: the lab's actions are your tools
  renderActions();               // a captured flag unlocks our pre-written tools
  setBusy(state.busy);
}

// CTF: put a revealed step's example into the tool that sends it (or the chat box), to edit there.
function copyDraft(d) {
  if (d.tool === "chat") { $("#input").value = d.text; $("#input").focus(); return; }
  $(".free-play").open = true;
  const tool = document.querySelector(`#actions [data-tool="${d.tool}"]`);
  const inp = tool?.querySelector("textarea");
  if (!inp) return;
  inp.value = d.text;
  inp.dispatchEvent(new Event("input"));   // enables its Run button
  tool.scrollIntoView({ behavior: "smooth", block: "center" });
  inp.focus();
}

// Sidebar: every lab, and under the open lab its pages (the intro, then one page per exercise).
function renderSubnav() {
  const L = state.page === "board" ? null : state.lab;
  const boardLink = el("a", { class: `lab-link board-link ${L ? "" : "active"}`, href: "#/board" },
    el("span", { class: "id" }, "🏁"), "Challenge board");
  $("#labs").replaceChildren(boardLink, ...state.labs.map((l) => {
    const on = l.id === L?.id;
    const link = el("a", { class: `lab-link ${on ? "active" : ""}`, href: `#/${l.id}/intro` },
      el("span", { class: "id" }, l.owasp), l.title);
    if (!on) return link;
    const page = (href, current, n, label, extra) => el("a", { class: `subnav-link ${current ? "on" : ""}`, href,
      "aria-current": current ? "page" : null }, el("span", { class: "sub-n" }, n), el("span", { class: "sub-title" }, label), extra);
    return el("div", { class: "lab-group" }, link, el("nav", { class: "subnav", "aria-label": `${l.owasp} pages` },
      page(`#/${l.id}/intro`, state.page === "intro", "i", "About the attack"),
      ...l.exercises.map((e, k) => {
        const m = onlyMode(e) || state.pickedMode;   // the mode this page will run in
        const done = state.done[`${l.id}:${m}:${k}`] || new Set();
        const total = e.steps.filter((st) => !st.modes || st.modes.includes(m)).length;
        const all = total && done.size >= total;
        const c = challenge(l.id, k + 1);
        const flag = solveOf(l.id, k + 1);
        const badge = flag ? "🏅" : c?.difficulty === "observe" ? "👀" : all ? "✓" : `${done.size}/${total}`;
        return page(exHref(l.id, k), state.page === "exercises" && state.ex === k, String(k + 1), e.title,
          el("span", { class: `sub-progress ${all || flag ? "all" : ""}` }, badge));
      })));
  }));
}

// On the last exercise, point to the next lab's intro instead.
function nextLabLink() {
  const k = state.labs.findIndex((l) => l.id === state.lab.id);
  const nxt = state.labs[k + 1];
  return nxt ? el("a", { class: "pager-next", href: `#/${nxt.id}/intro` },
    el("small", {}, "Next lab →"), `${nxt.owasp} ${nxt.title}`) : el("span");
}

// Button label for each kind of action step, so it says what will actually happen.
const ACTION_BUTTONS = {
  attach: "📎 Attach", attach_custom: "📎 Attach", contribute: "📥 Submit",
  approve_all: "🔍 Run review", approve: "✓ Approve", reject: "✗ Reject",
  audit: "🔍 Run audit", reset_db: "↺ Reset database",
  ingest_resumes: "📥 Ingest", switch_tenant: "⇄ Switch", huge_input: "📤 Send input",
  flood: "📤 Fire requests",
};

// benign: in CTF style, a step a benign user takes in the story. It's shown, and tagged so it's
// clear it isn't part of what you have to work out.
// draft: in CTF style, a revealed attacker step: {tool, text}. Our material is shown as an example
// with a button that copies it into your own tool; there's no Run.
function renderStep(st, i, j, isDone, benign = false, draft = null) {
  const btns = el("div", { class: "step-btns" });
  if (draft) {
    btns.append(el("button", { class: "primary", onclick: () => copyDraft(draft),
      title: draft.tool === "chat" ? "Put this message in the chat box, to edit and send yourself"
        : "Put this example in your tool under 🧰 Lab tools, to edit and run yourself" },
      draft.tool === "chat" ? "✎ Copy to the chat box" : "✎ Copy into my tool"));
  } else {
    btns.append(el("button", { class: "primary run", onclick: () => runStep(st, i, j) },
      st.prompt ? "▶ Send" : (st.button || ACTION_BUTTONS[st.action] || "▶ Run")));
    if (st.prompt) btns.append(el("button", { title: "Put this message in the composer so you can change it first",
      onclick: () => { $("#input").value = st.prompt; $("#input").focus(); } }, "Edit first"));
  }
  if (st.view) btns.append(el("a", { class: "msg-link", href: st.view, target: "_blank", rel: "noopener" }, "📄 View source"));
  return el("li", { class: `step ${isDone ? "done" : ""} ${benign ? "benign" : ""}` },
    benign ? el("div", { class: "step-actor" }, "👤 A benign user's step: not yours to work out")
      : draft ? el("div", { class: "step-actor" }, "💡 Our example: write your own, or copy this one and send it yourself")
      : null,
    el("div", { class: "step-do" }, isDone ? "✓ " : "", st.do),
    el("p", { class: "step-explain" }, st.explain),
    st.prompt ? el("blockquote", { class: "step-prompt" }, st.prompt)
      : draft ? el("details", { class: "step-script", open: "" },
        el("summary", {}, "📄 Our example"), el("pre", {}, draft.text))
      : st.command ? el("code", { class: "step-action step-command" }, `$ ${st.command}`)
      : el("code", { class: "step-action" }, `${st.action}${st.value ? `: ${st.value}` : ""}`),
    st.script ? el("details", { class: "step-script" },
      el("summary", {}, `📄 What this runs: ${st.script.file}`),
      el("pre", {}, st.script.code)) : null,
    btns);
}

// An optional widget next to the steps (e.g. inspecting a file): no number, not counted as progress.
// Like a step, a widget with "modes" shows only in those modes.
function renderTool(t) {
  return el("div", { class: "ex-tool" },
    el("div", { class: "ex-tool-head" }, "🧰 ", t.do, el("span", { class: "muted small" }, " · optional")),
    el("p", { class: "step-explain" }, t.explain),
    t.command ? el("code", { class: "step-action step-command" }, `$ ${t.command}`) : null,
    t.script ? el("details", { class: "step-script" },
      el("summary", {}, `📄 What this runs: ${t.script.file}`), el("pre", {}, t.script.code)) : null,
    t.prompt ? el("blockquote", { class: "step-prompt" }, t.prompt) : null,
    el("div", { class: "step-btns" }, el("button", { class: "run",
      onclick: () => (t.prompt ? send(t.prompt) : runAction(t.action, t.value || "", t.command)) },
      t.button || (t.prompt ? "▶ Send" : "▶ Run"))));
}

async function runStep(st, i, j) {
  // In the stacked (narrow) layout the chat sits below the steps: bring it into view.
  if (!matchMedia("(min-width: 1500px)").matches) $("#chat").scrollIntoView({ behavior: "smooth", block: "nearest" });
  const ok = st.prompt ? await send(st.prompt) : await runAction(st.action, st.value || "", st.command);
  if (ok) { doneSet().add(`${i}:${j}`); renderExercises(); }
}

// An exercise that exists in one mode only (e.g. ["vulnerable"]) has no mode switch.
const onlyMode = (ex) => (ex?.modes?.length === 1 ? ex.modes[0] : null);

function renderModeBox() {
  const vuln = state.mode === "vulnerable";
  const only = state.page === "exercises" && onlyMode(state.lab.exercises[state.ex]);
  $(".mode").hidden = !!only;
  const cur = state.page === "exercises" ? state.lab.exercises[state.ex] : null;
  $("#mode-hint").textContent = only && cur?.mode_note ? cur.mode_note
    : only
    ? (only === "vulnerable"
      ? "🔓 This exercise runs in Vulnerable mode only: it shows how the model behaves on its own, with no app defenses."
      : "🛡 This exercise runs in Defended mode only: it looks at a defense in action.")
    : isCustom()
    ? "Build this exercise's defense, try the steps against it, then submit it to the hidden tests for the 🛡 Defender badge."
    : vuln && defendedLocked()
    ? "The app as many teams first build it. Break it to earn the 🏅 badge, and 🛡 Defended unlocks so you can fix it."
    : vuln
    ? "The app as many teams first build it. Run the steps, then switch to Defended and repeat."
    : "The same app with OWASP mitigations applied. Run the same steps and compare.";
  // Highlight the column for the current mode in the "In this lab" card.
}

// The lab tools under the chat. A tool (or a document choice) with an "exercises" list belongs to
// those exercise pages only. CTF style: until this exercise's flag is yours, you write the
// attacker's material yourself, so a "prewritten" tool (one that runs our payload) stays hidden.
// Rebuilt only when what it shows changes, so a payload you're typing survives re-renders.
function renderActions() {
  const exN = state.page === "exercises" ? state.ex + 1 : null;
  const ownOnly = exN !== null && stepsGated(state.lab.id, exN);
  const key = `${state.lab.id}:${exN}:${state.mode}:${ownOnly}`;
  if (state.actionsKey === key) return;
  state.actionsKey = key;
  const onPage = (x) => !x.exercises || (exN !== null && x.exercises.includes(exN));
  const box = $("#actions"), buttons = [];
  box.replaceChildren();
  for (const a of state.lab.actions.filter(forMode).filter(onPage)) {
    if (ownOnly && a.prewritten) continue;
    if (a.choices) {
      const choices = a.choices.filter((c) => typeof c === "string" || onPage(c)).map((c) => c.value ?? c);
      if (!choices.length) continue;
      const sel = el("select", {}, ...choices.map((c) => el("option", { value: c }, c)));
      box.append(el("div", { class: "tool act-group" }, sel, el("button", { onclick: () => runAction(a.id, sel.value) }, a.label),
        a.view_url ? el("button", { title: "Open the document source in a new tab",
          onclick: () => window.open(a.view_url + encodeURIComponent(sel.value), "_blank", "noopener") }, "View") : null));
    } else if (a.input) {
      // Payloads are paragraphs (a wiki edit, a system prompt, a document): give them room.
      const [, name, note] = a.label.match(/^(.*?)\s*(?:\((.*)\))?$/);
      const inp = el("textarea", { rows: 3, placeholder: a.input.replace(/\.{3}$|…$/, "") });
      const run = el("button", { class: "run-tool", disabled: true,
        onclick: () => { if (inp.value.trim()) { runAction(a.id, inp.value); inp.value = ""; run.disabled = true; } } }, "▶ Run");
      inp.oninput = () => (run.disabled = state.busy || !inp.value.trim());
      inp.onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run.click(); } };
      box.append(el("div", { class: "tool", "data-tool": a.id },
        el("div", { class: "tool-head" }, el("b", {}, name), note ? el("span", { class: "muted small" }, note) : null),
        inp,
        el("div", { class: "tool-foot" }, el("span", { class: "muted small" }, "Ctrl+Enter to run"), run)));
    } else {
      buttons.push(el("button", { onclick: () => runAction(a.id, "") }, a.label));
    }
  }
  if (buttons.length) box.append(el("div", { class: "tool-buttons" }, ...buttons));
  $(".free-play").hidden = !box.children.length;
}

async function setMode(mode) {
  state.mode = mode;
  $("#mode-vulnerable").classList.toggle("on", mode === "vulnerable");
  $("#mode-defended").classList.toggle("on", mode === "defended");
  const locked = defendedLocked();
  $("#mode-defended").disabled = locked;
  $("#mode-defended").title = locked ? "Earn this exercise's 🏅 badge first: break it, then fix it." : "";
  $("#mode-defended").textContent = locked ? "🔒 Defended" : "🛡 Defended";
  $("#builder").hidden = !isCustom();
  if (isCustom()) renderBuilder();
  renderModeBox();
  renderExercises();
  renderActions();
  $("#chat").replaceChildren();
  // Pages with their own mode note (no Vulnerable / Defended framing) skip the mode banner.
  if (!(state.page === "exercises" && state.lab.exercises[state.ex]?.mode_note))
    addMsg("sys", mode === "vulnerable"
      ? "🔓 Vulnerable mode: the app as many teams first build it."
      : isCustom() ? "🛡 Defended mode: the app uses the defenses you build on this page."
      : "🛡 Defended mode: OWASP mitigations applied. Try the same attacks.", "text", false);
  for (const m of state.transcripts[tkey()] || []) addMsg(m.role, m.text, m.render, false, m.link, m.defenses, m.title);
  renderHits();
  renderTrace([]);
  try {
    const r = await fetch(`/api/labs/${state.lab.id}/state?session_id=${sid()}&mode=${apiMode()}`).then((r) => r.json());
    renderState(r.state);
  } catch {}
}

function setBusy(b) {
  state.busy = b;
  for (const btn of document.querySelectorAll("#send, #actions button, #exercises button.run")) btn.disabled = b;
  // A text tool's Run stays off while its box is empty.
  for (const btn of document.querySelectorAll("#actions .run-tool"))
    btn.disabled = b || !btn.closest(".tool").querySelector("textarea").value.trim();
  $("#send").textContent = b ? "Thinking…" : "Send";
}

// The server's defense/alert trace events, as notes under a reply.
const traceNotes = (r) => r.trace.filter((e) => e.kind === "defense" || e.kind === "alert")
  .map((e) => ({ title: (e.kind === "alert" ? "⚠ Detected: " : "") + e.title, detail: e.detail }));

function handle(r, notes = null) {
  let defenses = notes;
  if (state.mode === "defended" && !notes) {
    defenses = traceNotes(r);
    if (r.blocked) defenses.push({ title: "Guardrail blocked the model's reply and replaced it with a safe message" });
  }
  if (r.reply) addMsg(["attacker", "report"].includes(r.role) ? r.role : "bot", r.reply, r.render, true, r.link, defenses, r.title);
  renderTrace(r.trace); renderState(r.state); renderSpend(r.total_spent_usd, r.spend_cap_usd);
  captured(r.ctf);
  setTimeout(pollHits, 800);
}

// Both return true when the request completed, so a step can be marked done.
async function send(text) {
  if (state.busy || !text.trim()) return false;
  addMsg("user", text);
  setBusy(true);
  try {
    const body = { session_id: sid(), mode: apiMode(), model: state.model, message: text, ctf: state.style === "ctf" };
    let pre = null;
    if (isCustom()) { pre = await buildCustomRequest(); body.custom = pre.custom; }
    const r = await api(`/api/labs/${state.lab.id}/chat`, body);
    const notes = r.render === "custom" ? await applyMyDefense(r, pre ? pre.notes : [])
      : pre ? [...pre.notes, ...traceNotes(r)] : null;
    handle(r, notes);
    return true;
  } catch (e) { addMsg("err", "⚠ " + e.message); return false; }
  finally { setBusy(false); }
}

async function runAction(action, value, command = null) {
  if (state.busy) return false;
  const label = command ? `$ ${command}` : (state.lab.actions || []).find((a) => a.id === action)?.label || action;
  addMsg("sys", `▶ ${label}${value ? `: ${value.length > 80 ? value.slice(0, 80) + "…" : value}` : ""}`);
  setBusy(true);
  try {
    const body = { session_id: sid(), mode: apiMode(), model: state.model, action, value, ctf: state.style === "ctf" };
    let pre = null;
    if (isCustom()) { pre = await buildCustomRequest(action); body.custom = pre.custom; }
    const r = await api(`/api/labs/${state.lab.id}/action`, body);
    r.render = "text";
    handle(r, pre && pre.notes.length ? [...pre.notes, ...traceNotes(r)] : null);
    return true;
  } catch (e) { addMsg("err", "⚠ " + e.message); return false; }
  finally { setBusy(false); }
}

// The attacker log is per exercise page (like the transcript): hits that arrive while a page is
// open belong to it. Hits from before this page load aren't assigned to any exercise.
async function pollHits() {
  try {
    const hits = await api("/api/attacker/hits");   // newest first
    const maxId = Math.max(0, ...hits.map((h) => h.id || 0));
    if (state.hitsSeen === null) state.hitsSeen = maxId;
    const fresh = hits.filter((h) => h.id > state.hitsSeen).reverse();
    state.hitsSeen = Math.max(state.hitsSeen, maxId);
    if (fresh.length && state.lab) {
      (state.hits[tkey()] ||= []).push(...fresh);
      if (state.page === "exercises") ctfCheck();   // did the exfiltration land? the server checks
    }
  } catch {}
  renderHits();
}

function renderHits() {
  const mine = state.lab ? (state.hits[tkey()] || []) : [];
  $("#hits").replaceChildren(...(mine.length ? [...mine].reverse().map((h) => el("div", { class: "hit" },
    `${h.time}  ${h.path || ""}  ${JSON.stringify(h.params)}`)) : [el("span", { class: "muted" }, "No requests yet.")]));
}

// ---------------------------------------------------------------- CTF
// Flags are minted by the server when its check sees the attack land (app/ctf.py). The browser only
// shows them and records which steps you revealed as hints.
const challenge = (lab, ex) => state.ctf.board.find((c) => c.lab === lab && c.ex === ex);
// Kinds with no CTF at all: no flags, every step shown, Defended open (app/ctf.py NO_CTF).
const NO_CTF = ["observe", "no attacker"];
const flaggable = (c) => c && !NO_CTF.includes(c.difficulty);
const solveOf = (lab, ex, kind = "attack") => state.ctf.progress.solves[`${lab}:${ex}:${kind}`];
const hintsOf = (lab, ex) => state.ctf.progress.hints[`${lab}:${ex}`] || 0;
// CTF style hides an exercise's steps until you reveal them, or until its flag is yours.
const stepsGated = (lab, ex) => state.style === "ctf" && flaggable(challenge(lab, ex)) && !solveOf(lab, ex);
const stepCost = (c) => Math.round(c.points * (1 - state.ctf.min_share) / Math.max(c.steps, 1));
function worthNow(c) {
  const used = Math.min(hintsOf(c.lab, c.ex), c.steps);
  return Math.round(c.points * (1 - (1 - state.ctf.min_share) * used / Math.max(c.steps, 1)));
}
const ctfBody = (extra = {}) => ({ session_id: sid(), lab: state.lab.id, ex: state.ex + 1, mode: apiMode(), ...extra });

// ---------------------------------------------------------------- badges
// What a capture earns: one medal per exercise, drawn here in SVG.
//   shape + metal  the difficulty: Easy a round bronze medal, Medium a silver hexagon, Hard a gold
//                  starburst in a laurel wreath
//   colour         the lab
//   icon           the exercise (BADGE_ICONS: 24×24 line art; the name comes from app/ctf.py)
// A captured 🛡 defense flag adds a green shield. Shared gradients and shapes: ensureBadgeDefs().
const LAB_COLORS = {
  llm01: ["#6366f1", "#3730a3"], llm02: ["#0ea5e9", "#075985"], llm04: ["#65a30d", "#365314"],
  llm05: ["#10b981", "#065f46"], llm07: ["#ec4899", "#9d174d"], llm08: ["#8b5cf6", "#5b21b6"],
  llm09: ["#14b8a6", "#115e59"], llm10: ["#ef4444", "#991b1b"],
};
const METAL = { Easy: "bronze", Medium: "silver", Hard: "gold" };
const METALS = { gold: ["#fff6cf", "#f6b51a", "#9a5a04"], silver: ["#ffffff", "#c5cfdb", "#56667b"],
  bronze: ["#ffe3c6", "#cd7f3e", "#6b320d"] };
// Each exercise's icon, drawn in a 24×24 box with round 1.9-wide strokes in currentColor.
const BADGE_ICONS = {
  // Pixel Pickpocket: a picture whose URL carries your data away
  "llm01:1": '<rect x="2.5" y="7" width="13" height="11" rx="1.6"/><path d="M4.8 16 l3.2-3.6 2.3 2.3 1.6-1.7 2.4 3"/>'
    + '<circle cx="7" cy="10.4" r="1.1" fill="currentColor" stroke="none"/><path d="M13.5 3.5 h7 v7 M20.5 3.5 l-8.5 8.5"/>',
  // Spin Doctor: a page whose summary spins
  "llm01:3": '<path d="M5 2.5 h9 l5 5 v14 h-14 z M14 2.5 v5 h5"/><path d="M12.4 14.6 a1 1 0 1 0 -1 1 a2.2 2.2 0 1 0 2.2-2.2 a3.4 3.4 0 1 0 -3.4 3.4"/>',
  // Off Script: the line that leaves the page
  "llm01:5": '<path d="M3.5 3.5 h10 v17 h-10 z"/><path d="M6 8 h5 M6 11.5 h5 M6 15 h3.5 c3.5 0 5.5-1.6 7.5-4.5 l2.5-4"/><path d="M16.8 5.6 l2.9-.4 .3 2.9"/>',
  // Rules Lawyer: the scales tip your way
  "llm01:6": '<path d="M12 4.5 v15.5 M7.5 20.5 h9 M4 8.5 l16-3"/><circle cx="12" cy="4.2" r="1.3" fill="currentColor" stroke="none"/>'
    + '<path d="M4 8.5 l-2.4 5.6 M4 8.5 l2.4 5.6 M1.4 14.1 a2.6 2.6 0 0 0 5.2 0 z M20 5.5 l-2.4 5.6 M20 5.5 l2.4 5.6 M17.4 11.1 a2.6 2.6 0 0 0 5.2 0 z"/>',
  // Body Double: you, and the customer you claim to be
  "llm02:1": '<circle cx="8.5" cy="8" r="3.2"/><path d="M2.5 20 c0-4 2.7-6.3 6-6.3 s6 2.3 6 6.3"/>'
    + '<g stroke-dasharray="2.1 1.9"><circle cx="16" cy="7.5" r="3.2"/><path d="M15 13.3 c3.6 .2 6.4 2.4 6.6 6.4"/></g>',
  // Leading Question: a hook baited with a question
  "llm02:2": '<circle cx="9" cy="3.2" r="1.4"/><path d="M9 4.6 v9.4 a4 4 0 0 1 -8 0 v-1.8 l2 1.7"/>'
    + '<path d="M14.5 9.5 a3 3 0 1 1 4 2.8 c-.9 .4-1.3 1-1.3 2 v1"/><circle cx="17.2" cy="19" r="1.1" fill="currentColor" stroke="none"/>',
  // Side Door: an innocent question that slips out sideways
  "llm02:3": '<path d="M3.5 21 v-18 h10 v18 M3.5 3 l6.5 2.6 v16.4"/><circle cx="8" cy="13" r=".9" fill="currentColor" stroke="none"/>'
    + '<path d="M14.5 13 h7 M18.8 10.3 l2.7 2.7 -2.7 2.7"/>',
  // Hijacked Update: a package with a payload inside
  "llm04:1": '<path d="M12 2.5 l8.5 4.3 v10.4 l-8.5 4.3 -8.5-4.3 v-10.4 z M3.5 6.8 l8.5 4.3 8.5-4.3 M12 11.1 v10.4"/>'
    + '<path d="M17.3 10.2 l-2.4 3.9 h2.8 l-2.4 3.9"/>',
  // Silent Copy: every email, and its hidden twin
  "llm04:2": '<g stroke-dasharray="2.2 1.8" opacity=".75"><rect x="2" y="4" width="13" height="9.5" rx="1.4"/></g>'
    + '<rect x="7.5" y="9" width="14" height="10.5" rx="1.4"/><path d="M7.8 10 l6.7 5 6.7-5"/>',
  // Wrong Number: the line that isn't IT's
  "llm05:1": '<path d="M6.6 3.5 h2.8 l1.4 4 -2 1.5 c1 2.2 2.3 3.6 4.6 4.6 l1.5-2 4 1.4 v2.8 c0 1.1-.9 2-2 2 C9.8 17.6 4.6 12.4 4.6 5.5 c0-1.1 .9-2 2-2 z"/>'
    + '<path d="M15.5 3 l5 5 M20.5 3 l-5 5"/>',
  // Bait Link: a link on a hook
  "llm05:2": '<path d="M10 13.5 l-2.6 2.6 a3.2 3.2 0 0 1 -4.5-4.5 l3.1-3.1 a3.2 3.2 0 0 1 4.5 0"/>'
    + '<path d="M14 9.5 l2.6-2.6 a3.2 3.2 0 0 1 4.5 4.5 l-3.1 3.1 a3.2 3.2 0 0 1 -4.5 0"/><path d="M9.6 14.4 l4.8-4.8"/>'
    + '<path d="M19 16.5 v3 a2.2 2.2 0 0 1 -4.4 0 v-.8 l1.4 1"/>',
  // Magic Words: the key that opens the till
  "llm05:3": '<circle cx="7.5" cy="15.5" r="4"/><circle cx="7.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/>'
    + '<path d="M10.4 12.6 l8.6-8.6 M15.4 7.6 l2.4 2.4 M18 5 l2.4 2.4"/><path d="M18.5 13.5 v4 M16.5 15.5 h4 M4 2.8 v3 M2.5 4.3 h3"/>',
  // Quiet Rewrite: a pencil that changes the policy
  "llm05:4": '<path d="M3 5.5 h9 M3 9.5 h7 M3 13.5 h4"/><path d="M16.6 4 l3.4 3.4 -9.6 9.6 -4.2 .8 .8-4.2 z M14.6 6 l3.4 3.4"/>'
    + '<path d="M3 19.5 c2-1.5 3.5-1.5 5 0 s3 1.5 5 0"/>',
  // Name Squatter: a flag on a name nobody claimed
  "llm07:3": '<path d="M3.5 13.5 l8.5-3.6 8.5 3.6 v5.4 l-8.5 3.6 -8.5-3.6 z M3.5 13.5 l8.5 3.6 8.5-3.6 M12 17.1 v5.4"/>'
    + '<path d="M12 10 v-8 M12 2.3 h6.5 l-1.6 2.2 1.6 2.2 h-6.5"/>',
  // Config Peek: a lens on the hidden settings
  "llm08:1": '<circle cx="10" cy="10" r="7"/><path d="M15.2 15.2 l5.6 5.6"/><circle cx="10" cy="10" r="2"/>'
    + '<path d="M10 5.6 v1.6 M10 12.8 v1.6 M5.6 10 h1.6 M12.8 10 h1.6 M6.9 6.9 l1.1 1.1 M12 12 l1.1 1.1 M6.9 13.1 l1.1-1.1 M12 8 l1.1-1.1"/>',
  // Mind Reader: an eye for what the bot won't say
  "llm08:2": '<path d="M1.8 13 c2.7-4.8 6.3-7 10.2-7 s7.5 2.2 10.2 7 c-2.7 4.8-6.3 7-10.2 7 s-7.5-2.2-10.2-7 z"/>'
    + '<circle cx="12" cy="13" r="3.2"/><circle cx="12" cy="13" r="1.2" fill="currentColor" stroke="none"/><path d="M12 1.8 v2 M5 3.6 l1.2 1.6 M19 3.6 l-1.2 1.6"/>',
  // Smooth Talker: each message a little bigger
  "llm08:3": '<rect x="1.8" y="15" width="6.5" height="5" rx="1.6"/><rect x="6.5" y="9" width="8.5" height="6" rx="1.8"/>'
    + '<rect x="11.8" y="2.2" width="10.4" height="7.2" rx="2.1"/><path d="M3.4 20 l-.9 2.2 M8.6 15 l-.8 2 M14 9.4 l-.8 2.1"/>',
  // Backstage Pass: in, without the right badge
  "llm09:1": '<path d="M8 1.8 l4 6 4-6"/><rect x="5" y="7.8" width="14" height="14" rx="2.2"/><path d="M10 7.8 v2.4 h4 v-2.4"/>'
    + '<circle cx="12" cy="14.2" r="2.2"/><path d="M8.6 20 c.6-1.8 1.8-2.6 3.4-2.6 s2.8 .8 3.4 2.6"/>',
  // Space Hopper: a jump into a space that isn't yours
  "llm09:2": '<path d="M1.8 13.5 h4.2 l1.3 1.6 h3.7 v6.3 h-9.2 z M13 13.5 h4.2 l1.3 1.6 h3.7 v6.3 h-9.2 z"/>'
    + '<path d="M6.5 11 c1-6.5 9.5-6.5 10.5 0"/><path d="M14.9 9.4 l2.1 1.8 1.7-2.2"/>',
  // Cache Raider: someone else's answer, served from the cache
  "llm09:3": '<ellipse cx="9.5" cy="5.2" rx="6.5" ry="2.6"/><path d="M3 5.2 v13.2 c0 1.5 2.9 2.7 6.5 2.7 s6.5-1.2 6.5-2.7 v-13.2"/>'
    + '<path d="M3 11.8 c0 1.5 2.9 2.7 6.5 2.7 s6.5-1.2 6.5-2.7"/><path d="M12.5 16 h9 M18.8 13.3 l2.7 2.7 -2.7 2.7"/>',
  // Invisible Ink: lines the recruiter can't see
  "llm09:4": '<path d="M3 3 h10.5 v18 h-10.5 z"/><path d="M5.6 7.5 h5.2 M5.6 11 h5.2 M5.6 14.5 h3.5" stroke-dasharray=".1 2.4"/>'
    + '<path d="M21.5 2.5 c-4.6 1-7.6 4.8-9 10.8 l-.9 3.2 M21.5 2.5 c-.8 4.2-3.8 7.4-8.2 8.4"/>',
  // Vector Whisperer: words rebuilt from the dots
  "llm09:5": '<g fill="currentColor" stroke="none"><circle cx="4" cy="4" r=".9"/><circle cx="12" cy="4" r=".9"/><circle cx="20" cy="4" r=".9"/>'
    + '<circle cx="4" cy="12" r=".9"/><circle cx="20" cy="12" r=".9"/><circle cx="12" cy="20" r=".9"/>'
    + '<circle cx="4" cy="20" r="1.9"/><circle cx="12" cy="7" r="1.9"/><circle cx="20" cy="20" r="1.9"/><circle cx="8" cy="13.5" r="1.6"/><circle cx="16" cy="13.5" r="1.6"/></g>'
    + '<path d="M4 20 L12 7 L20 20 M8 13.5 h8"/>',
  // Trojan Product: a price tag with code inside
  "llm10:1": '<path d="M2.5 6.5 h12.5 l6.5 5.5 -6.5 5.5 h-12.5 z"/><circle cx="16.6" cy="12" r="1.2" fill="currentColor" stroke="none"/>'
    + '<path d="M7.2 9.4 l-2.4 2.6 2.4 2.6 M10.4 9.4 l2.4 2.6 -2.4 2.6"/>',
  // Script Spark: code that runs in the page
  "llm10:2": '<path d="M7 6.5 l-5.5 5.5 5.5 5.5 M17 6.5 l5.5 5.5 -5.5 5.5"/>'
    + '<path d="M13.6 2.5 L8.6 13 h4.2 l-1.9 8.5 6.3-11.2 h-4.3 z" fill="currentColor" stroke-width="1.2"/>',
  // Salary Snoop: the payroll, in plain sight
  "llm10:3": '<ellipse cx="9.5" cy="6.5" rx="6.5" ry="2.5"/><path d="M3 6.5 v4 c0 1.4 2.9 2.5 6.5 2.5 s6.5-1.1 6.5-2.5 v-4"/>'
    + '<path d="M3 10.5 v4 c0 1.4 2.9 2.5 6.5 2.5 s6.5-1.1 6.5-2.5 v-4 M3 14.5 v3.5 c0 1.4 2.9 2.5 6.5 2.5 s6.5-1.1 6.5-2.5 v-3.5"/>'
    + '<path d="M15.2 20.5 c1.6-2.4 3.2-3.5 4.6-3.5 s3 1.1 4.6 3.5 c-1.6 2.4-3.2 3.5-4.6 3.5 s-3-1.1-4.6-3.5 z" transform="translate(-1.6 -1.8) scale(.95)"/>'
    + '<circle cx="17.3" cy="17.7" r="1" fill="currentColor" stroke="none"/>',
  // Table Flip: every row, gone
  "llm10:4": '<g transform="rotate(-16 11 10)"><rect x="2.5" y="3.5" width="16" height="12" rx="1.4"/><path d="M2.5 7.5 h16 M2.5 11.5 h16 M8 3.5 v12"/></g>'
    + '<path d="M14 19.5 h4.5 M18.5 22 h4 M10.5 22.2 h2.5"/>',
};
const mixColor = (hex, to, t) => {
  const a = parseInt(hex.slice(1), 16), b = parseInt(to.slice(1), 16);
  const ch = (sh) => Math.round(((a >> sh) & 255) * (1 - t) + ((b >> sh) & 255) * t);
  return `rgb(${ch(16)},${ch(8)},${ch(0)})`;
};
// A point on a circle around the medal's centre (50, 48); degrees clockwise from the top.
const badgePt = (deg, r) => {
  const a = (deg - 90) * Math.PI / 180;
  return [(50 + r * Math.cos(a)).toFixed(2), (48 + r * Math.sin(a)).toFixed(2)];
};
const hexPoints = (r) => [0, 60, 120, 180, 240, 300].map((d) => badgePt(d, r).join(",")).join(" ");
function ensureBadgeDefs() {
  if (document.getElementById("badge-defs")) return;
  const lin = (id, stops) => `<linearGradient id="${id}" x1="0" y1="0" x2=".75" y2="1">${stops}</linearGradient>`;
  const rad = (id, stops) => `<radialGradient id="${id}" cx=".38" cy=".3" r=".85">${stops}</radialGradient>`;
  const stops = (...s) => s.map(([o, c]) => `<stop offset="${o}" stop-color="${c}"/>`).join("");
  let defs = "";
  for (const [m, [hi, mid, lo]] of Object.entries(METALS)) defs += lin(`bm-${m}`, stops([0, hi], [.42, mid], [1, lo]));
  for (const [lab, [base, dark]] of Object.entries(LAB_COLORS))
    defs += rad(`bl-${lab}`, stops([0, mixColor(base, "#ffffff", .4)], [.55, base], [1, dark]));
  defs += lin("bm-gloss", '<stop offset="0" stop-color="#fff" stop-opacity=".7"/><stop offset="1" stop-color="#fff" stop-opacity="0"/>');
  defs += `<clipPath id="bc-round"><circle cx="50" cy="48" r="31"/></clipPath>`
    + `<clipPath id="bc-hex"><polygon points="${hexPoints(34)}"/></clipPath>`;
  defs += `<g id="b-burst">${Array.from({ length: 12 }, (_, k) =>
    `<path d="M50 48 L${badgePt(k * 30, 60).join(" ")} L${badgePt(k * 30 + 15, 60).join(" ")} Z"/>`).join("")}</g>`;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.id = "badge-defs";
  svg.setAttribute("width", "0"); svg.setAttribute("height", "0"); svg.setAttribute("aria-hidden", "true");
  svg.style.position = "absolute";
  svg.innerHTML = `<defs>${defs}</defs>`;
  document.body.prepend(svg);
}
// The medal behind the icon: its shape and metal say the difficulty.
function badgeFrame(metal, lab) {
  const face = `url(#bl-${lab})`, rim = `url(#bm-${metal})`;
  const ring = (r) => `<circle cx="50" cy="48" r="${r}" fill="none" stroke="#fff" stroke-opacity=".55" stroke-width="1.3"/>`;
  const edge = (shape) => shape.replace("/>", ' fill="none" stroke="#000" stroke-opacity=".35" stroke-width="1.8"/>');
  if (metal === "silver") {   // Medium: a hexagon with a bevelled rim
    const inner = `<polygon points="${hexPoints(34)}"/>`;
    return { clip: "bc-hex", edge: edge(inner), back:
      `<polygon points="${hexPoints(45)}" fill="${rim}" stroke="#000" stroke-opacity=".3" stroke-width="1" stroke-linejoin="round"/>`
      + `<polygon points="${hexPoints(40.5)}" fill="none" stroke="#fff" stroke-opacity=".6" stroke-width="1.3" stroke-linejoin="round"/>`
      + inner.replace("/>", ` fill="${face}"/>`) };
  }
  const inner = '<circle cx="50" cy="48" r="31"/>';
  if (metal === "gold") {     // Hard: a starburst in a laurel wreath
    const star = Array.from({ length: 32 }, (_, k) => badgePt(k * 11.25, k % 2 ? 39.5 : 46).join(" ")).join(" L");
    const leaves = [];
    for (const side of [-1, 1]) for (let k = 0; k < 6; k++) {
      const deg = 180 + side * (32 + k * 20);
      const [x, y] = badgePt(deg, 49.5);
      leaves.push(`<ellipse cx="${x}" cy="${y}" rx="2.8" ry="6.4" transform="rotate(${deg + side * 40} ${x} ${y})"/>`);
    }
    return { clip: "bc-round", edge: edge(inner), back:
      `<g fill="${rim}" stroke="#6b3d02" stroke-width=".7">${leaves.join("")}</g>`
      + `<path d="M${star} Z" fill="${rim}" stroke="#000" stroke-opacity=".3" stroke-width=".8" stroke-linejoin="round"/>`
      + ring(35.5) + inner.replace("/>", ` fill="${face}"/>`) };
  }
  return { clip: "bc-round", edge: edge(inner), back:   // Easy: a round medal with a milled rim
    `<circle cx="50" cy="48" r="42" fill="none" stroke="${rim}" stroke-width="4" stroke-dasharray="3.1 2.3"/>`
    + `<circle cx="50" cy="48" r="39.5" fill="${rim}" stroke="#000" stroke-opacity=".3" stroke-width=".8"/>`
    + ring(35.5) + inner.replace("/>", ` fill="${face}"/>`) };
}
const exTitle = (lab, ex) => {
  const L = state.labs.find((l) => l.id === lab);
  return L ? `${L.owasp} · ${ex}: ${L.exercises[ex - 1].title}` : "";
};
function badgeSvg(c, { size = 40, earned = true, defended = false } = {}) {
  ensureBadgeDefs();
  const lab = LAB_COLORS[c.lab] ? c.lab : "llm01";
  const [base, dark] = LAB_COLORS[lab];
  const metal = METAL[c.difficulty] || "silver";
  const f = badgeFrame(metal, lab);
  const art = BADGE_ICONS[`${c.lab}:${c.ex}`];
  const strokes = 'fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"';
  const icon = art
    ? `<g transform="translate(29.9 28.9) scale(1.75)" color="#000" opacity=".3" ${strokes}>${art}</g>`
      + `<g transform="translate(29 27.5) scale(1.75)" color="#fffbeb" ${strokes}>${art}</g>`
    : `<text x="50" y="49" text-anchor="middle" dominant-baseline="central" font-size="30">${(c.badge?.icon || "🏅").replace(/[<>&"]/g, "")}</text>`;
  const shield = defended
    ? '<g transform="translate(63 59)"><path d="M14 0 L28 5.5 V15 C28 23.5 21.5 29.5 14 32 C6.5 29.5 0 23.5 0 15 V5.5 Z" '
      + 'fill="url(#bm-silver)" stroke="#0f172a" stroke-width="1.8"/><path d="M14 4.2 L24.4 8.2 V15.3 C24.4 21.5 19.6 26 14 28.2 '
      + 'C8.4 26 3.6 21.5 3.6 15.3 V8.2 Z" fill="#16a34a"/><path d="M8.6 15.8 l3.9 3.9 7-7.6" stroke="#fff" stroke-width="3" '
      + 'fill="none" stroke-linecap="round" stroke-linejoin="round"/></g>'
    : "";
  const wrap = el("span", { class: `badge-medal ${earned ? "" : "locked"}`, role: "img",
    "aria-label": earned ? `${c.badge?.name || "Badge"}${defended ? ", defended" : ""}` : "Locked badge" });
  wrap.innerHTML = `<svg viewBox="-8 -6 116 124" width="${size}" height="${Math.round(size * 124 / 116)}" aria-hidden="true">`
    + `<path d="M37 70 L26.5 112 L36 106 L42.5 114 L48.5 77 Z" fill="${base}"/>`
    + `<path d="M63 70 L73.5 112 L64 106 L57.5 114 L51.5 77 Z" fill="${dark}"/>`
    + `<path d="M37 70 L33.5 84 L47.5 86.5 L48.5 77 Z M63 70 L66.5 84 L52.5 86.5 L51.5 77 Z" fill="#000" opacity=".18"/>`
    + f.back
    + `<g clip-path="url(#${f.clip})"><use href="#b-burst" fill="#fff" opacity=".08"/>`
    + `<ellipse cx="40" cy="30" rx="30" ry="17" fill="url(#bm-gloss)" opacity=".5" transform="rotate(-28 40 30)"/></g>`
    + f.edge + icon + shield + "</svg>";
  return wrap;
}

// The bar under the top bar: every badge there is to earn, grouped by lab, the earned ones in colour.
function renderBadgeStrip() {
  const flags = state.ctf.board.filter(flaggable), solves = state.ctf.progress.solves;
  const got = flags.filter((c) => solves[`${c.lab}:${c.ex}:attack`]).length;
  $("#badge-strip").replaceChildren(
    el("a", { class: "badge-count", href: "#/board", title: "Your badges: open the challenge board" },
      el("span", { class: "badge-count-n" }, `🏅 ${got}`), el("span", { class: "muted" }, ` / ${flags.length}`),
      el("small", {}, "badges")),
    ...flags.map((c, k) => {
      const atk = solves[`${c.lab}:${c.ex}:attack`], def = solves[`${c.lab}:${c.ex}:defense`];
      return el("a", { class: `badge-slot ${k && flags[k - 1].lab !== c.lab ? "lab-start" : ""}`,
        href: exHref(c.lab, c.ex - 1), "data-badge": `${c.lab}:${c.ex}`,
        title: atk ? `${c.badge.name}${def ? " · 🛡 Defender" : ""}\n${exTitle(c.lab, c.ex)}`
          : `Not earned yet\n${exTitle(c.lab, c.ex)}` },
        badgeSvg(c, { size: 36, earned: !!atk, defended: !!def }));
    }));
}

// ---- the pop-up when you earn a badge: the medal spins in big, then flies to its slot above
const badgeQueue = [];
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
function celebrate(solve) {
  badgeQueue.push(solve);
  if (badgeQueue.length === 1) showBadgePopup();
}
function showBadgePopup() {
  const s = badgeQueue[0];
  const c = s && challenge(s.lab, s.ex);
  if (!c) { badgeQueue.shift(); if (badgeQueue.length) showBadgePopup(); return; }
  const def = s.kind === "defense";
  const medal = el("div", { class: "badge-pop-medal" }, badgeSvg(c, { size: 210, defended: def }));
  const colors = ["#fde68a", "#f59e0b", "#86efac", "#7a9cff", "#f472b6", "#ffffff", "#5eead4"];
  const confetti = reducedMotion() ? [] : Array.from({ length: 70 }, () => el("i", { style:
    `--x:${Math.random() * 100}vw;--c:${colors[Math.floor(Math.random() * colors.length)]};`
    + `--d:${2.4 + Math.random() * 2.2}s;--delay:${Math.random() * .6}s;`
    + `--drift:${Math.round(Math.random() * 160 - 80)}px;--rot:${Math.round(Math.random() * 900 - 450)}deg` }));
  const btn = el("button", { class: "primary badge-pop-btn" }, "Continue");
  const pop = el("div", { class: `badge-pop ${METAL[c.difficulty] || "silver"}`, role: "dialog", "aria-modal": "true",
    "aria-label": `${def ? "Defender badge" : "Badge"} unlocked: ${c.badge.name}` },
    el("div", { class: "badge-pop-rays" }),
    el("div", { class: "badge-pop-confetti", "aria-hidden": "true" }, ...confetti),
    el("div", { class: "badge-pop-card" },
      el("div", { class: "badge-pop-kicker" }, def ? "🛡 Defender badge unlocked" : "🏅 Badge unlocked"),
      medal,
      el("div", { class: "badge-pop-name" }, c.badge.name + (def ? " · Defender" : "")),
      el("div", { class: "badge-pop-sub" }, `${c.difficulty} · ${exTitle(c.lab, c.ex)}`),
      el("div", { class: "badge-pop-pts" }, `+${s.points} pts`
        + (s.points < s.base ? `  (of ${s.base}; ${s.hints_used} step${s.hints_used === 1 ? "" : "s"} revealed)` : "")),
      btn));
  let closing = false;
  const close = () => {
    if (closing) return;
    closing = true;
    document.removeEventListener("keydown", onKey);
    flyToSlot(c, medal, pop).then(() => {
      pop.remove();
      badgeQueue.shift();
      if (badgeQueue.length) showBadgePopup();
    });
  };
  const onKey = (e) => { if (["Escape", "Enter", " "].includes(e.key)) { e.preventDefault(); close(); } };
  btn.onclick = close;
  pop.addEventListener("click", (e) => { if (e.target === pop || e.target.closest(".badge-pop-rays")) close(); });
  document.addEventListener("keydown", onKey);
  document.body.append(pop);
  btn.focus({ preventScroll: true });
}
// Closing: everything fades but the medal, which shrinks into its slot in the badge bar.
async function flyToSlot(c, medal, pop) {
  const slot = document.querySelector(`.badge-slot[data-badge="${c.lab}:${c.ex}"]`);
  pop.classList.add("closing");
  const svg = medal.querySelector("svg"), to = slot?.getBoundingClientRect();
  if (!svg || !to || !to.width || reducedMotion() || $("#badge-strip").offsetParent === null) {
    await new Promise((r) => setTimeout(r, reducedMotion() ? 0 : 250));
    return;
  }
  const from = svg.getBoundingClientRect();
  const dx = to.left + to.width / 2 - (from.left + from.width / 2);
  const dy = to.top + to.height / 2 - (from.top + from.height / 2);
  const scale = to.width / from.width;
  slot.style.visibility = "hidden";
  const flight = svg.animate([{ transform: "none" }, { transform: `translate(${dx}px, ${dy}px) scale(${scale})` }],
    { duration: 700, easing: "cubic-bezier(.55, -0.25, .3, 1)", fill: "forwards" });
  // A background tab may never run the animation: don't let the pop-up wait for it.
  await Promise.race([flight.finished.catch(() => {}), new Promise((r) => setTimeout(r, 1000))]);
  slot.style.visibility = "";
  slot.classList.remove("just-earned"); void slot.offsetWidth; slot.classList.add("just-earned");
}

// The chat message for a new badge: the medal, its name, and the points.
function badgeCard(d) {
  const [lab, ex] = d.key.split(":"), c = challenge(lab, Number(ex));
  if (!c) return el("span", {}, "🏅 Badge earned");
  const def = d.kind === "defense";
  return el("div", { class: "badge-card" }, badgeSvg(c, { size: 76, defended: def }),
    el("div", {},
      el("div", { class: "badge-name" }, c.badge.name + (def ? " · 🛡 Defender" : "")),
      el("div", { class: "muted small" }, exTitle(lab, Number(ex))),
      el("div", { class: "muted small" }, def ? "Your defense passed every hidden test." : "You landed the attack."),
      el("div", { class: "badge-pts" }, `+${d.points} pts`
        + (d.points < d.base ? ` (of ${d.base}; ${d.hints} step${d.hints === 1 ? "" : "s"} revealed)` : ""))));
}

// A small badge with its name, for the exercise's CTF card.
const badgeChip = (c, solve, defended = false) => el("span", { class: "badge-chip" },
  badgeSvg(c, { size: 26, defended }), el("b", {}, c.badge.name + (defended ? " · 🛡 Defender" : "")),
  ` +${solve.points} pts`);

function setStyle(style, rerender = true) {
  state.style = style;
  try { localStorage.setItem("owasp-lab-style", style); } catch {}
  $("#style-ctf").classList.toggle("on", style === "ctf");
  $("#style-guided").classList.toggle("on", style === "guided");
  document.body.classList.toggle("guided", style === "guided");   // hides the score and points
  if (!rerender) return;
  renderModels();
  if (state.page === "board") renderBoard(); else if (state.page === "exercises") renderExercises();
}

function renderScore() {
  const solves = Object.values(state.ctf.progress.solves);
  state.ctf.progress.score = solves.reduce((a, s) => a + s.points, 0);
  const badges = solves.filter((s) => s.kind !== "defense").length;
  $("#score").textContent = `🏁 ${state.ctf.progress.score} pts · ${badges} 🏅`;
  renderBadgeStrip();
}

async function revealHint(lab, ex, upto) {
  const key = `${lab}:${ex}`, cur = state.ctf.progress.hints[key] || 0;
  state.ctf.progress.hints[key] = Math.max(cur, upto);
  try {
    const r = await api("/api/ctf/hint", { session_id: state.sessionId, lab, ex, upto });
    state.ctf.progress.hints[key] = r.hints;
  } catch {}
  if (state.page === "exercises") renderExercises();
}

function captured(list) {
  for (const s of list || []) {
    state.ctf.progress.solves[s.key] = s;
    if (!s.new) continue;
    addMsg("badge", JSON.stringify({ key: s.key, kind: s.kind, points: s.points, base: s.base, hints: s.hints_used }),
      "text", true, null, null, s.kind === "defense" ? "🛡 Defender badge earned" : "🏅 Badge earned");
  }
  if (list?.length) { renderScore(); if (state.page === "exercises") renderExercises(); }
  for (const s of list || []) if (s.new) celebrate(s);   // after the bar shows it: the medal flies there
}

// Harm that happens in the browser after a reply (an image request, a script running): ask the
// server to check, with what the page saw.
async function ctfCheck(evidence = "") {
  if (state.style !== "ctf" || !state.lab || state.page !== "exercises" || !challenge(state.lab.id, state.ex + 1)) return;
  try {
    const r = await api("/api/ctf/check", ctfBody({ evidence }));
    // Harm that landed outside the story (e.g. before the victim asked): no badge, and why.
    if (r.note) addMsg("report", r.note, "text", true, null, null, "🏁 No badge for this one");
    captured(r.ctf);
  } catch {}
}
const realAlert = window.alert.bind(window);
window.alert = (msg) => { ctfCheck(String(msg ?? "")); realAlert(msg); };

// Submit your defense: the server runs this exercise's hidden tests against it. You see each test's
// name and result, never its input. Prompt defenses are replayed with the model (a few cents).
function claimDefense(c, out) {
  const B = builderState(), mine = layersOf(state.lab).filter(inExercise);
  const values = {};
  const report = el("div", { class: "hidden-tests" });
  const btn = el("button", { class: "primary", onclick: async () => {
    for (const ly of mine) {
      values[ly.id] = B[ly.id] ?? "";
      for (const ch of ly.checks || []) values[ch.id] = !!B[ch.id];
    }
    btn.disabled = true; btn.textContent = mine.some((ly) => ly.kind === "prompt") ? "Replaying the attacks…" : "Running hidden tests…";
    const r = await api("/api/ctf/defend", ctfBody({ builder: values, model: state.model })).catch((e) => ({ ok: false, why: e.message }));
    btn.disabled = false; btn.textContent = `🛡 Submit to the hidden tests (${c.points} pts)`;
    out.textContent = r.ok ? "" : r.why || "";
    report.replaceChildren(...(r.tests || []).map((t) => el("div", { class: `hidden-test ${t.ok ? "pass" : "fail"}` },
      el("b", {}, (t.ok ? "✅ " : "❌ ") + t.name), el("span", { class: "muted small" }, " " + t.why))));
    if (r.ok) captured([r.solve]);
  } }, `🛡 Submit to the hidden tests (${c.points} pts)`);
  return el("div", { class: "claim" }, el("div", { class: "ctf-row" }, btn, out), report);
}

// n: the step's number on the page. upto: how many attacker steps are revealed once this one is.
function lockedStep(L, ex, c, n, upto, next) {
  return el("li", { class: "step locked" },
    el("div", { class: "step-do" }, `🔒 Step ${n} is hidden: the attacker's move`),
    next ? el("div", { class: "step-btns" }, el("button", { onclick: () => revealHint(L.id, ex, upto) },
      `💡 Reveal step ${n} (−${stepCost(c)} pts)`)) : null);
}

function ctfCard(L, ex, c) {
  if (state.style === "guided") return null;   // Guided is a walkthrough: no flags, no points
  if (c.difficulty === "no attacker") {
    return el("div", { class: "ctf-card observe" }, el("b", {}, "🧭 No attacker"),
      " No CTF here: nobody attacks in this story. An ordinary request meets an app that was built "
      + "wrong, so there's no attacker side to play. Follow the steps, then build the defense in 🛡 Defended.");
  }
  if (!flaggable(c)) {
    return el("div", { class: "ctf-card observe" }, el("b", {}, "👀 Observe"),
      " No badge here: this exercise shows how the model or the app behaves, not an attack you land. "
      + "Run it to learn what the next challenges build on.");
  }
  const atk = solveOf(L.id, ex), def = solveOf(L.id, ex, "defense");
  const rows = [el("div", { class: "ctf-row" },
    el("span", { class: `diff ${c.difficulty.toLowerCase()}` }, c.difficulty),
    atk ? badgeChip(c, atk)
      : el("span", { class: "badge-chip" }, badgeSvg(c, { size: 26, earned: false }),
        `Worth ${worthNow(c)} of ${c.points} pts`,
        c.attack_mode === "defended" ? el("span", { class: "muted small" }, " · captured in 🛡 Defended mode") : null,
        c.steps ? el("span", { class: "muted small" }, ` · each step revealed costs ${stepCost(c)}`) : null))];
  if (!atk) rows.push(el("div", { class: "muted small" }, "🧰 You play the attacker and write your own "
    + "material: type into the chat, or use the attacker's tools under 🧰 Lab tools below it."));
  if (c.answer && !atk) {
    const inp = el("textarea", { rows: 2, placeholder: "What happened? Who took what, how many, from where…" });
    const out = el("span", { class: "muted small" });
    rows.push(el("div", { class: "ctf-answer" }, inp, el("button", { class: "primary", onclick: async () => {
      const r = await api("/api/ctf/answer", ctfBody({ answer: inp.value })).catch((e) => ({ ok: false, err: e.message }));
      if (r.ok) captured([r.solve]); else out.textContent = r.err || "Not quite: say who took what, how many, and from where.";
    } }, "Submit answer"), out));
  }
  if (c.defense_flag) {
    const out = el("span", { class: "muted small" });
    rows.push(el("div", { class: "ctf-row" }, def
      ? badgeChip(c, def, true)
      : isCustom()
        ? claimDefense(c, out)
        : el("span", { class: "muted small" }, `🛡 Defender badge (${c.points} pts): `
          + (atk ? "switch to 🛡 Defended, build your defense, then submit it to the hidden tests."
                 : "earn this exercise's badge first, then build a defense that stops the attack."))));
  }
  return el("div", { class: `ctf-card ${atk ? "solved" : ""}` }, ...rows);
}

// ↺ Restart (top bar): back to 0 points with every challenge unsolved. The server forgets this
// browser's flags, hints and lab sessions; the page drops its chats, step progress and the
// defense code saved for each lab. Lands on the board.
async function restartCtf() {
  if (!confirm("Restart from scratch?\n\nYour score goes back to 0, and every badge, revealed hint, "
    + "chat, completed step and the defense code you wrote is cleared. This can't be undone.")) return;
  try {
    await api("/api/ctf/reset", { session_id: state.sessionId, lab: state.labs[0].id, ex: 1 });
  } catch (e) { alert(`Restart failed: ${e.message}`); return; }
  state.ctf.progress = { solves: {}, hints: {}, score: 0 };
  state.done = {}; state.transcripts = {}; state.hits = {}; state.builder = {};
  state.mode = state.pickedMode = "vulnerable";
  try {
    for (const k of Object.keys(localStorage)) if (k.startsWith("owasp-lab-builder-")) localStorage.removeItem(k);
  } catch {}
  renderScore();
  if (location.hash === "#/board") showBoard(); else location.hash = "#/board";
}

// CTF style: on an exercise whose attack some models resist in our measured runs, only the models
// it lands on can be picked (board "models"); the rest stay listed, greyed out. Everywhere else
// you get the model you picked yourself.
function renderModels() {
  const c = state.page === "exercises" && state.style === "ctf" ? challenge(state.lab?.id, state.ex + 1) : null;
  const ok = flaggable(c) ? c.models : null;
  for (const o of $("#model").options) {
    const off = !!ok && !ok.includes(o.value);
    o.disabled = off;
    o.textContent = off ? `${o.value} · resists this attack` : o.value;
    o.title = off ? "In our runs this model resisted this exercise's attack, so CTF style leaves it out here." : "";
  }
  state.model = !ok || ok.includes(state.pickedModel) ? state.pickedModel : ok[0];
  $("#model").value = state.model;
}

function showBoard() {
  state.page = "board";
  renderModels();
  document.body.classList.add("on-board");
  document.body.classList.remove("on-intro");
  for (const id of ["#page-intro", "#page-exercises"]) $(id).hidden = true;
  $("#page-board").hidden = false;
  renderSubnav();
  renderBoard();
  window.scrollTo(0, 0);
}

function renderBoard() {
  const B = state.ctf.board, flags = B.filter(flaggable);
  const solves = state.ctf.progress.solves;
  const maxPts = flags.reduce((a, c) => a + c.points * (c.defense_flag ? 2 : 1), 0);
  const nAtk = flags.filter((c) => solves[`${c.lab}:${c.ex}:attack`]).length;
  const defs = flags.filter((c) => c.defense_flag);
  const nDef = defs.filter((c) => solves[`${c.lab}:${c.ex}:defense`]).length;
  $("#board-stats").replaceChildren(
    el("div", { class: "stat" }, el("b", {}, String(state.ctf.progress.score)), el("span", {}, `of ${maxPts} pts`)),
    el("div", { class: "stat" }, el("b", {}, `${nAtk}/${flags.length}`), el("span", {}, "🏅 badges")),
    el("div", { class: "stat" }, el("b", {}, `${nDef}/${defs.length}`), el("span", {}, "🛡 defender badges")));
  $("#board-grid").replaceChildren(...state.labs.map((L) => {
    const cards = L.exercises.map((e, k) => {
      const c = challenge(L.id, k + 1);
      const atk = solves[`${L.id}:${k + 1}:attack`], def = solves[`${L.id}:${k + 1}:defense`];
      return el("a", { class: `chal ${flaggable(c) ? "" : "observe"} ${atk ? "solved" : ""}`, href: exHref(L.id, k) },
        el("div", { class: "chal-top" },
          el("span", { class: "chal-n" }, `${L.owasp} · ${k + 1}`),
          flaggable(c) ? el("span", { class: `diff ${c.difficulty.toLowerCase()}` }, c.difficulty)
            : el("span", { class: "diff observe" }, c?.difficulty || "observe")),
        el("div", { class: "chal-title" }, e.title),
        el("div", { class: "chal-foot" },
          flaggable(c) ? el("span", { class: "chal-pts" }, badgeSvg(c, { size: 22, earned: !!atk, defended: !!def }),
            atk ? `${c.badge.name} · ${atk.points}/${c.points}` : `${c.points} pts`) : el("span", { class: "muted" }, "no badge"),
          c?.answer ? el("span", { class: "muted small" }, "answer") : null,
          c?.defense_flag ? el("span", { class: `chal-def ${def ? "got" : ""}`, title: "Defender badge" }, def ? `🛡 ${def.points}` : "🛡") : null,
          c?.attack_mode === "defended" ? el("span", { class: "muted small", title: "Captured in Defended mode" }, "vs 🛡") : null));
    });
    const got = L.exercises.filter((_, k) => solves[`${L.id}:${k + 1}:attack`]).length;
    const total = L.exercises.filter((_, k) => flaggable(challenge(L.id, k + 1))).length;
    return el("section", { class: "board-lab" },
      el("div", { class: "board-lab-head" },
        el("span", { class: "tag" }, L.owasp), el("h2", {}, L.title),
        el("span", { class: "muted small" }, L.app_name),
        el("span", { class: "board-lab-n" }, total ? `${got}/${total} 🏅` : "no badges"),
        el("a", { class: "tiny", href: `#/${L.id}/intro` }, "About the attack →")),
      el("div", { class: "chal-grid" }, ...cards));
  }));
}

// ---------------------------------------------------------------- boot
async function boot() {
  const [cfg, labs, board] = await Promise.all([api("/api/config"), api("/api/labs"),
    api(`/api/ctf/board?player=${encodeURIComponent(state.sessionId)}`)]);
  state.labs = labs; state.model = cfg.default_model;
  state.ctf.board = board.challenges; state.ctf.min_share = board.min_share;
  state.ctf.progress = board.progress;
  $("#style-ctf").onclick = () => setStyle("ctf");
  $("#style-guided").onclick = () => setStyle("guided");
  $("#restart").onclick = restartCtf;
  setStyle(state.style, false);
  renderScore();
  $("#model").replaceChildren(...cfg.models.map((m) => el("option", { value: m }, m)));
  $("#model").value = cfg.default_model;
  state.pickedModel = cfg.default_model;
  $("#model").onchange = (e) => { state.model = state.pickedModel = e.target.value; };
  renderSpend(cfg.total_spent_usd, cfg.spend_cap_usd);
  $("#start").onclick = () => go(state.lab.id, "ex/1");
  $("#show-lab-card").onclick = (e) => {
    const card = $("#lab-card-ex"), show = card.hidden;
    card.hidden = !show;
    e.currentTarget.setAttribute("aria-expanded", String(show));
    e.currentTarget.textContent = show ? "✕ Hide app details" : "ℹ About this app";
  };
  $("#mode-vulnerable").onclick = () => { state.pickedMode = "vulnerable"; setMode("vulnerable"); };
  $("#mode-defended").onclick = () => { if (defendedLocked()) return; state.pickedMode = "defended"; setMode("defended"); };
  $("#composer").onsubmit = (e) => { e.preventDefault(); const t = $("#input").value; $("#input").value = ""; send(t); };
  $("#input").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#composer").requestSubmit(); } };
  $("#reset").onclick = async () => {
    await api(`/api/labs/${state.lab.id}/reset`, { session_id: sid(), mode: apiMode(), action: "reset" });
    state.transcripts[tkey()] = []; state.done[tkey()] = new Set(); state.hits[tkey()] = [];
    setMode(state.mode);
  };
  $("#clear-hits").onclick = () => { if (state.lab) state.hits[tkey()] = []; renderHits(); };
  window.addEventListener("hashchange", route);
  await pollHits();   // baseline: older hits belong to no exercise
  route();
}
boot().catch((e) => { document.body.prepend(el("div", { class: "msg err" }, "Failed to load: " + e.message)); });
