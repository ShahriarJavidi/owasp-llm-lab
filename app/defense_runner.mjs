// Runs an attendee's defense function on the server, for the hidden defense-flag tests.
// Same contract as runFn() in static/app.js: the code is evaluated, then fn(...args) is called and
// its result is round-tripped through JSON. Each call gets a fresh context and a 2 s time limit.
//
// stdin:  {"code": "...", "fn": "review", "calls": [[arg1, arg2], ...]}
// stdout: [{"ok": true, "out": ...} | {"ok": false, "error": "..."}, ...]
import vm from "node:vm";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const { code, fn, calls } = JSON.parse(input);

const results = [];
for (const args of calls) {
  try {
    // The Web-API globals a browser worker has and defenses use (URL parsing above all).
    const ctx = vm.createContext({ console: { log() {}, warn() {}, error() {} },
      URL, URLSearchParams, TextEncoder, TextDecoder, atob, btoa });
    vm.runInContext(code, ctx, { timeout: 2000 });
    ctx.__json = JSON.stringify(args);   // parsed inside the context, so arrays are its own Arrays
    const out = vm.runInContext(
      `if (typeof ${fn} !== "function") throw new Error("Define a function named ${fn}().");
       JSON.stringify(${fn}(...JSON.parse(__json)) ?? null)`, ctx, { timeout: 2000 });
    results.push({ ok: true, out: JSON.parse(out) });
  } catch (err) {
    const msg = String(err && err.message || err);
    results.push({ ok: false, error: /timed out/i.test(msg) ? "Timed out after 2 s (an endless loop?)" : msg });
  }
}
process.stdout.write(JSON.stringify(results));
