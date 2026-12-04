"use strict";
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

// Durations as Go's time.ParseDuration accepts them, in seconds.
const UNITS = { h: 3600, m: 60, s: 1, ms: 1e-3, us: 1e-6, "µs": 1e-6, "μs": 1e-6, ns: 1e-9 };
const DURATION = /(\d+\.?\d*|\.\d+)(ns|us|µs|μs|ms|s|m|h)/g;
function parseDuration(text) {
  if (!text || text.replace(DURATION, "") !== "") return null;
  let seconds = 0;
  for (const [, amount, unit] of text.matchAll(DURATION)) seconds += parseFloat(amount) * UNITS[unit];
  return seconds;
}
function humanize(seconds) {
  const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60), s = Math.floor(seconds % 60);
  return [d && `${d}d`, h && `${h}h`, m && `${m}m`, !d && !h && `${s}s`].filter(Boolean).join(" ");
}

// New alias: live hostname preview and duplicate check.
const aliasForm = document.querySelector("#new-alias");
if (aliasForm) {
  const names = new Set($$("[data-alias]").map(el => el.dataset.alias));
  const field = aliasForm.elements.name;
  const output = aliasForm.querySelector("output");
  const publicHost = aliasForm.elements.publicHost;
  const preview = () => {
    const duplicate = names.has(field.value);
    field.setCustomValidity(duplicate ? "This alias already exists." : "");
    output.classList.toggle("bad", duplicate);
    const host = publicHost.value.trim().toLowerCase().replace(/\.$/, "") || (field.value && `${field.value}.${aliasForm.dataset.domain}`);
    output.textContent = duplicate ? field.validationMessage : host ? `→ wss://${host}/ssh` : "";
  };
  field.addEventListener("input", preview);
  publicHost.addEventListener("input", preview);
  preview();
}

// Services with a fixed destination port lock the alias port field.
$$("form[data-port-sync]").forEach(form => {
  const { serviceId, port } = form.elements;
  const sync = changed => {
    const fixed = serviceId.selectedOptions[0]?.dataset.fixedPort;
    if (fixed) port.value = fixed;
    else if (changed && port.readOnly) port.value = port.defaultValue;
    port.readOnly = Boolean(fixed);
    port.title = fixed ? "This Ziti service has a fixed target port." : "";
  };
  serviceId.addEventListener("change", () => sync(true));
  sync(false);
});

// New HTTP share: service defaults, expiry toggle and TTL validation.
const link = document.querySelector("#new-link");
if (link) {
  const { serviceId, noExpiry, ttl, upstreamHost, upstreamPort, upstreamScheme } = link.elements;
  const maxTTL = Number(link.dataset.maxTtl) || Infinity;
  const fillTarget = () => {
    const data = serviceId.selectedOptions[0].dataset;
    upstreamHost.value = data.host || "";
    upstreamPort.value = data.port || "";
    upstreamScheme.value = data.scheme || "https";
  };
  serviceId.addEventListener("change", fillTarget);
  if (serviceId.value && !upstreamHost.value) fillTarget();
  const syncExpiry = () => { ttl.disabled = noExpiry.checked; };
  noExpiry.addEventListener("change", syncExpiry);
  syncExpiry();
  const checkTTL = () => {
    const seconds = parseDuration(ttl.value.trim());
    ttl.setCustomValidity(seconds === null ? "Use a duration such as 30m, 8h or 1h30m." :
      seconds <= 0 ? "The TTL must be longer than zero." :
      seconds > maxTTL ? `The maximum TTL is ${humanize(maxTTL)}.` : "");
  };
  ttl.addEventListener("input", checkTTL);
  checkTTL();
}

// Copy the code or pre block next to a [data-copy] button.
document.addEventListener("click", async event => {
  const button = event.target.closest("[data-copy]");
  const source = button?.closest(".copy")?.querySelector("pre, code");
  if (!source) return;
  button.dataset.label ??= button.textContent;
  try {
    await navigator.clipboard.writeText(source.textContent + (source.tagName === "PRE" ? "\n" : ""));
    button.textContent = "copied ✓";
    button.classList.add("done");
  } catch {
    const range = document.createRange();
    range.selectNodeContents(source);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    button.textContent = "press ctrl+c";
  }
  clearTimeout(button.timer);
  button.timer = setTimeout(() => {
    button.textContent = button.dataset.label;
    button.classList.remove("done");
  }, 1800);
});

// Confirm disruptive actions and show progress while the gateway provisions.
document.addEventListener("submit", event => {
  const form = event.target, button = event.submitter;
  if (form.dataset.busy) return event.preventDefault();
  const message = button?.dataset.confirm;
  if (message && !confirm(message)) return event.preventDefault();
  form.dataset.busy = "true";
  form.setAttribute("aria-busy", "true");
  button?.classList.add("busy");
});
addEventListener("pageshow", () => {
  $$("form[data-busy]").forEach(form => { delete form.dataset.busy; form.removeAttribute("aria-busy"); });
  $$("button.busy").forEach(button => button.classList.remove("busy"));
});

// Expiry times: live countdown and local wall-clock time.
const timers = $$("time[data-expires]");
const tick = () => {
  for (const el of timers) {
    const left = Math.round((Date.parse(el.dataset.expires) - Date.now()) / 1000);
    el.textContent = left > 0 ? humanize(left) : "expired";
    el.closest(".item")?.classList.toggle("gone", left <= 0);
  }
};
if (timers.length) { tick(); setInterval(tick, 1000); }
$$("time[data-local]").forEach(el => {
  el.title = el.textContent;
  el.textContent = new Date(el.dateTime).toLocaleString("sv-SE", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
});

// Refresh while aliases or shares are provisioning, until the user interacts.
if (document.querySelector("[data-pending]")) {
  let touched = false;
  for (const type of ["pointerdown", "keydown", "input"]) addEventListener(type, () => { touched = true; }, { capture: true, once: true });
  const poll = () => {
    if (touched) return;
    if (document.visibilityState === "visible") location.reload();
    else setTimeout(poll, 5000);
  };
  setTimeout(poll, 5000);
}
