/*
 * Customs card: what needs a decision among the installed custom integrations and their pending updates.
 * Ships with the customs integration, which registers it as a dashboard resource. No dependencies.
 *
 * Every finding, file name and version shown here comes from code written by someone else: all of it
 * goes through esc() before it reaches innerHTML, and the only link taken from an attribute must point
 * to github.com.
 */
const CUSTOMS_CARD_VERSION = "0.3.1";

const STRINGS = {
  en: {
    title: "Customs",
    integrations: "{n} integrations",
    todo: "{n} to handle",
    nothing: "Nothing to do",
    decide: "Decide before installing",
    newCaps: "New capabilities",
    compare: "Compare on GitHub",
    skip: "Skip this version",
    install: "Install anyway",
    confirmInstall: "Confirm the install",
    toReview: "To review once",
    toReviewHint: "at or above the Repair threshold",
    allReviewed: "Every integration at or above the threshold has been reviewed.",
    findings: "{n} findings",
    level: { high: "high", medium: "medium", low: "low" },
    show: "Findings",
    hide: "Hide",
    review: "Mark as reviewed",
    changed: "Changed since your review",
    reviewed: "Reviewed ({n})",
    reviewedHint: "comes back if what weighs on its score changes",
    undo: "Undo",
    updates: "Pending updates",
    status: { audited: "audited", pending: "being audited", failed: "audit failed", not_audited: "not audited" },
    reason: { ambiguous: "several folders match its repository", no_release_url: "no release tag" },
    notRead: "{n} integrations hold code the tool does not read.",
    rescan: "Rescan",
    scanning: "Scanning…",
    loading: "Loading…",
    failed: "Failed: {e}",
    gapFiles: "{n} file(s) not read",
    gapJs: "{n} JavaScript/HTML file(s) not analysed",
    gapBin: "{n} binary or script file(s) not analysed",
    empty: "Customs is not set up, or has not scanned anything yet.",
    note: "A score sorts, it does not certify.",
    caps: {
      process_exec: "runs other programs",
      dynamic_code: "runs code loaded at runtime",
      native_code: "loads native code",
      raw_socket: "opens raw network connections",
      fs_outside: "writes outside its folder",
      sensitive_ref: "names HA's sensitive files",
      ha_credentials: "reaches HA credentials",
      runtime_install: "installs packages while running",
      serves_frontend: "serves JavaScript to the browser",
    },
  },
  fr: {
    title: "Customs",
    integrations: "{n} intégrations",
    todo: "{n} à traiter",
    nothing: "Rien à faire",
    decide: "À décider avant d'installer",
    newCaps: "Nouvelles capacités",
    compare: "Comparer sur GitHub",
    skip: "Ignorer cette version",
    install: "Installer quand même",
    confirmInstall: "Confirmer l'installation",
    toReview: "À revoir une fois",
    toReviewHint: "au seuil des Réparations ou au-dessus",
    allReviewed: "Toutes les intégrations au-dessus du seuil ont été revues.",
    findings: "{n} constats",
    level: { high: "élevé", medium: "moyen", low: "faible" },
    show: "Constats",
    hide: "Masquer",
    review: "Marquer comme revue",
    changed: "Modifiée depuis votre revue",
    reviewed: "Revues ({n})",
    reviewedHint: "revient si ce qui pèse sur son score change",
    undo: "Annuler",
    updates: "Mises à jour en attente",
    status: { audited: "auditée", pending: "audit en cours", failed: "audit en échec", not_audited: "non auditée" },
    reason: { ambiguous: "plusieurs dossiers ont ce dépôt", no_release_url: "pas de tag de release" },
    notRead: "{n} intégrations contiennent du code que l'outil ne lit pas.",
    rescan: "Rescanner",
    scanning: "Analyse…",
    loading: "Chargement…",
    failed: "Échec : {e}",
    gapFiles: "{n} fichier(s) non lu(s)",
    gapJs: "{n} fichier(s) JavaScript/HTML non analysé(s)",
    gapBin: "{n} fichier(s) binaire(s) ou script(s) non analysé(s)",
    empty: "Customs n'est pas configuré, ou n'a encore rien analysé.",
    note: "Un score aide à trier, ce n'est pas un verdict.",
    caps: {
      process_exec: "lance des programmes",
      dynamic_code: "exécute du code chargé à la volée",
      native_code: "charge du code natif",
      raw_socket: "ouvre des connexions réseau brutes",
      fs_outside: "écrit hors de son dossier",
      sensitive_ref: "cite des fichiers sensibles de HA",
      ha_credentials: "touche aux identifiants de HA",
      runtime_install: "installe des paquets en cours de route",
      serves_frontend: "sert du JavaScript au navigateur",
    },
  },
};

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function lang(hass) {
  const code = ((hass && hass.language) || "en").split("-")[0];
  return STRINGS[code] ? code : "en";
}

function tr(code, key, vars) {
  let text = key.split(".").reduce((o, k) => (o == null ? o : o[k]), STRINGS[code]);
  if (text == null) text = key.split(".").reduce((o, k) => (o == null ? o : o[k]), STRINGS.en);
  if (text == null) return key.split(".").pop();
  for (const [k, v] of Object.entries(vars || {})) text = text.replace(`{${k}}`, v);
  return text;
}

function safeUrl(url) {
  return typeof url === "string" && /^https:\/\/github\.com\/[^\s"'<>]+$/.test(url) ? url : null;
}

function number(value) {
  const n = Number(value);
  return value === null || value === undefined || value === "" || Number.isNaN(n) ? null : n;
}

/** Everything the card shows, from the customs sensors alone. */
function buildModel(hass) {
  const risk = [];
  const updates = [];
  for (const [entityId, entry] of Object.entries((hass && hass.entities) || {})) {
    if (!entry || entry.platform !== "customs") continue;
    const state = hass.states[entityId];
    const a = (state && state.attributes) || {};
    if (!a.integration) continue;
    const device = entry.device_id && hass.devices && hass.devices[entry.device_id];
    const name = (device && (device.name_by_user || device.name)) || a.integration;
    if ("level" in a) {
      const score = number(state.state);
      if (score === null) continue;
      risk.push({ domain: a.integration, name, score, level: a.level, findings: a.findings, review: a.review,
        caps: Array.isArray(a.capabilities) ? a.capabilities : [], complete: a.coverage_complete !== false });
    } else if ("status" in a && a.status !== "none") {
      updates.push({ domain: a.integration, name, score: number(state.state), status: a.status, reason: a.reason,
        from: a.from_version, to: a.to_version, risky: a.risky === true, compare: safeUrl(a.compare_url),
        entity: typeof a.update_entity === "string" && a.update_entity.startsWith("update.") ? a.update_entity : null,
        added: Array.isArray(a.capabilities_added) ? a.capabilities_added : [] });
    }
  }
  const byScore = (x, y) => y.score - x.score || String(x.name).localeCompare(String(y.name));
  return {
    total: risk.length,
    decide: updates.filter((u) => u.risky).sort(byScore),
    toReview: risk.filter((r) => r.review === "pending" || r.review === "changed").sort(byScore),
    reviewed: risk.filter((r) => r.review === "reviewed").sort(byScore),
    others: updates.filter((u) => !u.risky).sort((x, y) => String(x.name).localeCompare(String(y.name))),
    incomplete: risk.filter((r) => !r.complete).length,
  };
}

/** Findings of one report, one line per rule: the worst first, at most six. */
function groupFindings(report) {
  const groups = new Map();
  for (const f of (report && report.findings) || []) {
    const g = groups.get(f.rule_id);
    if (g) g.count += 1;
    else groups.set(f.rule_id, { rule: f.rule_id, severity: f.severity, message: f.message, file: f.file, line: f.line, count: 1 });
  }
  return [...groups.values()]
    .sort((x, y) => (SEVERITY_RANK[y.severity] ?? 0) - (SEVERITY_RANK[x.severity] ?? 0) || y.count - x.count)
    .slice(0, 6);
}

function gaps(code, report) {
  const cov = report && report.coverage;
  if (!cov) return [];
  const out = [];
  if (cov.not_read && cov.not_read.length) out.push(tr(code, "gapFiles", { n: cov.not_read.length }));
  if (cov.javascript) out.push(tr(code, "gapJs", { n: cov.javascript }));
  if (cov.binaries) out.push(tr(code, "gapBin", { n: cov.binaries }));
  return out;
}

function capLabel(code, name) {
  return tr(code, `caps.${name}`);
}

function chips(code, names) {
  return names.map((c) => `<span class="chip">${esc(capLabel(code, c))}</span>`).join("");
}

function renderDetails(code, ui, domain) {
  const d = ui.details[domain];
  if (!d || d.loading) return `<div class="details muted">${esc(tr(code, "loading"))}</div>`;
  if (d.error) return `<div class="details error">${esc(tr(code, "failed", { e: d.error }))}</div>`;
  const rows = groupFindings(d.report).map((g) => `
    <div class="finding">
      <span class="rule sev-${esc(String(g.severity).toLowerCase())}">${esc(g.rule)}</span>
      <span class="what">${esc(g.message)}${g.count > 1 ? ` <span class="muted">×${g.count}</span>` : ""}
        ${g.file ? `<br><span class="where">${esc(g.line ? `${g.file}:${g.line}` : g.file)}</span>` : ""}</span>
    </div>`).join("");
  const missing = gaps(code, d.report).map((g) => `<div class="gap">${esc(g)}</div>`).join("");
  return `<div class="details">${rows}${missing}</div>`;
}

function renderHtml(model, ui, code) {
  const t = (k, v) => esc(tr(code, k, v));
  if (!model.total) return `<ha-card><div class="empty">${t("empty")}</div></ha-card>`;
  const count = model.decide.length + model.toReview.length;
  const busy = (key) => (ui.busy[key] ? " disabled" : "");

  const decide = model.decide.map((u) => `
    <section class="decide">
      <div class="label warn">${t("decide")}</div>
      <div class="decide-head"><span class="name">${esc(u.name)} ${esc(u.from)} → ${esc(u.to)}</span>
        <span class="big lvl-medium">${esc(u.score)}</span></div>
      ${u.added.length ? `<div class="sub">${t("newCaps")}</div><div class="chips">${chips(code, u.added)}</div>` : ""}
      <div class="actions">
        ${u.compare ? `<a class="btn" href="${esc(u.compare)}" target="_blank" rel="noopener noreferrer">${t("compare")}</a>` : ""}
        ${u.entity ? `<button class="btn" data-action="skip" data-arg="${esc(u.entity)}"${busy(`skip:${u.entity}`)}>${t("skip")}</button>` : ""}
        ${u.entity ? (ui.confirm === u.entity
          ? `<button class="btn main" data-action="install" data-arg="${esc(u.entity)}"${busy(`install:${u.entity}`)}>${t("confirmInstall")}</button>`
          : `<button class="btn" data-action="ask-install" data-arg="${esc(u.entity)}">${t("install")}</button>`) : ""}
      </div>
    </section>`).join("");

  const review = model.toReview.map((r) => {
    const open = ui.open === r.domain;
    return `
    <div class="row">
      <div class="row-head">
        <span class="badge lvl-${esc(r.level)}">${esc(r.score)}</span>
        <span class="row-text"><span class="name">${esc(r.name)}</span>
          <span class="muted">${t(`level.${r.level}`)} · ${t("findings", { n: esc(r.findings) })}</span>
          ${r.review === "changed" ? `<span class="changed">${t("changed")}</span>` : ""}</span>
        <button class="btn" data-action="toggle" data-arg="${esc(r.domain)}" aria-expanded="${open}">${open ? t("hide") : t("show")}</button>
      </div>
      ${r.caps.length ? `<div class="chips">${chips(code, r.caps)}</div>` : ""}
      ${open ? `${renderDetails(code, ui, r.domain)}
        <div class="actions"><button class="btn main" data-action="review" data-arg="${esc(r.domain)}"${busy(`review:${r.domain}`)}>${t("review")}</button></div>` : ""}
    </div>`;
  }).join("");

  const reviewed = model.reviewed.length ? `
    <section class="block">
      <button class="link" data-action="toggle-reviewed" aria-expanded="${ui.showReviewed}">${t("reviewed", { n: model.reviewed.length })}</button>
      ${ui.showReviewed ? model.reviewed.map((r) => `
        <div class="line"><span class="ok">✓</span><span class="grow">${esc(r.name)} · ${esc(r.score)}
          <span class="muted">· ${t("reviewedHint")}</span></span>
          <button class="btn" data-action="unreview" data-arg="${esc(r.domain)}"${busy(`unreview:${r.domain}`)}>${t("undo")}</button></div>`).join("") : ""}
    </section>` : "";

  const others = model.others.length ? `
    <section class="block">
      <div class="label">${t("updates")}</div>
      ${model.others.map((u) => `
        <div class="line"><span class="score">${u.score === null ? "–" : esc(u.score)}</span>
          <span class="grow">${esc(u.name)} ${esc(u.from)} → ${esc(u.to)}</span>
          <span class="muted">${t(`status.${u.status}`)}${u.reason ? ` · ${t(`reason.${u.reason}`)}` : ""}</span></div>`).join("")}
    </section>` : "";

  return `<ha-card>
    <div class="head">
      <div class="head-text"><div class="title">${esc(ui.title || tr(code, "title"))}</div>
        <div class="muted">${t("integrations", { n: model.total })}</div></div>
      <span class="pill ${count ? "todo" : "clear"}">${count ? t("todo", { n: count }) : t("nothing")}</span>
    </div>
    ${decide}
    <section class="block">
      <div class="label">${t("toReview")} <span class="hint">${t("toReviewHint")}</span></div>
      ${review || `<div class="muted pad">${t("allReviewed")}</div>`}
    </section>
    ${reviewed}
    ${others}
    <div class="foot">
      <span class="muted grow">${model.incomplete ? t("notRead", { n: model.incomplete }) + " " : ""}${t("note")}</span>
      <button class="btn" data-action="rescan"${ui.busy.rescan ? " disabled" : ""}>${ui.busy.rescan ? t("scanning") : t("rescan")}</button>
    </div>
  </ha-card>`;
}

const STYLE = `
  :host { display: block; }
  ha-card { overflow: hidden; }
  .head { display: flex; align-items: center; gap: 12px; padding: 16px 16px 12px; }
  .head-text, .grow { flex: 1; min-width: 0; }
  .title { font-size: 18px; font-weight: 600; }
  .muted { color: var(--secondary-text-color); font-size: 12.5px; }
  .pad { padding: 4px 0 8px; }
  .pill { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; white-space: nowrap; }
  .pill.todo { background: color-mix(in srgb, var(--warning-color, #ffa600) 22%, transparent); }
  .pill.clear { background: color-mix(in srgb, var(--success-color, #43a047) 22%, transparent); }
  .block { border-top: 1px solid var(--divider-color); padding: 12px 16px; }
  .label { font-size: 12px; font-weight: 600; letter-spacing: .05em; text-transform: uppercase; color: var(--secondary-text-color); margin-bottom: 6px; }
  .label.warn { color: var(--warning-color, #ffa600); }
  .hint { text-transform: none; letter-spacing: 0; font-weight: 400; }
  .decide { margin: 0 12px 12px; padding: 12px; border-radius: 12px; border: 1px solid color-mix(in srgb, var(--warning-color, #ffa600) 45%, transparent);
    background: color-mix(in srgb, var(--warning-color, #ffa600) 10%, transparent); }
  .decide-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; }
  .name { font-weight: 600; overflow-wrap: anywhere; }
  .big { font-size: 26px; font-weight: 700; }
  .sub { font-size: 12.5px; color: var(--secondary-text-color); margin-top: 6px; }
  .row { padding: 10px 0; border-top: 1px solid var(--divider-color); }
  .row-head { display: flex; align-items: center; gap: 12px; }
  .row-text { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .badge { width: 44px; height: 44px; border-radius: 10px; display: flex; align-items: center; justify-content: center; font-weight: 700; flex-shrink: 0; }
  .lvl-high { color: var(--error-color, #db4437); } .badge.lvl-high { background: color-mix(in srgb, var(--error-color, #db4437) 18%, transparent); }
  .lvl-medium { color: var(--warning-color, #ffa600); } .badge.lvl-medium { background: color-mix(in srgb, var(--warning-color, #ffa600) 18%, transparent); }
  .lvl-low { color: var(--success-color, #43a047); } .badge.lvl-low { background: color-mix(in srgb, var(--success-color, #43a047) 18%, transparent); }
  .changed { font-size: 12px; font-weight: 600; color: var(--warning-color, #ffa600); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { font-size: 11.5px; padding: 3px 8px; border-radius: 999px; background: var(--secondary-background-color); }
  .details { margin-top: 10px; padding: 4px 10px; border-radius: 10px; background: var(--secondary-background-color); font-size: 12.5px; }
  .finding { display: flex; gap: 10px; padding: 7px 0; border-bottom: 1px solid var(--divider-color); }
  .finding:last-child { border-bottom: 0; }
  .rule { font-family: var(--code-font-family, monospace); width: 64px; flex-shrink: 0; }
  .sev-critical, .sev-high { color: var(--error-color, #db4437); } .sev-medium { color: var(--warning-color, #ffa600); }
  .what { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .where { font-family: var(--code-font-family, monospace); font-size: 11.5px; color: var(--secondary-text-color); }
  .gap { padding: 6px 0; color: var(--warning-color, #ffa600); }
  .error { color: var(--error-color, #db4437); }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
  .btn { min-height: 36px; padding: 0 12px; border-radius: 10px; border: 1px solid var(--divider-color); background: none; color: var(--primary-text-color);
    font: inherit; font-size: 13px; font-weight: 500; cursor: pointer; display: inline-flex; align-items: center; text-decoration: none; }
  .btn.main { background: var(--primary-color); border-color: var(--primary-color); color: var(--text-primary-color, #fff); }
  .btn[disabled] { opacity: .5; cursor: default; }
  .link { background: none; border: 0; padding: 0; font: inherit; font-size: 12px; font-weight: 600; letter-spacing: .05em; text-transform: uppercase;
    color: var(--secondary-text-color); cursor: pointer; min-height: 32px; }
  .line { display: flex; align-items: center; gap: 10px; min-height: 36px; font-size: 13.5px; }
  .ok { color: var(--success-color, #43a047); font-weight: 700; }
  .score { width: 28px; font-weight: 700; }
  .foot { border-top: 1px solid var(--divider-color); padding: 12px 16px; display: flex; align-items: center; gap: 12px; }
  .empty { padding: 16px; color: var(--secondary-text-color); }
`;

// Loaded by the tests under Node, where there is no DOM.
const CardBase = typeof HTMLElement === "undefined" ? class {} : HTMLElement;

class CustomsCard extends CardBase {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._ui = { open: null, details: {}, busy: {}, confirm: null, showReviewed: false, title: null };
    this._seen = null;
  }

  static getStubConfig() { return {}; }
  static getConfigForm() { return { schema: [{ name: "title", selector: { text: {} } }] }; }
  setConfig(config) { this._config = config || {}; this._ui.title = this._config.title || null; if (this._hass) this._render(); }
  getCardSize() { return 6; }
  getGridOptions() { return { columns: 12, min_columns: 6 }; }

  set hass(hass) {
    this._hass = hass;
    // Render again only when a customs sensor or the language changed: hass is replaced at every state change.
    const seen = [hass.language, ...Object.keys(hass.entities || {})
      .filter((id) => hass.entities[id] && hass.entities[id].platform === "customs").map((id) => hass.states[id])];
    if (this._seen && seen.length === this._seen.length && seen.every((s, i) => s === this._seen[i])) return;
    this._seen = seen;
    this._render();
  }

  _render() {
    if (!this._hass || !this.shadowRoot) return;
    this.shadowRoot.innerHTML = `<style>${STYLE}</style>${renderHtml(buildModel(this._hass), this._ui, lang(this._hass))}`;
    if (!this._listening) {
      this._listening = true;
      this.shadowRoot.addEventListener("click", (event) => this._click(event));
    }
  }

  async _call(key, domain, service, data) {
    this._ui.busy[key] = true;
    this._render();
    try {
      await this._hass.callService(domain, service, data);
    } catch (err) {
      // The Services error toast is HA's; the card only stops waiting.
      console.warn("customs-card:", domain, service, err);
    } finally {
      delete this._ui.busy[key];
      this._render();
    }
  }

  async _details(domain) {
    this._ui.details[domain] = { loading: true };
    this._render();
    try {
      const result = await this._hass.callWS({ type: "call_service", domain: "customs", service: "report",
        service_data: { domain }, return_response: true });
      const report = result && result.response && result.response.integrations && result.response.integrations[domain];
      this._ui.details[domain] = report ? { report } : { error: "no report" };
    } catch (err) {
      this._ui.details[domain] = { error: (err && err.message) || String(err) };
    }
    this._render();
  }

  _click(event) {
    const target = event.target.closest ? event.target.closest("[data-action]") : null;
    if (!target || target.disabled) return;
    const action = target.dataset.action;
    const arg = target.dataset.arg;
    const ui = this._ui;
    if (action === "toggle") {
      ui.open = ui.open === arg ? null : arg;
      if (ui.open) this._details(arg); else this._render();
    } else if (action === "review") {
      ui.open = null;
      this._call(`review:${arg}`, "customs", "mark_reviewed", { domain: arg });
    } else if (action === "unreview") {
      this._call(`unreview:${arg}`, "customs", "clear_review", { domain: arg });
    } else if (action === "toggle-reviewed") {
      ui.showReviewed = !ui.showReviewed;
      this._render();
    } else if (action === "skip") {
      this._call(`skip:${arg}`, "update", "skip", { entity_id: arg });
    } else if (action === "ask-install") {
      ui.confirm = arg;
      this._render();
    } else if (action === "install") {
      ui.confirm = null;
      this._call(`install:${arg}`, "update", "install", { entity_id: arg });
    } else if (action === "rescan") {
      ui.details = {};
      this._call("rescan", "customs", "scan", {});
    }
  }
}

if (typeof customElements !== "undefined" && !customElements.get("customs-card")) {
  customElements.define("customs-card", CustomsCard);
  window.customCards = window.customCards || [];
  window.customCards.push({ type: "customs-card", name: "Customs",
    description: "What needs a decision among your custom integrations and their updates.", documentationURL: "https://github.com/dasimon135/ha-customs" });
  console.info(`%c CUSTOMS-CARD %c ${CUSTOMS_CARD_VERSION} `, "background:#e9a23b;color:#1b1814;font-weight:700", "");
}

if (typeof module !== "undefined") {
  module.exports = { STRINGS, esc, lang, tr, safeUrl, buildModel, groupFindings, gaps, renderHtml };
}
