// The card's model and markup, under Node without a DOM: node --test tests_card/
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const card = require(path.join(__dirname, "..", "custom_components", "customs", "frontend", "customs-card.js"));

const HOSTILE = '<img src=x onerror="alert(1)">';

function sensor(entities, states, id, platform, attributes, state, device) {
  entities[id] = { entity_id: id, platform, device_id: device || null };
  states[id] = { entity_id: id, state: String(state), attributes };
}

function hass({ language = "en", name = "Spook" } = {}) {
  const entities = {};
  const states = {};
  const risk = (domain, score, review, extra = {}) => sensor(entities, states, `sensor.${domain}_risk`, "customs",
    { integration: domain, level: score >= 40 ? "high" : "low", findings: 3, review, capabilities: ["process_exec"],
      coverage_complete: true, ...extra }, score, `dev_${domain}`);
  risk("spook", 62, "pending", { coverage_complete: false });
  risk("watchman", 45, "changed");
  risk("hamcp", 100, "reviewed");
  risk("bbox", 0, "not_needed");
  sensor(entities, states, "sensor.madoka_update", "customs", { integration: "madoka", status: "audited",
    from_version: "v1", to_version: "v2", risky: false }, 0, "dev_madoka");
  sensor(entities, states, "sensor.pronote_update", "customs", { integration: "pronote", status: "audited",
    from_version: "2.9.1", to_version: "2.10.0", risky: true, update_entity: "update.pronote",
    compare_url: "https://github.com/o/r/compare/2.9.1...2.10.0", capabilities_added: ["raw_socket"] }, 30, "dev_pronote");
  sensor(entities, states, "sensor.idle_update", "customs", { integration: "bbox", status: "none" }, "unknown");
  sensor(entities, states, "sensor.other", "template", { integration: "x", level: "high" }, 99);
  const devices = { dev_spook: { name }, dev_pronote: { name: "Pronote", name_by_user: "Pronote (kids)" } };
  return { language, entities, states, devices };
}

const UI = { open: null, details: {}, busy: {}, confirm: null, showReviewed: true, title: null };

test("sections come from the customs sensors only", () => {
  const model = card.buildModel(hass());
  assert.equal(model.total, 4);
  assert.deepEqual(model.toReview.map((r) => r.domain), ["spook", "watchman"]);
  assert.deepEqual(model.reviewed.map((r) => r.domain), ["hamcp"]);
  assert.deepEqual(model.decide.map((u) => u.domain), ["pronote"]);
  assert.deepEqual(model.others.map((u) => u.domain), ["madoka"]);
  assert.equal(model.incomplete, 1);
});

test("an integration is named after its device, as the user renamed it", () => {
  const model = card.buildModel(hass());
  assert.equal(model.toReview[0].name, "Spook");
  assert.equal(model.decide[0].name, "Pronote (kids)");
  assert.equal(model.toReview[1].name, "watchman");
});

test("text from the audited code is escaped", () => {
  const ui = { ...UI, open: "spook",
    details: { spook: { report: { findings: [{ rule_id: "CODE030", severity: "HIGH", message: HOSTILE, file: HOSTILE, line: 3 }] } } } };
  const html = card.renderHtml(card.buildModel(hass({ name: HOSTILE })), ui, "en");
  assert.ok(!html.includes("<img"), html);
  assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"));
});

test("only a github.com link and an update entity are acted on", () => {
  const h = hass();
  Object.assign(h.states["sensor.pronote_update"].attributes, { compare_url: "javascript:alert(1)", update_entity: "script.wipe" });
  const [u] = card.buildModel(h).decide;
  assert.equal(u.compare, null);
  assert.equal(u.entity, null);
  const html = card.renderHtml(card.buildModel(h), UI, "en");
  assert.ok(!html.includes("javascript:"));
  assert.ok(!html.includes('data-action="skip"'));
});

test("a risky update offers compare, skip, and an install that asks first", () => {
  const html = card.renderHtml(card.buildModel(hass()), UI, "en");
  assert.ok(html.includes('href="https://github.com/o/r/compare/2.9.1...2.10.0"'));
  assert.ok(html.includes('data-action="skip" data-arg="update.pronote"'));
  assert.ok(html.includes('data-action="ask-install" data-arg="update.pronote"'));
  assert.ok(!html.includes('data-action="install"'));
  const asked = card.renderHtml(card.buildModel(hass()), { ...UI, confirm: "update.pronote" }, "en");
  assert.ok(asked.includes('data-action="install" data-arg="update.pronote"'));
});

test("an integration that changed since its review says so", () => {
  const html = card.renderHtml(card.buildModel(hass()), UI, "en");
  assert.ok(html.includes("Changed since your review"));
});

test("the card speaks French, and English for any other language", () => {
  assert.equal(card.lang({ language: "fr" }), "fr");
  assert.equal(card.lang({ language: "fr-CA" }), "fr");
  assert.equal(card.lang({ language: "de" }), "en");
  const fr = card.renderHtml(card.buildModel(hass()), UI, "fr");
  assert.ok(fr.includes("À revoir une fois"));
  assert.ok(fr.includes("lance des programmes"));
  assert.ok(fr.includes("Marquer comme revue") === false); // only inside an opened row
  const opened = card.renderHtml(card.buildModel(hass()), { ...UI, open: "spook", details: { spook: { report: { findings: [] } } } }, "fr");
  assert.ok(opened.includes("Marquer comme revue"));
});

test("both languages have the same keys", () => {
  const keys = (o, p = "") => Object.entries(o).flatMap(([k, v]) => (typeof v === "object" ? keys(v, `${p}${k}.`) : [`${p}${k}`])).sort();
  assert.deepEqual(keys(card.STRINGS.fr), keys(card.STRINGS.en));
});

test("an unknown capability is shown by its name, escaped", () => {
  const h = hass();
  h.states["sensor.spook_risk"].attributes.capabilities = ["<b>new</b>"];
  const html = card.renderHtml(card.buildModel(h), UI, "en");
  assert.ok(html.includes("&lt;b&gt;new&lt;/b&gt;"));
});

test("findings are grouped by rule, the worst first", () => {
  const groups = card.groupFindings({ findings: [
    { rule_id: "NET010", severity: "INFO", message: "contacts host a" },
    { rule_id: "CODE030", severity: "HIGH", message: "names secrets.yaml", file: "a.py", line: 1 },
    { rule_id: "CODE030", severity: "HIGH", message: "names secrets.yaml", file: "b.py", line: 2 },
  ] });
  assert.deepEqual(groups.map((g) => [g.rule, g.count]), [["CODE030", 2], ["NET010", 1]]);
});

test("what the audit did not read is listed", () => {
  assert.deepEqual(card.gaps("en", { coverage: { not_read: ["x.py"], javascript: 720, binaries: 0 } }),
    ["1 file(s) not read", "720 JavaScript/HTML file(s) not analysed"]);
});

test("without any customs sensor the card says so", () => {
  const html = card.renderHtml(card.buildModel({ entities: {}, states: {} }), UI, "en");
  assert.ok(html.includes("not set up"));
});
