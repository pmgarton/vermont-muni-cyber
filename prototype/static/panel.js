/* Selection panel for the Municipal Cybersecurity Dashboard.
   Filters the notices already on the page. Makes no network requests; the
   viewer's choices stay in this browser and are stored only if asked. */
(function () {
  "use strict";
  var dataNode = document.getElementById("panel-data");
  var panel = document.getElementById("choose");
  if (!dataNode || !panel) { return; }
  var cfg;
  try { cfg = JSON.parse(dataNode.textContent); } catch (e) { return; }
  if (!cfg || !cfg.categories || !cfg.categories.length || !cfg.presets || !cfg.presets.length) { return; }

  var KEY = "vtmcd-choices-v1";
  var LIMIT = cfg.display_limit || 10;
  // Lookup tables without inherited names, so "constructor" is never an ID.
  function has(obj, key) { return typeof key === "string" && Object.prototype.hasOwnProperty.call(obj, key); }
  var catById = Object.create(null);
  cfg.categories.forEach(function (c) {
    c.makerById = Object.create(null);
    c.makers.forEach(function (m) { c.makerById[m.id] = m; });
    catById[c.id] = c;
  });
  var presetById = Object.create(null);
  cfg.presets.forEach(function (p) { presetById[p.id] = p; });

  // Each notice and its category/maker tags, read once.
  var cards = Array.prototype.slice.call(document.querySelectorAll("article.card[data-tags]")).map(function (node) {
    return {
      node: node,
      ai: node.getAttribute("data-ai") === "1",
      tags: (node.getAttribute("data-tags") || "").split(" ").filter(Boolean).map(function (t) {
        var parts = t.split("/");
        return { cat: parts[0], maker: parts[1] || "" };
      }),
      why: node.querySelector(".why-match"),
      title: (node.querySelector(".c-head") || node).textContent,
      tier: Number(node.getAttribute("data-tier")) || 0
    };
  });

  var state = {};          // category id -> {maker id: true}
  var presetId = "essentials";
  var showAll = false;
  var copyArea = null;
  var touched = false;     // the viewer has chosen equipment, so no suggestion replaces it
  var copySeq = 0;         // invalidates a pending clipboard callback after any change

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (text) { node.textContent = text; }
    return node;
  }
  function count(obj) { return obj ? Object.keys(obj).length : 0; }
  function allMakers(catId) {
    var set = {};
    catById[catId].makers.forEach(function (m) { set[m.id] = true; });
    return set;
  }
  function applyPreset(id) {
    var preset = presetById[id];
    if (!preset) { return false; }
    state = {};
    preset.categories.forEach(function (catId) { if (has(catById, catId)) { state[catId] = allMakers(catId); } });
    presetId = id;
    return true;
  }
  function presetMatches(p) {
    var wanted = {};
    p.categories.forEach(function (c) { if (has(catById, c)) { wanted[c] = true; } });
    return cfg.categories.every(function (c) {
      var chosen = count(state[c.id]);
      return wanted[c.id] ? chosen === c.makers.length : chosen === 0;
    });
  }
  // After a manual change: keep the current preset if the choices still equal
  // it (Large and Not sure can hold the same kinds), else the first match.
  function recomputePreset() {
    if (presetById[presetId] && presetMatches(presetById[presetId])) { return; }
    var found = cfg.presets.filter(presetMatches)[0];
    presetId = found ? found.id : "custom";
  }

  // Storage: used only when the viewer ticks Remember. A record is created
  // only by that explicit opt-in; later changes update it only while it still
  // exists, so Forget in another tab cannot be undone by this tab.
  // "missing", "present" or "error" (storage could not be read).
  function storedState() {
    try { return window.localStorage.getItem(KEY) === null ? "missing" : "present"; } catch (e) { return "error"; }
  }
  function rawSaved() {
    try { return window.localStorage.getItem(KEY); } catch (e) { return null; }
  }
  function readSaved() {
    var raw = rawSaved();
    if (!raw) { return null; }
    var saved;
    try { saved = JSON.parse(raw); } catch (e) { return null; }
    if (!saved || typeof saved !== "object" || Array.isArray(saved) || saved.v !== 1 || typeof saved.preset !== "string") {
      return null;
    }
    if (saved.preset !== "custom") {
      return has(presetById, saved.preset) ? { preset: saved.preset } : null;   // re-read from today's catalogue
    }
    var source = saved.state;
    if (!source || typeof source !== "object" || Array.isArray(source)) { return { invalid: true }; }
    var keys = Object.keys(source);
    if (!keys.length) { return { state: {} }; }   // the viewer deliberately chose nothing
    var chosen = {};
    keys.forEach(function (catId) {
      if (!has(catById, catId) || !Array.isArray(source[catId])) { return; }
      var c = catById[catId], makers = {};
      source[catId].forEach(function (m) { if (has(c.makerById, m)) { makers[m] = true; } });
      if (count(makers)) { chosen[catId] = makers; }
    });
    // Saved equipment that is no longer listed: start from Not sure and say so.
    return count(chosen) ? { state: chosen } : { invalid: true };
  }
  // Returns true when the choices were written.
  function save(explicit) {
    if (!remember.checked) { return false; }
    if (!explicit && storedState() !== "present") { return false; }   // removed elsewhere, or unreadable: do not recreate
    var out = {};
    Object.keys(state).forEach(function (c) { out[c] = Object.keys(state[c]); });
    var record = { v: 1, preset: presetId, catalogue: cfg.catalogue_version || "", state: presetId === "custom" ? out : {} };
    try {
      var text = JSON.stringify(record);
      window.localStorage.setItem(KEY, text);
      return window.localStorage.getItem(KEY) === text;
    } catch (e) { return false; }
  }
  function forget() {
    try { window.localStorage.removeItem(KEY); return window.localStorage.getItem(KEY) === null; }
    catch (e) { return false; }
  }

  // Build the panel.
  panel.hidden = false;
  if (cfg.run_catalogue_version && cfg.catalogue_version && cfg.run_catalogue_version !== cfg.catalogue_version) {
    panel.appendChild(el("p", { "class": "warn" },
      "The equipment list differs from the one used for the latest refresh. Some choices may have incomplete " +
      "coverage until the next successful refresh."));
  }
  var presetBox = el("fieldset", { "class": "presets" });
  presetBox.appendChild(el("legend", {}, "Start from"));
  var presetInputs = {};
  cfg.presets.forEach(function (p) {
    var label = el("label", { "class": "preset" });
    var input = el("input", { type: "radio", name: "preset", value: p.id });
    input.addEventListener("change", function () {
      touched = true;
      if (input.checked) { applyPreset(p.id); showAll = false; update({ saveNow: true }); }
    });
    presetInputs[p.id] = input;
    label.appendChild(input);
    label.appendChild(document.createTextNode(" " + p.name));
    if (p.description) { label.appendChild(el("span", { "class": "small block" }, p.description)); }
    presetBox.appendChild(label);
  });
  var customNote = el("p", { "class": "small", hidden: "hidden" }, "Using your own choices (no preset matches them).");
  presetBox.appendChild(customNote);
  panel.appendChild(presetBox);

  var catBox = el("fieldset", { "class": "cats" });
  catBox.appendChild(el("legend", {}, "Kinds of equipment your office uses"));
  var catInputs = {}, makerInputs = {}, makerSummaries = {};
  cfg.categories.forEach(function (c) {
    var wrap = el("div", { "class": "cat" });
    var label = el("label");
    var input = el("input", { type: "checkbox", value: c.id });
    input.addEventListener("change", function () {
      touched = true;
      // Partly chosen or not chosen: choose every maker. Fully chosen: clear.
      if (count(state[c.id]) === c.makers.length) { delete state[c.id]; } else { state[c.id] = allMakers(c.id); }
      showAll = false; update({ saveNow: true });
    });
    catInputs[c.id] = input;
    label.appendChild(input);
    label.appendChild(document.createTextNode(" " + c.name));
    wrap.appendChild(label);
    var det = el("details", { "class": "makers" });
    var sum = el("summary");
    makerSummaries[c.id] = sum;
    det.appendChild(sum);
    var group = el("div", { role: "group", "aria-label": "Makers of " + c.name });
    makerInputs[c.id] = {};
    c.makers.forEach(function (m) {
      var ml = el("label", { "class": "maker" });
      var mi = el("input", { type: "checkbox", value: m.id });
      mi.addEventListener("change", function () {
        touched = true;
        if (mi.checked) { state[c.id] = state[c.id] || {}; state[c.id][m.id] = true; }
        else if (state[c.id]) { delete state[c.id][m.id]; if (!count(state[c.id])) { delete state[c.id]; } }
        showAll = false; update({ saveNow: true });
      });
      makerInputs[c.id][m.id] = mi;
      ml.appendChild(mi);
      ml.appendChild(document.createTextNode(" " + m.name));
      ml.appendChild(el("span", { "class": "small" }, m.direct ? " (its own advisories are read)" :
        " (relies on CISA and MS-ISAC)"));
      group.appendChild(ml);
    });
    det.appendChild(group);
    wrap.appendChild(det);
    catBox.appendChild(wrap);
  });
  panel.appendChild(catBox);

  var optional = (cfg.optional_any_size || []).filter(function (c) { return catById[c]; });
  if (optional.length) {
    var leaving = cfg.presets.filter(function (p) {
      return p.id !== "essentials" && optional.every(function (c) { return p.categories.indexOf(c) < 0; });
    }).map(function (p) { return p.name; });
    if (leaving.length) {
      panel.appendChild(el("p", { "class": "small" }, leaving.join(" and ") + " leave out " +
        optional.map(function (c) { return catById[c].name; }).join(" and ") +
        ", which depend on the office rather than its size. Tick them if your office uses them."));
    }
  }

  var actions = el("div", { "class": "actions" });
  var rememberLabel = el("label");
  var remember = el("input", { type: "checkbox", id: "remember" });
  rememberLabel.appendChild(remember);
  rememberLabel.appendChild(document.createTextNode(" Remember my choices on this device"));
  var forgetButton = el("button", { type: "button" }, "Forget my choices");
  var copyButton = el("button", { type: "button" }, "Copy these notices");
  actions.appendChild(rememberLabel);
  actions.appendChild(forgetButton);
  panel.appendChild(actions);
  // About remembering, seen in both views. The status area is always there, so
  // that screen readers announce a message when it appears inside.
  var said = el("p", { "class": "note", hidden: "hidden" });
  var saidBox = el("div", { role: "status" });
  saidBox.appendChild(said);
  panel.appendChild(saidBox);
  function say(text) { said.textContent = text; said.hidden = !text; }
  panel.appendChild(el("p", { "class": "small" }, "Your choices stay in this browser. They are never sent to the server; " +
    "\"Remember\" keeps them in this browser's storage until you choose \"Forget my choices\"."));
  var status = el("p", { "class": "ok", role: "status", "aria-live": "polite" });
  // The result line stays visible when the equipment choices are folded away.
  var statusBox = document.getElementById("panel-status") || panel;
  statusBox.appendChild(status);
  var coverage = el("p", { "class": "small" });
  statusBox.appendChild(coverage);
  var tools = document.getElementById("advanced-tools") || panel;
  tools.appendChild(copyButton);

  var moreButton = el("button", { type: "button", "class": "more", hidden: "hidden" });
  var list = document.getElementById("notice-list");
  if (list) { list.appendChild(moreButton); }
  moreButton.addEventListener("click", function () {
    showAll = !showAll;
    var firstNew = update({});
    if (showAll && firstNew) { firstNew.setAttribute("tabindex", "-1"); firstNew.focus(); }
  });

  remember.addEventListener("change", function () {
    if (remember.checked) {
      if (save(true)) { update({ prefix: "Your choices will be remembered on this device." }); }
      else {
        remember.checked = false;
        update({ prefix: "This browser did not let the page store your choices, so they will not be remembered." +
          (storedState() !== "missing" ? " Choices saved earlier may still be stored; use \"Forget my choices\" to remove them." : "") });
      }
    }
    else { var ok = forget(); update({ prefix: ok ? "Your choices will no longer be remembered." :
      "Your saved choices could not be removed from this browser's storage." }); }
  });
  forgetButton.addEventListener("click", function () {
    var ok = forget();
    remember.checked = false;
    touched = true;
    applyPreset("essentials");
    showAll = false;
    update({ prefix: ok ? "Your saved choices have been removed from this browser." :
      "Your saved choices could not be removed from this browser's storage; clear this site's data in the browser settings." });
  });
  copyButton.addEventListener("click", copyForProvider);
  // Forget (or cleared site data) in another tab stops this tab remembering.
  window.addEventListener("storage", function (e) {
    if ((e.key === KEY && e.newValue === null) || e.key === null) {
      if (remember.checked) { remember.checked = false; update({ prefix: "Your saved choices were removed in another tab." }); }
    }
  });

  function hitsOf(card) {
    return card.tags.filter(function (t) { return state[t.cat] && state[t.cat][t.maker]; });
  }
  function label(tag) {
    var c = catById[tag.cat];
    if (!c) { return tag.cat + ": " + tag.maker; }
    return c.name + ": " + (c.makerById[tag.maker] ? c.makerById[tag.maker].name : tag.maker);
  }
  function removeCopyArea() {
    copySeq += 1;
    if (copyArea && copyArea.parentNode) { copyArea.parentNode.removeChild(copyArea); }
    copyArea = null;
  }

  // The first chosen equipment a bulletin names, and who looks after it.
  function mainTag(card) {
    var hits = hitsOf(card), best = null;
    cfg.categories.some(function (c) { best = hits.filter(function (t) { return t.cat === c.id; })[0] || null; return best; });
    return best || card.tags[0] || { cat: "", maker: "" };
  }
  function wordingOf(tag) { return (catById[tag.cat] || cfg).wording; }

  // What the easy view needs: each matching bulletin under the first chosen
  // equipment it names, and the chosen kinds with no bulletins.
  function tellEasyView(matched, everything) {
    var used = Object.create(null);
    var items = [];
    matched.forEach(function (card) {
      hitsOf(card).forEach(function (t) { used[t.cat] = true; });
      var tag = mainTag(card);
      var c = catById[tag.cat], m = c && c.makerById[tag.maker];
      items.push({ node: card.node, title: card.title, tier: card.tier, cat: tag.cat, key: tag.cat + "/" + tag.maker,
        category: c ? c.name : "Other equipment", maker: m ? m.name : (tag.maker || "other products"), ask: m ? m.ask : (tag.maker || "these products"), wording: wordingOf(tag),
        specific: !everything && !!c && count(state[tag.cat]) < c.makers.length });
    });
    var handled = document.querySelector("details.handled");
    document.dispatchEvent(new CustomEvent("vtmcd:matched", { detail: { items: items, everything: everything,
      any: everything || count(state) > 0, handled: handled ? Number(handled.getAttribute("data-count")) || 0 : 0,
      clear: cfg.categories.filter(function (c) { return state[c.id] && !used[c.id]; }).map(function (c) { return c.name; }) } }));
  }
  document.addEventListener("vtmcd:show-card", function (e) {
    if (e.detail.node.hidden) { showAll = true; update({}); }
    e.detail.node.setAttribute("tabindex", "-1");
    e.detail.node.focus();
  });
  // The assessment's town size suggests a starting point until the viewer chooses.
  document.addEventListener("vtmcd:levels", function (e) {
    var want = e.detail.preset || "essentials";
    if (touched || remember.checked || !has(presetById, want) || want === presetId) { return; }
    applyPreset(want); showAll = false;
    update({ prefix: e.detail.preset ? "Equipment is set from your town's size; change it above if needed." : "" });
  });

  // Returns the first notice revealed by "Show all", for focus.
  function update(opts) {
    opts = opts || {};
    removeCopyArea();
    recomputePreset();
    Object.keys(presetInputs).forEach(function (id) { presetInputs[id].checked = (id === presetId); });
    customNote.hidden = presetId !== "custom";
    cfg.categories.forEach(function (c) {
      var chosen = count(state[c.id]);
      catInputs[c.id].checked = chosen > 0;
      catInputs[c.id].indeterminate = chosen > 0 && chosen < c.makers.length;
      c.makers.forEach(function (m) { makerInputs[c.id][m.id].checked = !!(state[c.id] && state[c.id][m.id]); });
      makerSummaries[c.id].textContent = "Makers of " + c.name + ": " + (chosen === 0 ? "none chosen" :
        (chosen === c.makers.length ? "all " + chosen : chosen + " of " + c.makers.length));
    });
    var everything = presetId === "essentials";
    var matched = [];
    cards.forEach(function (card) {
      var hits = hitsOf(card);
      if (card.why) {
        card.why.textContent = hits.length ? "It matches what you chose: " + hits.map(label).join("; ") + "." :
          (everything ? "You chose to see everything." : "");
      }
      if (hits.length || everything) { matched.push(card); }
    });
    cards.forEach(function (card) { card.node.hidden = true; card.node.removeAttribute("tabindex"); });
    matched.forEach(function (card, i) { card.node.hidden = !(showAll || i < LIMIT); });
    var message;
    if (!count(state) && !everything) {
      status.className = "warn";
      message = "Nothing is ticked, so no notices are shown. Tick at least one kind of equipment, or start from a preset.";
    } else if (!matched.length) {
      status.className = "warn";
      message = "None of this period's notices concern the equipment you chose. That is not a guarantee: " +
        "keep everything up to date, and see every notice with \"Start from: Not sure\".";
    } else {
      status.className = "ok";
      var shown = showAll ? matched.length : Math.min(matched.length, LIMIT);
      message = "Showing " + shown + " of " + matched.length + " notice" + (matched.length === 1 ? "" : "s") +
        " for your choices, most urgent first.";
    }
    status.textContent = message;
    say(opts.prefix || "");
    var summary = document.querySelector("#choose-wrap > summary");
    if (summary) {
      summary.textContent = "Choose your equipment (now: " + (presetId === "custom" ? "your own choices" :
        (everything ? "everything" : presetById[presetId].name)) + ")";
    }
    var indirect = Object.keys(state).some(function (c) {
      return Object.keys(state[c]).some(function (m) { return catById[c].makerById[m] && !catById[c].makerById[m].direct; });
    });
    coverage.textContent = indirect ?
      "For makers marked \"relies on CISA and MS-ISAC\", a serious flaw that is not yet known to be exploited, " +
      "or not rated High for small governments by MS-ISAC, may not appear here." : "";
    if (matched.length > LIMIT) {
      moreButton.hidden = false;
      moreButton.textContent = showAll ? "Show only the " + LIMIT + " most urgent" : "Show all " + matched.length + " notices for your choices";
    } else {
      moreButton.hidden = true;
    }
    if (opts.saveNow && remember.checked && !save(false)) {
      remember.checked = false;
      say(storedState() === "missing" ? "Your saved choices were removed, so changes are no longer remembered." :
        "Your latest choices could not be stored, so they are no longer remembered. Choices saved earlier may still " +
        "be stored; use \"Forget my choices\" to remove them.");
    }
    tellEasyView(matched, everything);
    return matched.length > LIMIT ? matched[LIMIT].node : null;
  }

  function copyForProvider() {
    var visible = cards.filter(function (card) { return !card.node.hidden; });
    if (!visible.length) { status.textContent = "There are no notices on screen to copy."; return; }
    var lines = [
      "Security notices from the Municipal Cybersecurity Dashboard (prototype), from public advisories.",
      "Items marked [AI summary] were written by an AI model and not reviewed by a person; items marked",
      "[original advisory title] have no summary. Please check the sources.",
      ""
    ];
    visible.forEach(function (card, i) {
      function text(sel) { var n = card.node.querySelector(sel); return n ? n.textContent.replace(/\s+/g, " ").trim() : ""; }
      lines.push((i + 1) + ". " + (card.ai ? "[AI summary] " : "[original advisory title] ") + text(".c-head") +
        " (" + text(".urgency") + ")");
      lines.push("For: " + wordingOf(mainTag(card)).who);
      if (text(".c-todo")) { lines.push("What to do: " + text(".c-todo")); }
      if (text(".c-tech")) { lines.push("Technical: " + text(".c-tech")); }
      if (text(".c-ids")) { lines.push("Identifiers: " + text(".c-ids")); }
      Array.prototype.forEach.call(card.node.querySelectorAll(".c-links a"), function (a) { lines.push(a.getAttribute("href")); });
      lines.push("");
    });
    var output = lines.join("\n");
    removeCopyArea();
    var mySeq = copySeq;
    var noun = visible.length + " notice" + (visible.length === 1 ? "" : "s");
    function done() {
      if (mySeq !== copySeq) { return; }
      status.textContent = "Copied " + noun + ". Paste them into an email. Each says who it is for.";
    }
    function fallback() {
      if (mySeq !== copySeq) { return; }    // the choices changed since Copy was pressed
      removeCopyArea();
      mySeq = copySeq;
      copyArea = el("textarea", { "class": "copy-area", readonly: "readonly", "aria-label": "Notices to copy" });
      copyArea.value = output;
      tools.appendChild(copyArea);
      copyArea.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      if (ok) { removeCopyArea(); mySeq = copySeq; done(); }
      else { copyArea.focus(); status.textContent = "Copying is blocked in this browser. The " + noun + " are selected in the box below: copy them by hand."; }
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(output).then(done, fallback);
    } else { fallback(); }
  }

  // Start: saved choices if the viewer asked to remember them, else the essentials.
  var saved = readSaved();
  if (saved && saved.preset) { applyPreset(saved.preset); remember.checked = true; update({}); }
  else if (saved && saved.state) { state = saved.state; presetId = "custom"; remember.checked = true; recomputePreset(); update({}); }
  else if (saved && saved.invalid) {
    applyPreset("essentials");
    update({ prefix: "Your saved choices could not be used (the equipment they name is no longer listed), so the page started from Not sure. Use \"Forget my choices\" to remove them." });
  }
  else { applyPreset("essentials"); update({}); }
})();
