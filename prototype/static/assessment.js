/* Assessment and next steps for the Municipal Cybersecurity Dashboard.
   Fixed rules only: no AI and no network requests. Answers stay in this
   browser and are stored only if the viewer asks. */
(function () {
  "use strict";
  var dataNode = document.getElementById("assessment-data");
  var form = document.getElementById("assessment");
  var results = document.getElementById("results");
  if (!dataNode || !form || !results) { return; }
  var cfg;
  try { cfg = JSON.parse(dataNode.textContent); } catch (e) { return; }
  if (!cfg || !cfg.pillars || !cfg.pillars.length) { return; }

  var KEY = "vtmcd-assessment-v1";
  var UNSURE = "unsure";
  var answers = Object.create(null);      // question id -> option id, or "unsure"
  var questionById = Object.create(null);
  cfg.about.forEach(function (q) { questionById[q.id] = q; });
  cfg.pillars.forEach(function (p) {
    p.questions.forEach(function (q) { questionById[q.id] = q; });
    if (p.extra) { questionById[p.extra.id] = p.extra; }
  });

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (text) { node.textContent = text; }
    return node;
  }
  function send(name, detail) { document.dispatchEvent(new CustomEvent(name, { detail: detail })); }
  function option(id) {
    var q = questionById[id];
    return q ? q.options.filter(function (o) { return o.id === answers[id]; })[0] : null;
  }
  // The highest level this answer allows; null for "not sure", undefined when unanswered.
  function cap(id) {
    if (answers[id] === undefined) { return undefined; }
    if (answers[id] === UNSURE) { return null; }
    var o = option(id);
    return o ? o.cap : undefined;
  }
  function helper(text) {
    var o = option("it_who");
    var it = o ? o.it : "your IT provider";
    return text.replace(/^\{it\}/, it.charAt(0).toUpperCase() + it.slice(1)).replace(/\{it\}/g, it);
  }

  // ---- Scoring. A pillar is at the lowest level any of its answers allows.
  function score(p) {
    var caps = p.questions.map(function (q) { return cap(q.id); });
    var known = caps.filter(function (c) { return typeof c === "number"; });
    var lowest = known.length ? Math.min.apply(null, known) : null;
    var out = { pillar: p, level: null, status: "known", step: null, partial: false };
    if (lowest !== 0) {
      if (caps.indexOf(undefined) >= 0) { out.status = "unanswered"; return out; }
      if (caps.indexOf(null) >= 0) { out.status = "unsure"; return out; }
    }
    out.level = lowest;
    if (p.raise_with && lowest >= 1) {     // .gov Level 2 rests on the email answer
      var other = cap(p.raise_with.question);
      var met = typeof other === "number" && other >= p.raise_with.min;
      out.level = met ? Math.max(lowest, p.raise_with.to) : 1;
    }
    // "Part way" only when another answer is better than that question's lowest one.
    out.partial = out.level === 0 && p.questions.some(function (q) {
      return cap(q.id) > Math.min.apply(null, q.options.map(function (o) { return o.cap; }));
    });
    if (out.level < 3) {
      var limiting = p.questions.filter(function (q) { return cap(q.id) === lowest; })[0];
      out.step = limiting.steps[String(out.level + 1)] || null;
    }
    return out;
  }
  function scoreAll() { return cfg.pillars.map(score); }
  // Level 0 first, led by the "this week" pillars; then the pillars' own order.
  function topActions(scores) {
    return scores.filter(function (s) {
      return s.level !== null && s.step && !(s.pillar.raise_with && s.level === 1);
    }).map(function (s) {
      return { s: s, key: [s.level, s.level === 0 && s.pillar.first ? s.pillar.first : 99, cfg.pillars.indexOf(s.pillar)] };
    }).sort(function (a, b) {
      return a.key[0] - b.key[0] || a.key[1] - b.key[1] || a.key[2] - b.key[2];
    }).slice(0, cfg.top_actions).map(function (x) { return x.s; });
  }
  function levelText(s) {
    if (s.status === "unanswered") { return "Not answered yet"; }
    if (s.status === "unsure") { return "Not confirmed"; }
    return "Level " + s.level + " of 3" + (s.partial ? " (part way to Level 1)" : "");
  }

  // ---- Storage: created only by an explicit tick, never recreated after removal.
  function stored() { try { return window.localStorage.getItem(KEY); } catch (e) { return null; } }
  function save(explicit) {
    if (!remember.checked || (!explicit && stored() === null)) { return false; }
    try {
      var text = JSON.stringify({ v: 1, version: cfg.version, answers: answers });
      window.localStorage.setItem(KEY, text);
      return window.localStorage.getItem(KEY) === text;
    } catch (e) { return false; }
  }
  function forget() {
    try { window.localStorage.removeItem(KEY); return window.localStorage.getItem(KEY) === null; } catch (e) { return false; }
  }
  function restore() {
    var raw = stored(), saved;
    if (!raw) { return ""; }
    try { saved = JSON.parse(raw); } catch (e) { return "invalid"; }
    if (!saved || saved.v !== 1 || saved.version !== cfg.version || !saved.answers || typeof saved.answers !== "object") { return "invalid"; }
    Object.keys(saved.answers).forEach(function (id) {
      var q = questionById[id], value = saved.answers[id];
      if (q && (value === UNSURE || q.options.some(function (o) { return o.id === value; }))) { answers[id] = value; }
    });
    return Object.keys(answers).length ? "ok" : "invalid";
  }

  // ---- Questions, one phase at a time.
  var stage = 0;
  var stages = cfg.phases.map(function (ph, i) {
    var items = i === 0 ? cfg.about.map(function (q) { return { q: q }; }) : [];
    cfg.pillars.filter(function (p) { return p.phase === ph.id; }).forEach(function (p) {
      p.questions.forEach(function (q) { items.push({ q: q, pillar: p }); });
      if (p.extra) { items.push({ q: p.extra, pillar: p, extra: true }); }
    });
    return { phase: ph, items: items };
  });
  function shown(item) {
    if (!item.extra) { return true; }
    var c = cap(item.q.show_if.question);
    return typeof c === "number" && c >= item.q.show_if.min;
  }
  // Follow-up questions are left out, so that the total is the same for every town.
  function counted() {
    var all = [];
    stages.forEach(function (s) { s.items.forEach(function (i) { if (!i.extra) { all.push(i.q.id); } }); });
    return { total: all.length, done: all.filter(function (id) { return answers[id] !== undefined; }).length };
  }

  form.hidden = false;
  var progress = el("p", { "class": "small", role: "status" });
  var bar = el("progress", { max: "1", value: "0", "aria-label": "Questions answered" });
  var stageBox = el("div");
  var tools = el("div", { "class": "actions" });
  var back = el("button", { type: "button" }, "Back");
  var next = el("button", { type: "button", "class": "primary" }, "Next");
  tools.appendChild(back); tools.appendChild(next);
  // The status area is always there, so that screen readers announce a message when it appears inside.
  var note = el("p", { "class": "warn", hidden: "hidden" });
  var noteBox = el("div", { role: "status" });
  noteBox.appendChild(note);
  var keep = el("div", { "class": "actions" });
  var rememberLabel = el("label");
  var remember = el("input", { type: "checkbox", id: "remember-answers" });
  rememberLabel.appendChild(remember);
  rememberLabel.appendChild(document.createTextNode(" Remember my answers on this device"));
  var clear = el("button", { type: "button" }, "Clear my answers");
  keep.appendChild(rememberLabel); keep.appendChild(clear);
  [progress, bar, stageBox, tools, noteBox, keep,
    el("p", { "class": "small" }, "Your answers stay in this browser. They are not sent to the State or anyone else, and they are kept " +
      "after you close the page only if you tick \"Remember\". Do not tick it on a shared computer: your answers describe the town's weak points.")
  ].forEach(function (n) { form.appendChild(n); });

  function say(text) { note.textContent = text; note.hidden = !text; }
  function showProgress() {
    var c = counted();
    progress.textContent = "Part " + (stage + 1) + " of " + stages.length + ": " + stages[stage].phase.name + ". " + c.done + " of " + c.total + " questions answered.";
    bar.setAttribute("max", String(c.total)); bar.setAttribute("value", String(c.done));
  }
  function drawQuestion(item) {
    var q = item.q;
    var set = el("fieldset", { "class": "question", "data-question": q.id });
    set.appendChild(el("legend", {}, q.text));
    if (q.help) { set.appendChild(el("p", { "class": "small" }, q.help)); }
    q.options.concat([{ id: UNSURE, text: "I'm not sure" }]).forEach(function (o) {
      var label = el("label", { "class": "answer" });
      var input = el("input", { type: "radio", name: "q-" + q.id, value: o.id });
      input.checked = answers[q.id] === o.id;
      input.addEventListener("change", function () {
        answers[q.id] = o.id;
        var extra = stages[stage].items.filter(function (i) { return i.extra && i.q.show_if.question === q.id; })[0];
        if (extra) {
          var box = stageBox.querySelector('[data-question="' + extra.q.id + '"]');
          if (box) { box.hidden = !shown(extra); }
          if (!shown(extra)) { delete answers[extra.q.id]; }
        }
        if (remember.checked && !save(false)) { remember.checked = false; say("Your answers could not be saved, so they are no longer remembered."); }
        showProgress(); drawResults();
      });
      label.appendChild(input);
      label.appendChild(document.createTextNode(" " + o.text));
      set.appendChild(label);
    });
    set.hidden = !shown(item);
    return set;
  }
  function drawStage(focus) {
    stageBox.textContent = "";
    var s = stages[stage];
    var heading = el("h3", { tabindex: "-1" }, "Part " + (stage + 1) + ": " + s.phase.name);
    stageBox.appendChild(heading);
    stageBox.appendChild(el("p", { "class": "small" }, s.phase.focus));
    s.items.forEach(function (item) { stageBox.appendChild(drawQuestion(item)); });
    back.hidden = stage === 0;
    next.textContent = stage === stages.length - 1 ? "See my next steps" : "Next";
    showProgress();
    if (focus) { heading.focus(); }
  }
  back.addEventListener("click", function () { stage -= 1; drawStage(true); });
  next.addEventListener("click", function () {
    if (stage < stages.length - 1) { stage += 1; drawStage(true); } else { send("vtmcd:go", { step: 2 }); }
  });
  remember.addEventListener("change", function () {
    if (remember.checked) {
      if (save(true)) { say("Your answers will be remembered on this device."); }
      else { remember.checked = false; say("This browser did not let the page store your answers."); }
    } else { say(forget() ? "Your answers will no longer be remembered." : "Your saved answers could not be removed. Clear this site's data in the browser settings."); }
  });
  clear.addEventListener("click", function () {
    var ok = forget();
    answers = Object.create(null); remember.checked = false; stage = 0;
    drawStage(true); drawResults();
    say(ok ? "Your answers have been cleared." : "Your saved answers could not be removed. Clear this site's data in the browser settings.");
  });
  window.addEventListener("storage", function (e) {
    if ((e.key === KEY && e.newValue === null) || e.key === null) { remember.checked = false; }
  });

  // ---- Results.
  function meter(s) {
    var box = el("span", { "class": "meter", "aria-hidden": "true" });
    for (var i = 1; i <= 3; i++) { box.appendChild(el("span", { "class": s.level !== null && s.level >= i ? "on" : "" })); }
    return box;
  }
  function facts(step) {
    var list = el("ul", { "class": "facts" });
    [["Effort", step.effort], ["Cost", step.cost], ["Who", helper(step.who)]].forEach(function (f) {
      var li = el("li"); li.appendChild(el("strong", {}, f[0] + ": ")); li.appendChild(document.createTextNode(f[1])); list.appendChild(li);
    });
    return list;
  }
  function askItems(scores) {
    var items = [];
    cfg.pillars.forEach(function (p) {
      p.questions.forEach(function (q) { if (answers[q.id] === UNSURE) { items.push(q.ask); } });
    });
    return items;
  }
  // Above the bulletins: a missing second step at sign-in matters whatever the bulletins say.
  function drawSigninNote(scores) {
    var box = document.getElementById("signin-note"), note = cfg.signin_note;
    if (!box || !note) { return; }
    box.textContent = "";
    box.hidden = !scores.some(function (s) { return s.pillar.id === note.pillar && s.level === 0; });
    if (box.hidden) { return; }
    var p = el("p", {}, note.text + " ");
    p.appendChild(el("a", { href: note.url, target: "_blank", rel: "noopener noreferrer" }, note.source + " (opens in a new tab)"));
    var button = el("button", { type: "button" }, note.button);
    button.addEventListener("click", function () {
      var det = results.querySelector('[data-pillar="' + note.pillar + '"]');
      send("vtmcd:go", { step: 2, focus: !det });
      if (det) { det.open = true; det.querySelector("summary").focus(); }
    });
    box.appendChild(p); box.appendChild(button);
  }
  function drawResults() {
    var scores = scoreAll();
    var levels = {};
    scores.forEach(function (s) { levels[s.pillar.id] = { level: s.level, status: s.status, name: s.pillar.name }; });
    drawSigninNote(scores);
    var size = option("size");
    send("vtmcd:levels", { levels: levels, preset: size ? size.preset : "" });

    results.textContent = "";
    results.hidden = false;
    var known = scores.filter(function (s) { return s.level !== null; });
    if (!known.length && !askItems(scores).length) {
      results.appendChild(el("p", { "class": "note" }, "Answer the questions in step 1 to see where the town stands and what to do first."));
      return;
    }
    var left = scores.filter(function (s) { return s.status === "unanswered"; }).length;
    if (left) { results.appendChild(el("p", { "class": "warn" }, left + (left === 1 ? " area is" : " areas are") + " not answered yet, so this list may change.")); }

    var top = topActions(scores);
    if (top.length) {
      results.appendChild(el("h3", {}, "Do these first"));
      var list = el("ol", { "class": "top" });
      top.forEach(function (s) {
        var li = el("li");
        li.appendChild(el("strong", { "class": "do" }, helper(s.step["do"])));
        li.appendChild(el("p", { "class": "small" }, s.pillar.why + " This moves " + s.pillar.name + " from Level " + s.level + " toward Level " + (s.level + 1) + "."));
        li.appendChild(facts(s.step));
        list.appendChild(li);
      });
      results.appendChild(list);
    } else if (known.length === scores.length) {
      results.appendChild(el("p", { "class": "ok" }, "Every area is at the top level. Repeat the assessment each year."));
    }

    var tips = cfg.pillars.filter(function (p) { return p.extra && answers[p.extra.id] === p.extra.tip_for; });
    tips.forEach(function (p) { results.appendChild(el("p", { "class": "note" }, "Also: " + p.extra.tip)); });

    var asks = askItems(scores);
    if (asks.length) {
      var o = option("it_who");
      results.appendChild(el("h3", {}, "Questions to ask " + (o ? o.it : "your IT provider")));
      results.appendChild(el("p", { "class": "small" }, "You answered \"I'm not sure\" to these. Once you know, change your answer in step 1."));
      var ul = el("ul", { "class": "asks" });
      asks.forEach(function (a) { ul.appendChild(el("li", {}, a)); });
      results.appendChild(ul);
    }

    results.appendChild(el("h3", {}, "Where the town stands"));
    cfg.phases.forEach(function (ph) {
      results.appendChild(el("h4", {}, ph.name));
      scores.filter(function (s) { return s.pillar.phase === ph.id; }).forEach(function (s) {
        var det = el("details", { "class": "pillar", "data-pillar": s.pillar.id });
        var sum = el("summary");
        sum.appendChild(el("span", { "class": "p-name" }, s.pillar.name));
        sum.appendChild(meter(s));
        sum.appendChild(el("span", { "class": "p-level" }, levelText(s)));
        det.appendChild(sum);
        if (s.level !== null) { det.appendChild(el("p", {}, "Now: " + s.pillar.levels[s.level])); }
        if (s.level !== null && s.level < 3) { det.appendChild(el("p", {}, "Next level: " + s.pillar.levels[s.level + 1])); }
        if (s.step) {
          det.appendChild(el("p", {}, "To get there: " + helper(s.step["do"])));
          det.appendChild(facts(s.step));
        }
        if (s.level === null) { det.appendChild(el("p", {}, "The first level to aim for: " + s.pillar.levels[1])); }
        results.appendChild(det);
      });
    });

    var bottom = el("div", { "class": "actions no-print" });
    var feed = el("button", { type: "button", "class": "primary" }, "See current bulletins");
    var print = el("button", { type: "button" }, "Print for the Selectboard");
    feed.addEventListener("click", function () { send("vtmcd:go", { step: 3 }); });
    print.addEventListener("click", function () { window.print(); });
    bottom.appendChild(feed); bottom.appendChild(print);
    results.appendChild(bottom);
    results.appendChild(el("p", { "class": "small" }, "Draft: effort, cost and who does it are estimates that the State has not confirmed. " + cfg.contact.text));
  }

  var restored = restore();
  if (restored === "ok") { remember.checked = true; }
  drawStage(false);
  drawResults();
  if (restored === "ok") { send("vtmcd:go", { step: 2, focus: false }); }
  if (restored === "invalid") {
    say(forget() ? "Your saved answers were for an older version of the questions, so they were cleared." :
      "Your saved answers are for an older version of the questions and could not be used.");
  }
})();
