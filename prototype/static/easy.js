/* Basic view of the bulletins ("easy" in the code): one red, yellow or green item for each kind of
   equipment and maker, built by fixed rules from the bulletins already on the
   page. The advanced view is the full list. No network requests. */
(function () {
  "use strict";
  var easy = document.getElementById("easy-view");
  var advanced = document.getElementById("advanced-view");
  var chooser = document.getElementById("view-switch");
  if (!easy || !advanced || !chooser) { return; }
  var easyButton = chooser.querySelector('[data-view="easy"]');
  var advancedButton = chooser.querySelector('[data-view="advanced"]');
  var YELLOW_LIMIT = 5;
  var last = null, levels = {}, showAll = false, copySeq = 0;
  var mapNode = document.getElementById("assessment-data");
  var pillarOf = {};
  try { pillarOf = JSON.parse(mapNode.textContent).category_pillars || {}; } catch (e) { pillarOf = {}; }

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    if (text) { node.textContent = text; }
    return node;
  }
  // Says what a change of equipment did. It stays in place while the list below
  // is rebuilt, so that screen readers announce it.
  var status = el("p", { "class": "ok", role: "status", hidden: "hidden" });
  easy.parentNode.insertBefore(status, easy);
  function tell(text, warn) {
    status.className = warn ? "warn" : "ok";
    if (status.textContent !== text) { status.textContent = text; }
  }
  function view(name) {
    var isEasy = name === "easy";
    easy.hidden = !isEasy; status.hidden = !isEasy; advanced.hidden = isEasy;
    easyButton.setAttribute("aria-pressed", String(isEasy));
    advancedButton.setAttribute("aria-pressed", String(!isEasy));
  }
  easyButton.addEventListener("click", function () { view("easy"); });
  advancedButton.addEventListener("click", function () { view("advanced"); });

  // Each bulletin counts once, under the first chosen equipment it names.
  function groups(detail) {
    var byKey = Object.create(null), list = [];
    detail.items.forEach(function (item) {
      var g = byKey[item.key];
      if (!g) {
        g = byKey[item.key] = { cat: item.cat, category: item.category, maker: item.maker, ask: item.ask, wording: item.wording, specific: item.specific, tier: 0, items: [], pillar: null };
        list.push(g);
      }
      g.items.push(item);
      g.tier = Math.max(g.tier, item.tier);
    });
    list.forEach(function (g) {
      var p = levels[pillarOf[g.cat]];
      if (p && p.level === 0) { g.pillar = { id: pillarOf[g.cat], name: p.name }; }
    });
    // Most urgent first; within a colour, areas the assessment found weak come first.
    return list.map(function (g, i) { return { g: g, i: i }; }).sort(function (a, b) {
      return b.g.tier - a.g.tier || (b.g.pillar ? 1 : 0) - (a.g.pillar ? 1 : 0) || a.i - b.i;
    }).map(function (x) { return x.g; });
  }
  function sentence(g) {
    var n = g.items.length, what = n === 1 ? "this bulletin" : "these " + n + " bulletins";
    var when = g.tier === 2 ? "today" : (g.tier === 1 ? "this week" : "at the next regular update");
    var question = g.specific ? g.wording.question_known : g.wording.question;
    return "Ask " + g.wording.who + " " + when + ": " + question.split("{ask}").join(g.ask).split("{bulletins}").join(what);
  }
  function why(g) {
    return g.tier === 2 ? "Attackers are using at least one of these flaws now." :
      (g.tier === 1 ? "At least one of these flaws has been used in attacks." : "Rated serious. No attacks are reported in the sources we read.");
  }
  function row(g) {
    var red = g.tier === 2;
    var node = el("article", { "class": "light " + (red ? "red" : "yellow") });
    node.appendChild(el("p", { "class": "flag" }, red ? "Red: do now" : (g.tier === 1 ? "Yellow: do this week" : "Yellow: do at the next update")));
    node.appendChild(el("h3", {}, g.category + ": " + g.maker));
    node.appendChild(el("p", { "class": "ask" }, sentence(g)));
    node.appendChild(el("p", { "class": "small" }, why(g)));
    if (g.pillar) {
      var p = el("p", { "class": "small" }, "Your assessment put " + g.pillar.name + " at Level 0. ");
      var link = el("button", { type: "button", "class": "linkish" }, "See what to do about it");
      link.addEventListener("click", function () { document.dispatchEvent(new CustomEvent("vtmcd:go", { detail: { step: 2 } })); });
      p.appendChild(link); node.appendChild(p);
    }
    var det = el("details");
    det.appendChild(el("summary", {}, g.items.length === 1 ? "See the bulletin" : "See the " + g.items.length + " bulletins"));
    var ul = el("ul");
    g.items.forEach(function (item) {
      var li = el("li"), open = el("button", { type: "button", "class": "linkish" }, item.title);
      open.addEventListener("click", function () {
        view("advanced");
        document.dispatchEvent(new CustomEvent("vtmcd:show-card", { detail: { node: item.node } }));
      });
      li.appendChild(open); ul.appendChild(li);
    });
    det.appendChild(ul); node.appendChild(det);
    return node;
  }
  function draw(focusMore) {
    if (!last) { return; }
    copySeq += 1;
    easy.textContent = "";
    var list = groups(last);
    var reds = list.filter(function (g) { return g.tier === 2; });
    var yellows = list.filter(function (g) { return g.tier < 2; });
    easy.appendChild(el("p", { "class": "small" }, "Red: attackers are using this now. Yellow: do soon. Green: nothing found for that equipment."));
    if (last.everything) {
      easy.appendChild(el("p", { "class": "note" }, "This covers every kind of equipment. Choose your equipment above for a shorter list."));
    }
    if (!last.any) { tell("No equipment is ticked. Choose your equipment above.", true); return; }
    tell(list.length ? list.length + (list.length === 1 ? " item" : " items") + " to ask about: " + reds.length + " red, " +
      yellows.length + " yellow." : "No bulletins this period for the equipment you chose.", false);
    if (list.length) {
      var copy = el("button", { type: "button" }, "Copy this list");
      var said = el("span", { "class": "small", role: "status" });
      var bar = el("div", { "class": "actions" });
      bar.appendChild(copy); bar.appendChild(said); easy.appendChild(bar);
      copy.addEventListener("click", function () { copyList(list, said, bar); });
    }
    reds.forEach(function (g) { easy.appendChild(row(g)); });
    var firstHidden = null;
    yellows.forEach(function (g, i) {
      if (!showAll && i >= YELLOW_LIMIT) { return; }
      var node = row(g);
      if (i === YELLOW_LIMIT) { firstHidden = node; }
      easy.appendChild(node);
    });
    if (yellows.length > YELLOW_LIMIT) {
      var more = el("button", { type: "button", "class": "more" }, showAll ? "Show fewer yellow items" : "Show " + (yellows.length - YELLOW_LIMIT) + " more yellow items");
      more.addEventListener("click", function () { showAll = !showAll; draw(true); });
      easy.appendChild(more);
      if (focusMore) {
        if (showAll && firstHidden) { firstHidden.setAttribute("tabindex", "-1"); firstHidden.focus(); } else { more.focus(); }
      }
    }
    if (last.clear.length || last.handled) {
      var green = el("article", { "class": "light green" });
      green.appendChild(el("p", { "class": "flag" }, "Green: nothing to do now"));
      if (last.clear.length) {
        green.appendChild(el("p", {}, "No bulletins this period for: " + last.clear.join("; ") + "."));
        green.appendChild(el("p", { "class": "small" }, "This is not a guarantee. Keep automatic updates on."));
      }
      if (last.handled) {
        green.appendChild(el("p", { "class": "small" }, "Microsoft has also fixed " + last.handled + " item" + (last.handled === 1 ? "" : "s") + " on its own side. The Advanced view lists them."));
      }
      easy.appendChild(green);
    }
  }
  function copyList(list, said, bar) {
    copySeq += 1;
    var mine = copySeq, old = bar.parentNode.querySelector("textarea.copy-area");
    if (old) { old.parentNode.removeChild(old); }
    var lines = ["Action list from the Municipal Cybersecurity Dashboard (prototype), from public advisories.",
      "Some titles were written by an AI model and not reviewed by a person. Please check the sources.", ""];
    list.forEach(function (g) {
      lines.push((g.tier === 2 ? "[RED: do now] " : (g.tier === 1 ? "[YELLOW: this week] " : "[YELLOW: next update] ")) + g.category + ": " + g.maker);
      lines.push("For: " + g.wording.who);
      g.items.forEach(function (item) {
        var ids = item.node.querySelector(".c-ids"), url = item.node.querySelector(".c-links a");
        lines.push("- " + item.title + (ids ? " (" + ids.textContent + ")" : "") + (url ? " " + url.getAttribute("href") : ""));
      });
      lines.push("");
    });
    var text = lines.join("\n");
    function done() { if (mine === copySeq) { said.textContent = "Copied. Paste it into an email. Each item says who it is for."; } }
    function fallback() {
      if (mine !== copySeq) { return; }
      var area = el("textarea", { "class": "copy-area", readonly: "readonly", "aria-label": "List to copy" });
      area.value = text; bar.parentNode.insertBefore(area, bar.nextSibling); area.select();
      said.textContent = "Copying is blocked in this browser. The list is selected in the box below: copy it by hand.";
    }
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, fallback); } else { fallback(); }
  }

  document.addEventListener("vtmcd:matched", function (e) {
    if (!last) { chooser.hidden = false; view("easy"); }
    last = e.detail; showAll = false; draw(false);
  });
  document.addEventListener("vtmcd:levels", function (e) { levels = e.detail.levels; draw(false); });
})();
