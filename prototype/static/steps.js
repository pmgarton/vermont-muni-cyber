/* The three steps of the page: assessment, next steps, bulletins. Without
   JavaScript every section is simply shown one after another. */
(function () {
  "use strict";
  var nav = document.getElementById("steps");
  if (!nav) { return; }
  var buttons = Array.prototype.slice.call(nav.querySelectorAll("button[data-step]"));
  var sections = buttons.map(function (b) { return document.getElementById("step-" + b.getAttribute("data-step")); });
  var started = false;     // the viewer has given an answer or left the first step

  function go(step, focus) {
    sections.forEach(function (section, i) {
      var on = buttons[i].getAttribute("data-step") === String(step);
      section.hidden = !on;
      if (on) { buttons[i].setAttribute("aria-current", "step"); } else { buttons[i].removeAttribute("aria-current"); }
      if (on && focus) {
        var heading = section.querySelector("h2");
        if (heading) { heading.setAttribute("tabindex", "-1"); heading.focus(); }
      }
    });
  }
  nav.hidden = false;
  buttons.forEach(function (b) { b.addEventListener("click", function () { started = true; go(b.getAttribute("data-step"), true); }); });
  document.addEventListener("vtmcd:go", function (e) { go(e.detail.step, e.detail.focus !== false); });
  document.addEventListener("vtmcd:answered", function () { started = true; });
  go(1, false);

  // The database sleeps when idle. Reload by itself only while nothing would be lost.
  var waking = document.getElementById("waking");
  if (waking) {
    var reload = document.getElementById("waking-reload");
    if (reload) { reload.hidden = false; reload.addEventListener("click", function () { window.location.reload(); }); }
    window.setTimeout(function () { if (!started) { window.location.reload(); } }, 20000);
  }
})();
