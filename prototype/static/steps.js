/* The three steps of the page: assessment, next steps, bulletins. Without
   JavaScript every section is simply shown one after another. */
(function () {
  "use strict";
  var nav = document.getElementById("steps");
  if (!nav) { return; }
  var buttons = Array.prototype.slice.call(nav.querySelectorAll("button[data-step]"));
  var sections = buttons.map(function (b) { return document.getElementById("step-" + b.getAttribute("data-step")); });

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
  buttons.forEach(function (b) { b.addEventListener("click", function () { go(b.getAttribute("data-step"), true); }); });
  document.addEventListener("vtmcd:go", function (e) { go(e.detail.step, e.detail.focus !== false); });
  go(1, false);

  // The database sleeps when idle. Nothing reloads by itself: the page says when to try.
  var reload = document.getElementById("waking-reload"), ready = document.getElementById("waking-ready");
  if (reload && ready) {
    reload.hidden = false;
    reload.addEventListener("click", function () { window.location.reload(); });
    window.setTimeout(function () { ready.textContent = "The bulletins may be ready now."; }, 20000);
  }
})();
