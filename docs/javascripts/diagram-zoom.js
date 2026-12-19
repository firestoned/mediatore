// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0
//
// Zoom and pan for the Mermaid diagrams. Material renders each diagram into a closed shadow
// root, so the SVG cannot be reached: the diagram's host element is moved and scaled inside a
// clipped frame instead. Drag pans; Ctrl or Cmd with the wheel, or a pinch on a trackpad,
// zooms at the pointer (a plain wheel keeps scrolling the page); the buttons zoom, reset and
// go full screen; a double click resets.
(function () {
  "use strict";

  var MIN = 0.25;
  var MAX = 8;
  var STEP = 1.25;

  function clamp(v) {
    return Math.min(MAX, Math.max(MIN, v));
  }

  function button(label, title, onClick) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "diagram-zoom__button";
    b.textContent = label;
    b.title = title;
    b.setAttribute("aria-label", title);
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      onClick();
    });
    return b;
  }

  function attach(host) {
    if (host.closest(".diagram-zoom")) return;
    var frame = document.createElement("div");
    frame.className = "diagram-zoom";
    var stage = document.createElement("div");
    stage.className = "diagram-zoom__stage";
    host.parentNode.insertBefore(frame, host);
    stage.appendChild(host);
    frame.appendChild(stage);

    var s = 1;
    var x = 0;
    var y = 0;
    function apply() {
      stage.style.transform = "translate(" + x + "px, " + y + "px) scale(" + s + ")";
    }
    // Zoom by `factor` keeping the point (px, py) of the frame where it is.
    function zoomAt(factor, px, py) {
      var next = clamp(s * factor);
      x = px - (px - x) * (next / s);
      y = py - (py - y) * (next / s);
      s = next;
      apply();
    }
    function zoomCentre(factor) {
      zoomAt(factor, frame.clientWidth / 2, frame.clientHeight / 2);
    }
    function reset() {
      s = 1;
      x = 0;
      y = 0;
      apply();
    }

    var bar = document.createElement("div");
    bar.className = "diagram-zoom__bar";
    bar.appendChild(button("+", "Zoom in", function () { zoomCentre(STEP); }));
    bar.appendChild(button("−", "Zoom out", function () { zoomCentre(1 / STEP); }));
    bar.appendChild(button("↺", "Reset the view", reset));
    if (frame.requestFullscreen) {
      bar.appendChild(button("⛶", "Full screen", function () {
        if (document.fullscreenElement === frame) document.exitFullscreen();
        else frame.requestFullscreen();
      }));
    }
    frame.appendChild(bar);

    frame.addEventListener("wheel", function (e) {
      // ctrlKey is also what a trackpad pinch reports.
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      var r = frame.getBoundingClientRect();
      zoomAt(Math.exp(-e.deltaY * 0.002), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });

    var drag = null;
    frame.addEventListener("pointerdown", function (e) {
      if (e.button !== 0 || e.target.closest(".diagram-zoom__bar")) return;
      drag = { id: e.pointerId, sx: e.clientX - x, sy: e.clientY - y };
      frame.setPointerCapture(e.pointerId);
      frame.classList.add("diagram-zoom--dragging");
    });
    frame.addEventListener("pointermove", function (e) {
      if (!drag || drag.id !== e.pointerId) return;
      x = e.clientX - drag.sx;
      y = e.clientY - drag.sy;
      apply();
    });
    function end(e) {
      if (!drag || drag.id !== e.pointerId) return;
      drag = null;
      frame.classList.remove("diagram-zoom--dragging");
    }
    frame.addEventListener("pointerup", end);
    frame.addEventListener("pointercancel", end);
    frame.addEventListener("dblclick", function (e) {
      if (!e.target.closest(".diagram-zoom__bar")) reset();
    });
    frame.addEventListener("fullscreenchange", reset);
  }

  // Material replaces each <pre class="mermaid"> with a rendered <div class="mermaid">
  // asynchronously, and navigation.instant swaps the page without a reload: watch for them.
  function scan(root) {
    root.querySelectorAll("div.mermaid").forEach(attach);
  }
  new MutationObserver(function (records) {
    records.forEach(function (r) {
      r.addedNodes.forEach(function (n) {
        if (n.nodeType !== 1) return;
        if (n.matches("div.mermaid")) attach(n);
        else scan(n);
      });
    });
  }).observe(document.body, { childList: true, subtree: true });
  scan(document);
})();
