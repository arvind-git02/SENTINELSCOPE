"use strict";

(function () {
  const THEME_KEY = "sentinelscope_theme";
  const SVG_NS = "http://www.w3.org/2000/svg";

  function buildThemeIcon(isGalaxy) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "15");
    svg.setAttribute("height", "15");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");

    if (isGalaxy) {
      const sun = document.createElementNS(SVG_NS, "circle");
      sun.setAttribute("cx", "12");
      sun.setAttribute("cy", "12");
      sun.setAttribute("r", "4");
      svg.appendChild(sun);
      const rays = [
        [12, 2, 12, 4],
        [12, 20, 12, 22],
        [4.93, 4.93, 6.34, 6.34],
        [17.66, 17.66, 19.07, 19.07],
        [2, 12, 4, 12],
        [20, 12, 22, 12],
        [4.93, 19.07, 6.34, 17.66],
        [17.66, 6.34, 19.07, 4.93],
      ];
      rays.forEach(([x1, y1, x2, y2]) => {
        const line = document.createElementNS(SVG_NS, "line");
        line.setAttribute("x1", String(x1));
        line.setAttribute("y1", String(y1));
        line.setAttribute("x2", String(x2));
        line.setAttribute("y2", String(y2));
        svg.appendChild(line);
      });
    } else {
      const moon = document.createElementNS(SVG_NS, "path");
      moon.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z");
      svg.appendChild(moon);
    }
    return svg;
  }

  function applyTheme(theme) {
    const mode = theme === "galaxy" ? "galaxy" : "light";
    if (mode === "galaxy") {
      document.documentElement.setAttribute("data-theme", "galaxy");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", mode === "galaxy" ? "#070B16" : "#ffffff");
    }

    const btn = document.getElementById("theme-toggle-btn");
    const iconEl = document.getElementById("theme-toggle-icon");
    const labelEl = document.getElementById("theme-toggle-label");
    const pillEl = document.getElementById("theme-toggle-pill");
    const isGalaxy = mode === "galaxy";

    if (btn) btn.setAttribute("aria-pressed", isGalaxy ? "true" : "false");
    if (iconEl) {
      iconEl.innerHTML = "";
      iconEl.appendChild(buildThemeIcon(isGalaxy));
    }
    if (labelEl) {
      labelEl.textContent = btn?.classList.contains("login-theme-btn")
        ? (isGalaxy ? "Light" : "Galaxy")
        : (isGalaxy ? "Light Theme" : "Galaxy Dark");
    }
    if (pillEl) {
      pillEl.textContent = isGalaxy ? "Galaxy" : "Light";
    }
  }

  function getSavedTheme() {
    try {
      return localStorage.getItem(THEME_KEY) === "galaxy" ? "galaxy" : "light";
    } catch {
      return "light";
    }
  }

  function initThemeToggle() {
    applyTheme(getSavedTheme());
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.documentElement.getAttribute("data-theme") === "galaxy" ? "light" : "galaxy";
        try {
          localStorage.setItem(THEME_KEY, next);
        } catch {
          // Ignore storage restrictions
        }
        applyTheme(next);
      });
    }
  }

  if (document.readyState === "loading") {
    applyTheme(getSavedTheme());
    document.addEventListener("DOMContentLoaded", initThemeToggle);
  } else {
    initThemeToggle();
  }
})();
