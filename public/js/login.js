"use strict";

const loadingEl = document.getElementById("login-loading");
const setupPanel = document.getElementById("setup-panel");
const signinPanel = document.getElementById("signin-panel");
const form = document.getElementById("login-form");
const usernameInput = document.getElementById("username-input");
const input = document.getElementById("passcode-input");
const toggleBtn = document.getElementById("toggle-login-pw");
const errBox = document.getElementById("login-error");
const submitBtn = document.getElementById("login-submit-btn");

async function initAuthScreen() {
  try {
    const why = new URLSearchParams(window.location.search).get("why");
    if (why && errBox) {
      errBox.textContent = `Session ended (${why}). Please sign in again.`;
      errBox.classList.remove("hidden");
    }
    const savedToken = localStorage.getItem("ss_session_token") || sessionStorage.getItem("ss_session_token") || "";
    const headers = savedToken ? { Authorization: `Bearer ${savedToken}`, "X-Sentinel-Session": savedToken } : {};
    const resp = await fetch("/api/auth/status", { credentials: "same-origin", headers });
    const data = await resp.json();
    if (data.authenticated) {
      window.location.href = "/";
      return;
    }
    localStorage.removeItem("ss_session_token");
    sessionStorage.removeItem("ss_session_token");
    loadingEl.classList.add("hidden");
    if (data.db_error) {
      setupPanel.classList.remove("hidden");
      const msgBox = setupPanel.querySelector(".detail-panel p");
      if (msgBox) {
        msgBox.textContent = `Database status: ${data.db_error}`;
      }
    } else if (data.setup_required || !data.has_users) {
      setupPanel.classList.remove("hidden");
    } else {
      signinPanel.classList.remove("hidden");
      if (usernameInput) usernameInput.focus();
    }
  } catch (err) {
    loadingEl.textContent = "Unable to reach authentication service.";
  }
}

if (toggleBtn && input) {
  toggleBtn.addEventListener("click", () => {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    toggleBtn.textContent = showing ? "Show" : "Hide";
    input.focus();
  });
}

if (form) {
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    errBox.classList.add("hidden");
    errBox.textContent = "";
    submitBtn.disabled = true;
    submitBtn.textContent = "Signing in...";

    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: usernameInput ? usernameInput.value.trim() : "",
          password: input.value,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.error || "Sign in failed.");
      }
      if (data.session_token) {
        localStorage.setItem("ss_session_token", data.session_token);
        sessionStorage.setItem("ss_session_token", data.session_token);
      }
      window.location.href = "/";
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
      submitBtn.disabled = false;
      submitBtn.textContent = "Sign In";
      input.select();
    }
  });
}

initAuthScreen();
