import { getState, setState } from "./state.js";

export function clearSensitiveState() {
  const s = getState();
  if (s.revealTimerInterval) {
    clearInterval(s.revealTimerInterval);
  }
  setState({
    currentRevealedKey: "",
    revealTimerInterval: null,
    stepUpToken: "",
    pendingStepUpResource: "",
    pendingRevealSecretName: null,
    pendingRevealClientId: null,
    pendingRegenerateClientId: "",
    pendingRegenerateAppName: "",
    currentRotateSecretName: null,
    pendingBackupCodes: [],
  });
  clearSensitiveDomElements();
}

export function clearSensitiveDomElements() {
  const ids = [
    "reveal-modal-input",
    "created-client-key",
    "rotate-secret-value",
    "new-secret-value",
    "new-secret-name",
  ];
  for (const id of ids) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  const backupList = document.getElementById("backup-codes-list");
  if (backupList) backupList.textContent = "";
  document.querySelectorAll(".totp-pin-box").forEach((el) => { el.value = ""; });
}

export function clearSensitiveDom() {
  clearSensitiveDomElements();
  clearSensitiveState();
}

/**
 * Hide-time clearing scoped to already-revealed material only. Switching to
 * another tab/window (e.g. a password manager) mid-use must not wipe
 * in-progress create/rotate forms or half-typed TOTP/step-up entry — those
 * are the user's own input, not revealed secrets. Full clearing still runs
 * when the page itself is going away (pagehide/beforeunload).
 */
export function clearRevealSensitiveState() {
  for (const id of ["reveal-modal-input", "created-client-key"]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  setState({
    currentRevealedKey: "",
    stepUpToken: "",
    pendingStepUpResource: "",
    pendingRevealSecretName: null,
    pendingRevealClientId: null,
    pendingRegenerateClientId: "",
    pendingRegenerateAppName: "",
  });
}

export function setupSensitiveCleanup() {
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) clearRevealSensitiveState();
  });
  window.addEventListener("beforeunload", () => clearSensitiveState());
  window.addEventListener("pagehide", () => clearSensitiveDom());
  window.addEventListener("popstate", () => clearRevealSensitiveState());
}
