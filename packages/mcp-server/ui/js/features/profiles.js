import { getState, setState } from "../state.js";
import { getActiveToken, apiGet, apiPost, apiPut, apiDelete, withMutationGuard } from "../api.js";
import { showToast } from "../notifications.js";
import { escapeHtml, apiErrorMessage, extractList, copySnippetText } from "../utils.js";
import { closeModal, openModal, promptConfirmAction } from "../dialog.js";
import { setResourceState } from "../state.js";
import { loadSecrets, loadSecretPickerList } from "./secrets.js";
import { buildProfileRoutePreview, getCurrentVaultOrigin } from "./profileProxyGuide.js";

function setFormBusy(formId, busy) {
  const form = document.getElementById(formId);
  if (form) form.setAttribute("aria-busy", String(busy));
  (form?.querySelectorAll("button[type=submit]") || []).forEach((btn) => {
    btn.disabled = busy;
  });
}

export async function loadProfiles() {
  const tbody = document.getElementById("profiles-table-body");
  if (!tbody) return;
  setResourceState("profiles", { loading: true, error: null });

  const result = await apiGet("/v1/service-profiles", { resourceKey: "profiles" });
  if (result.error) {
    setResourceState("profiles", { loading: false, error: result.error.message });
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--accent-rose);">Failed to load profiles: ${escapeHtml(result.error.message)}</td></tr>`;
    return;
  }

  const data = extractList(result.data);
  setResourceState("profiles", { loading: false, error: null });
  setState({ profilesList: data });

  if (data.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--text-muted);">No service profiles configured yet. Click "+ Create Profile".</td></tr>`;
    return;
  }
  tbody.innerHTML = data
    .map((p) => {
      const pId = escapeHtml(p.id);
      const pName = escapeHtml(p.name);
      const pTarget = escapeHtml(p.target_url);
      const pAuth = escapeHtml(p.auth_method);
      const pHeader = p.header_name ? ` (${escapeHtml(p.header_name)})` : "";
      const mappedSecret = p.user_secret_name ? `${escapeHtml(p.user_secret_name)} / ${escapeHtml(p.pass_secret_name)}` : escapeHtml(p.pass_secret_name);
      return `
    <tr>
      <td style="font-weight: 600; color: #fff;">${pName}</td>
      <td><code class="code-tag">${pTarget}</code></td>
      <td><span class="code-tag">${pAuth}${pHeader}</span></td>
      <td><code class="code-tag">${mappedSecret}</code></td>
      <td style="text-align: right;">
        <div class="btn-action-group">
          <button class="btn btn-secondary btn-sm" data-action="edit-profile" data-profile-id="${pId}">Edit</button>
          <button class="btn btn-danger btn-sm" data-action="delete-profile" data-profile-id="${pId}">Delete</button>
        </div>
      </td>

    </tr>
  `;
    })
    .join("");
}

// Dropdowns in profile modals must list the complete vault contents, never the
// Secrets tab's current search/filter/pagination view.
function getSecretPickerOptions() {
  const picker = getState().secretPickerList;
  const list = picker.length > 0 ? picker : getState().secretsList;
  return list
    .map((s) => `<option value="${escapeHtml(s.name)}">${escapeHtml(s.display_name || s.name)}</option>`)
    .join("");
}

export async function openCreateProfileModal() {
  const form = document.querySelector("#modal-create-profile form");
  if (form) form.reset();
  const authMethodEl = document.getElementById("new-profile-auth-method");
  if (authMethodEl) authMethodEl.value = "bearer";
  renderProfileAuthFields("bearer");
  updateProfileRouteGuide();
  // Make sure the dropdown offers the complete secret list even if the Secrets
  // tab is currently filtered — re-render once the full list lands.
  if (getState().secretPickerList.length === 0) {
    void loadSecretPickerList().then(() => {
      if (document.getElementById("modal-create-profile")?.classList.contains("active")) {
        const current = document.getElementById("new-profile-auth-method")?.value || "bearer";
        renderProfileAuthFields(current);
      }
    });
  }
  openModal("modal-create-profile", { focusSelector: "#modal-create-profile .form-input" });
}

function setProfileGuideText(id, value) {
  const element = document.getElementById(id);
  if (element) element.textContent = value;
}

export function updateProfileRouteGuide() {
  const target = document.getElementById("new-profile-target")?.value || "";
  const service = document.getElementById("new-profile-service")?.value || "";
  const preview = buildProfileRoutePreview(target, service, getCurrentVaultOrigin());
  const status = document.getElementById("profile-route-guide-status");
  const copyButton = document.getElementById("copy-profile-proxy-url");
  const applyButton = document.getElementById("apply-profile-target-origin");

  setProfileGuideText("profile-route-target", preview.targetOrigin);
  setProfileGuideText("profile-route-client", preview.proxyUrl);
  if (status) {
    status.textContent = preview.message;
    status.classList.toggle("is-ready", preview.valid);
    status.classList.toggle("is-error", !preview.valid && Boolean(target.trim() || service.trim()));
  }
  if (copyButton) copyButton.disabled = !preview.valid;
  if (applyButton) applyButton.disabled = !preview.valid;
}

export function applyProfileTargetOrigin() {
  const input = document.getElementById("new-profile-target");
  const target = input?.value || "";
  const service = document.getElementById("new-profile-service")?.value || "";
  const preview = buildProfileRoutePreview(target, service, getCurrentVaultOrigin());
  if (!preview.valid) {
    showToast(preview.message || "Enter a valid upstream URL first", true);
    return;
  }
  input.value = preview.targetOrigin;
  updateProfileRouteGuide();
  showToast("Upstream origin applied to the Target URL.");
}

export function copyProfileProxyUrl() {
  const target = document.getElementById("new-profile-target")?.value || "";
  const service = document.getElementById("new-profile-service")?.value || "";
  const preview = buildProfileRoutePreview(target, service, getCurrentVaultOrigin());
  if (!preview.valid) {
    showToast(preview.message || "Enter a valid upstream URL first", true);
    return;
  }
  copySnippetText(preview.proxyUrl, "Proxy URL copied!");
}

export function toggleInlineUserSecret(val) {
  const newBox = document.getElementById("inline-user-secret-container");
  if (newBox) newBox.style.display = val === "__create_new__" ? "block" : "none";
}

export function toggleInlinePassSecret(val) {
  const newBox = document.getElementById("inline-pass-secret-container");
  if (newBox) newBox.style.display = val === "__create_new__" ? "block" : "none";
}

export function renderProfileAuthFields(method) {
  const container = document.getElementById("profile-auth-fields");
  if (!container) return;

  const secretOptions = getSecretPickerOptions();
  const userSecretOptionsHtml = secretOptions
    ? `<option value="">— Select a username secret —</option>${secretOptions}<option value="__create_new__">➕ Create New Username Secret...</option>`
    : `<option value="__create_new__" selected>➕ Create New Username Secret...</option>`;
  const passSecretOptionsHtml = secretOptions
    ? `${secretOptions}<option value="__create_new__">➕ Create New Secret...</option>`
    : `<option value="__create_new__" selected>➕ Create New Secret...</option>`;

  let fieldsHtml = "";

  if (method === "basic") {
    fieldsHtml += `
      <div class="form-group">
        <label class="form-label">Basic Auth Username Secret</label>
        <select id="new-profile-user-secret-select" class="form-select" data-change-action="inline-user-secret">
          ${userSecretOptionsHtml}
        </select>
      </div>
      <div id="inline-user-secret-container" class="form-group" style="display: none; background: rgba(255,255,255,0.03); border: 1px dashed var(--card-border); padding: 0.75rem; border-radius: 8px;">
        <label class="form-label" style="color: var(--accent-cyan); font-size: 0.78rem; margin-bottom: 0.35rem;">✨ Create New Username Secret</label>
        <input type="text" id="inline-user-secret-name" class="form-input" placeholder="Secret Name (e.g. QBIT_USER)" style="margin-bottom: 0.5rem; font-size: 0.8rem;">
        <input type="text" id="inline-user-secret-value" class="form-input" placeholder="Username Value (e.g. admin)" style="font-size: 0.8rem;">
      </div>
    `;
  } else if (method === "header") {
    fieldsHtml += `
      <div class="form-group">
        <label class="form-label">Header Name (e.g. X-API-Key)</label>
        <input type="text" id="new-profile-header-name" class="form-input" required placeholder="X-API-Key">
      </div>
    `;
  } else if (method === "cookie") {
    fieldsHtml += `
      <div class="form-group">
        <label class="form-label">Cookie Name (e.g. session)</label>
        <input type="text" id="new-profile-cookie-name" class="form-input" required placeholder="session">
      </div>
    `;
  }

  const labelText = method === "basic" ? "Basic Auth Password Secret" : method === "header" ? "Header Value Secret" : method === "cookie" ? "Cookie Value Secret" : "Bearer Token Secret";
  const isPassNewDefault = !secretOptions;

  fieldsHtml += `
    <div class="form-group">
      <label class="form-label">${labelText}</label>
      <select id="new-profile-pass-secret-select" class="form-select" data-change-action="inline-pass-secret">
        ${passSecretOptionsHtml}
      </select>
    </div>
    <div id="inline-pass-secret-container" class="form-group" style="${isPassNewDefault ? "display: block;" : "display: none;"} background: rgba(255,255,255,0.03); border: 1px dashed var(--card-border); padding: 0.75rem; border-radius: 8px;">
      <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.35rem;">
        <label class="form-label" style="color: var(--accent-cyan); font-size: 0.78rem; margin: 0;">✨ Create New Secret</label>
        <button type="button" class="btn btn-secondary" data-action="random-password" data-target-id="inline-pass-secret-value" style="padding: 0.15rem 0.4rem; font-size: 0.72rem;">🎲 Random Password</button>
      </div>
      <input type="text" id="inline-pass-secret-name" class="form-input" placeholder="Secret Name (e.g. QBIT_PASS)" style="margin-bottom: 0.5rem; font-size: 0.8rem;" autocomplete="off" autocorrect="off" spellcheck="false">
      <div style="display: flex; gap: 0.3rem;">
        <input type="password" id="inline-pass-secret-value" class="form-input" placeholder="Secret Value (e.g. EXAMPLE_API_KEY)" style="font-size: 0.8rem;" autocomplete="off" autocorrect="off" spellcheck="false">
        <button type="button" class="btn btn-secondary" data-action="toggle-password" data-target-id="inline-pass-secret-value" aria-label="Show password" style="padding: 0.15rem 0.4rem; font-size: 0.72rem; min-width: 38px;">Show</button>
      </div>
    </div>
  `;

  container.innerHTML = fieldsHtml;
}

export async function submitCreateProfile() {
  await withMutationGuard("create-profile", async () => {
    setFormBusy("form-create-profile", true);
    const name = document.getElementById("new-profile-service").value.trim();
    const enteredTargetUrl = document.getElementById("new-profile-target").value.trim();
    const routePreview = buildProfileRoutePreview(enteredTargetUrl, name, getCurrentVaultOrigin());
    // Service Profiles proxy the request path against the configured origin.
    // Normalize a pasted endpoint URL so the saved profile matches the route
    // preview and clients do not accidentally have to repeat the path twice.
    const target_url = routePreview.valid ? routePreview.targetOrigin : enteredTargetUrl;
    const auth_method = document.getElementById("new-profile-auth-method").value;
    const header_name = document.getElementById("new-profile-header-name")?.value.trim() || null;
    const cookie_name = document.getElementById("new-profile-cookie-name")?.value.trim() || null;

    const create_secrets = [];
    let user_secret_name = null;
    let pass_secret_name = "";

    if (auth_method === "basic") {
      const userSel = document.getElementById("new-profile-user-secret-select")?.value;
      if (userSel === "__create_new__") {
        const sName = document.getElementById("inline-user-secret-name")?.value.trim();
        const sVal = document.getElementById("inline-user-secret-value")?.value;
        if (!sName || !sVal) { showToast("Please enter name & value for the new username secret", true); setFormBusy("form-create-profile", false); return; }
        create_secrets.push({ name: sName, value: sVal, environment: "production" });
        user_secret_name = sName;
      } else if (userSel) {
        user_secret_name = userSel;
      }
    }

    const passSel = document.getElementById("new-profile-pass-secret-select")?.value;
    if (passSel === "__create_new__") {
      const sName = document.getElementById("inline-pass-secret-name")?.value.trim();
      const sVal = document.getElementById("inline-pass-secret-value")?.value;
      if (!sName || !sVal) { showToast("Please enter name & value for the new credential secret", true); setFormBusy("form-create-profile", false); return; }
      create_secrets.push({ name: sName, value: sVal, environment: "production" });
      pass_secret_name = sName;
    } else {
      pass_secret_name = passSel;
    }

    if (!pass_secret_name) { showToast("Please select or create a credential secret", true); setFormBusy("form-create-profile", false); return; }

    const allowed_methods_raw = document.getElementById("new-profile-allowed-methods")?.value.trim() || "";
    const allowed_paths_raw = document.getElementById("new-profile-allowed-paths")?.value.trim() || "";
    const allow_private_network = !!document.getElementById("new-profile-allow-private-network")?.checked;
    const payload = { name, target_url, auth_method, user_secret_name, pass_secret_name, header_name, cookie_name, allow_private_network };
    if (allowed_methods_raw) payload.allowed_methods = allowed_methods_raw.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
    if (allowed_paths_raw) payload.allowed_path_prefixes = allowed_paths_raw.split(",").map((s) => s.trim()).filter(Boolean);
    if (create_secrets.length > 0) payload.create_secrets = create_secrets;

    const result = await apiPost("/v1/service-profiles", payload);
    if (result.error) {
      showToast(result.error.message || "Failed to create service profile", true);
      setFormBusy("form-create-profile", false);
      return;
    }

    if (result.data?.name) {
      const note = result.data.created_secrets && result.data.created_secrets.length ? ` (created ${result.data.created_secrets.length} secret(s))` : "";
      showToast(`Service profile '${result.data.name}' created successfully!${note}`);
      closeModal("modal-create-profile");
      loadSecrets();
      loadSecretPickerList();
      loadProfiles();
    } else {
      showToast("Failed to create service profile", true);
    }
    setFormBusy("form-create-profile", false);
  });
}

// ── Edit profile ─────────────────────────────────────────────────────
// Re-renders the dynamic auth inputs for the edit modal. Unlike create,
// editing cannot mint new secrets inline — existing secrets only.
export function renderEditProfileAuthFields(method, selected = {}) {
  const container = document.getElementById("edit-profile-auth-fields");
  if (!container) return;

  const secretOptions = getSecretPickerOptions();
  const secretSelectOptions = secretOptions
    ? `<option value="">— Select a secret —</option>${secretOptions}`
    : `<option value="">— No secrets available —</option>`;
  const withSelected = (html, current) => {
    if (!current) return html;
    const esc = escapeHtml(current);
    if (html.includes(`value="${esc}"`)) {
      return html.replace(`value="${esc}"`, `value="${esc}" selected`);
    }
    // The bound secret no longer exists (deleted/renamed): show it as a
    // disabled selected placeholder instead of silently defaulting to the
    // first option, which would rebind the profile to the wrong credential
    // on Save.
    return html.replace(
      /(<option value="">[^<]*<\/option>)/,
      `$1<option value="${esc}" selected disabled>(missing) ${esc}</option>`,
    );
  };

  let fieldsHtml = "";

  if (method === "basic") {
    const userSelect = withSelected(`
      <div class="form-group">
        <label class="form-label">Basic Auth Username Secret</label>
        <select id="edit-profile-user-secret-select" class="form-select">
          ${secretSelectOptions}
        </select>
      </div>
    `, selected.user_secret_name);
    fieldsHtml += userSelect;
  } else if (method === "header") {
    fieldsHtml += `
      <div class="form-group">
        <label class="form-label">Header Name (e.g. X-API-Key)</label>
        <input type="text" id="edit-profile-header-name" class="form-input" required placeholder="X-API-Key" value="${escapeHtml(selected.header_name || "")}">
      </div>
    `;
  } else if (method === "cookie") {
    fieldsHtml += `
      <div class="form-group">
        <label class="form-label">Cookie Name (e.g. session)</label>
        <input type="text" id="edit-profile-cookie-name" class="form-input" required placeholder="session" value="${escapeHtml(selected.cookie_name || "")}">
      </div>
    `;
  }

  const labelText = method === "basic" ? "Basic Auth Password Secret" : method === "header" ? "Header Value Secret" : method === "cookie" ? "Cookie Value Secret" : "Bearer Token Secret";
  const passSelect = withSelected(`
    <div class="form-group">
      <label class="form-label">${labelText}</label>
      <select id="edit-profile-pass-secret-select" class="form-select" required>
        ${secretSelectOptions}
      </select>
    </div>
  `, selected.pass_secret_name);
  fieldsHtml += passSelect;

  container.innerHTML = fieldsHtml;
}

export async function openEditProfileModal(profileId) {
  const profile = (getState().profilesList || []).find((p) => p.id === profileId);
  if (!profile) {
    showToast("Profile not found — try reloading the Services tab.", true);
    return;
  }

  const form = document.querySelector("#modal-edit-profile form");
  if (form) form.reset();

  setState({ currentEditProfile: profile });
  const serviceEl = document.getElementById("edit-profile-service");
  if (serviceEl) serviceEl.value = profile.name;
  const routeEl = document.getElementById("edit-profile-route");
  if (routeEl) routeEl.textContent = `${getCurrentVaultOrigin()}/proxy/${profile.name}/...`;
  const targetEl = document.getElementById("edit-profile-target");
  if (targetEl) targetEl.value = profile.target_url;
  const authEl = document.getElementById("edit-profile-auth-method");
  if (authEl) authEl.value = profile.auth_method;
  const methodsEl = document.getElementById("edit-profile-allowed-methods");
  if (methodsEl) methodsEl.value = Array.isArray(profile.allowed_methods) ? profile.allowed_methods.join(", ") : "";
  const pathsEl = document.getElementById("edit-profile-allowed-paths");
  if (pathsEl) pathsEl.value = Array.isArray(profile.allowed_path_prefixes) ? profile.allowed_path_prefixes.join(", ") : "";
  const privateEl = document.getElementById("edit-profile-allow-private-network");
  if (privateEl) privateEl.checked = Boolean(profile.allow_private_network);

  renderEditProfileAuthFields(profile.auth_method, profile);

  // Dropdowns must show the complete vault, not a filtered Secrets-tab view.
  if (getState().secretPickerList.length === 0) {
    void loadSecretPickerList().then(() => {
      if (document.getElementById("modal-edit-profile")?.classList.contains("active")) {
        const method = document.getElementById("edit-profile-auth-method")?.value || profile.auth_method;
        renderEditProfileAuthFields(method, getState().currentEditProfile || profile);
      }
    });
  }

  openModal("modal-edit-profile", { focusSelector: "#edit-profile-target" });
}

export async function submitUpdateProfile() {
  await withMutationGuard("update-profile", async () => {
    setFormBusy("form-edit-profile", true);
    const profile = getState().currentEditProfile;
    if (!profile) {
      showToast("No profile selected for editing.", true);
      setFormBusy("form-edit-profile", false);
      return;
    }

    const enteredTargetUrl = document.getElementById("edit-profile-target").value.trim();
    const routePreview = buildProfileRoutePreview(enteredTargetUrl, profile.name, getCurrentVaultOrigin());
    const target_url = routePreview.valid ? routePreview.targetOrigin : enteredTargetUrl;
    const auth_method = document.getElementById("edit-profile-auth-method").value;
    const header_name = document.getElementById("edit-profile-header-name")?.value.trim() || null;
    const cookie_name = document.getElementById("edit-profile-cookie-name")?.value.trim() || null;
    const user_secret_name = auth_method === "basic" ? (document.getElementById("edit-profile-user-secret-select")?.value || null) : null;
    const pass_secret_name = document.getElementById("edit-profile-pass-secret-select")?.value || "";

    if (!pass_secret_name) {
      showToast("Please select a credential secret", true);
      setFormBusy("form-edit-profile", false);
      return;
    }

    const allowed_methods_raw = document.getElementById("edit-profile-allowed-methods")?.value.trim() || "";
    const allowed_paths_raw = document.getElementById("edit-profile-allowed-paths")?.value.trim() || "";
    const allow_private_network = !!document.getElementById("edit-profile-allow-private-network")?.checked;

    const payload = { name: profile.name, target_url, auth_method, user_secret_name, pass_secret_name, header_name, cookie_name, allow_private_network };
    // Blank policy fields mean "all supported" — omit them so the server applies
    // its defaults, exactly like the create flow (an empty array would be a 400).
    if (allowed_methods_raw) payload.allowed_methods = allowed_methods_raw.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
    if (allowed_paths_raw) payload.allowed_path_prefixes = allowed_paths_raw.split(",").map((s) => s.trim()).filter(Boolean);

    const result = await apiPut(`/v1/service-profiles/${encodeURIComponent(profile.id)}`, payload);
    if (result.error) {
      showToast(result.error.message || "Failed to update service profile", true);
      setFormBusy("form-edit-profile", false);
      return;
    }

    showToast(`Service profile '${profile.name}' updated successfully!`);
    closeModal("modal-edit-profile");
    setState({ currentEditProfile: null });
    loadProfiles();
    setFormBusy("form-edit-profile", false);
  });
}

export function deleteProfile(id) {
  promptConfirmAction("\uD83D\uDDD1\uFE0F Delete Service Profile", "Are you sure you want to delete this service proxy profile?", "Yes, Delete Profile", async () => {
    const result = await apiDelete(`/v1/service-profiles/${encodeURIComponent(id)}`);
    if (result.error) {
      showToast(result.error.message || "Failed to delete profile", true);
      return;
    }
    if (result.data?.deleted) {
      showToast("Service profile deleted successfully!");
      loadProfiles();
    } else {
      showToast("Failed to delete profile", true);
    }
  });
}
