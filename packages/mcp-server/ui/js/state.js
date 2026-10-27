const state = {
  activeToken: localStorage.getItem("sv_session_token") || "",
  stepUpToken: "",
  pendingStepUpResource: "",
  pendingRegenerateClientId: "",
  pendingRegenerateAppName: "",
  pendingRevealSecretName: null,
  pendingRevealClientId: null,
  currentRotateSecretName: null,
  currentRevealedKey: "",
  revealTimerInterval: null,
  currentUser: null,
  currentUserHasPasskey: false,
  currentUserHasTotp: false,
  currentBackupCodesRemaining: 0,
  pendingBackupCodes: [],
  secretsList: [],
  // Complete unfiltered secret list (all pages) used by pickers/dropdowns —
  // deliberately separate from secretsList so table search/filter/pagination
  // state can never leak into the secret dropdowns (e.g. in profile modals).
  secretPickerList: [],
  secretPagination: { pageSize: 25, page: 1, hasNext: false },
  clientAppsList: [],
  clientPagination: { pageSize: 25, page: 1, hasNext: false },
  profilesList: [],
  currentEditProfile: null,
  activityRows: [],
  activeClientLogs: [],
  activeResetUserId: null,
  allUniqueTags: [],
  resourceStates: {
    secrets: { loading: false, error: null },
    clients: { loading: false, error: null },
    profiles: { loading: false, error: null },
    users: { loading: false, error: null },
    passkeys: { loading: false, error: null },
    logs: { loading: false, error: null },
  },
};

export function getState() {
  return state;
}

export function setState(partial) {
  Object.assign(state, partial);
}

export function setResourceState(resource, partial) {
  const current = state.resourceStates[resource] || {};
  state.resourceStates[resource] = { ...current, ...partial };
}

export function getResourceState(resource) {
  return state.resourceStates[resource] || { loading: false, error: null };
}
