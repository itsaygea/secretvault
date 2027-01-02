#!/usr/bin/env bash
# Focused regression tests for upgrade-server.sh legacy heal and
# install-server.sh existing-.env fast path (bundled postgres-init render).
# Stub docker/curl/git-fetch; no network, no real containers.
# Run: bash scripts/test-deploy-scripts.sh   (exits non-zero on any failure)

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REAL_GIT="$(command -v git)"
export REAL_GIT
# Served by the curl stub when a run must fetch the helper (e.g. this
# checkout has uncommitted changes, so the local-trust path is refused).
export REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh"
for c in python3 flock mktemp timeout setsid; do
  command -v "$c" >/dev/null 2>&1 || { echo "missing required command: $c" >&2; exit 2; }
done

WORK="$(mktemp -d)"
STUB_BIN="$WORK/stub-bin"
mkdir -p "$STUB_BIN"
# Isolate HOME so installer/upgrader writes (e.g. the server-only
# `secretvault` shim) stay inside the sandbox, not the runner's real home.
export HOME="$WORK/home"
mkdir -p "$HOME"
PASS_N=0
FAIL_N=0

cleanup() {
  if [ "$FAIL_N" -eq 0 ]; then rm -rf "$WORK"; else echo "Work dir kept for debugging: $WORK"; fi
}
trap cleanup EXIT

pass() { PASS_N=$((PASS_N + 1)); echo "ok - $1"; }
fail() { FAIL_N=$((FAIL_N + 1)); echo "FAIL - $1"; }
assert_eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got: $2 | want: $3)"; fi; }
assert_ne() { if [ "$2" != "$3" ]; then pass "$1"; else fail "$1 (both: $2)"; fi; }
assert_contains() { if grep -qF -- "$3" "$2" 2>/dev/null; then pass "$1"; else fail "$1 (missing '$3' in $2)"; sed 's/^/    | /' "$2" 2>/dev/null | tail -n 15; fi; }
assert_not_contains() { if grep -qF -- "$3" "$2" 2>/dev/null; then fail "$1 (unexpected '$3' in $2)"; else pass "$1"; fi; }
assert_file() { if [ -f "$2" ]; then pass "$1"; else fail "$1 (no file: $2)"; fi; }
assert_no_file() { if [ ! -e "$2" ]; then pass "$1"; else fail "$1 (unexpected file: $2)"; fi; }
assert_mode_644() { if [ "$(stat -c %a "$2" 2>/dev/null)" = "644" ]; then pass "$1"; else fail "$1 (mode: $(stat -c %a "$2" 2>/dev/null))"; fi; }

# --- stubs ------------------------------------------------------------------
cat > "$STUB_BIN/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${DOCKER_STUB_LOG:-/dev/null}"
case "$*" in
  *"compose version"*) echo "Docker Compose version v2.stub" ;;
  *"ps -q postgres"*) echo "fake-postgres-id" ;;
  *"secretvault-mcp wget"*) echo '{"status":"ok"}' ;;
  *"exec -T postgres pg_dumpall"*) echo "-- fake globals" ;;
  *"exec -T postgres pg_dump"*) echo "fake-dump" ;;
  *"inspect --format"*"working_dir"*)
    [ -n "${DOCKER_STUB_LABEL_WORKING_DIR:-}" ] && printf '%s\n' "$DOCKER_STUB_LABEL_WORKING_DIR" ;;
  *"inspect --format"*"config_files"*)
    [ -n "${DOCKER_STUB_LABEL_CONFIG_FILES:-}" ] && printf '%s\n' "$DOCKER_STUB_LABEL_CONFIG_FILES" ;;
  *) : ;;
esac
exit 0
EOF
cat > "$STUB_BIN/curl" <<'EOF'
#!/usr/bin/env bash
# Logs every invocation; serves release-API + compare + helper fetches from env
# fixtures (modes: ok|fail|partial); anything else answers ok.
printf '%s\n' "$*" >> "${CURL_STUB_LOG:-/dev/null}"
_out=""; _url=""; _prev=""; _write_fmt=""
for _a in "$@"; do
  [ "$_prev" = "-o" ] && _out="$_a"
  [ "$_prev" = "-w" ] && _write_fmt="$_a"
  case "$_a" in http*://*) _url="$_a" ;; esac
  _prev="$_a"
done
_emit_resp() {
  local _body="$1" _code="${2:-200}"
  printf '%s' "$_body"
  if [ -n "$_write_fmt" ]; then printf '\n%s' "$_code"; fi
}
case "$_url" in
  */compare/*)
    if [ -n "${CURL_STUB_COMPARE_CODE:-}" ] && [ "$CURL_STUB_COMPARE_CODE" != "200" ]; then
      _emit_resp '{"message":"stub compare error"}' "$CURL_STUB_COMPARE_CODE"; exit 0
    fi
    if [ -n "${CURL_STUB_COMPARE_RAW:-}" ]; then
      _emit_resp "$CURL_STUB_COMPARE_RAW" 200; exit 0
    fi
    _emit_resp "{\"status\":\"${CURL_STUB_COMPARE_STATUS:-behind}\"}" 200 ;;
  */releases/latest*|*api.github.com*|*/api/main*)
    if [ "${CURL_STUB_API_MODE:-ok}" = "fail" ]; then exit 22; fi
    if [ -n "${CURL_STUB_API_CODE:-}" ] && [ "$CURL_STUB_API_CODE" != "200" ]; then
      _emit_resp '{"message":"stub error"}' "$CURL_STUB_API_CODE"; exit 0
    fi
    if [ -n "${CURL_STUB_API_TAG:-}" ]; then
      _emit_resp "{\"tag_name\":\"${CURL_STUB_API_TAG}\"}" 200
    elif [ -n "${CURL_STUB_API_SHA:-}" ]; then
      _emit_resp '{"tag_name":"v-stub"}' 200
    else
      _emit_resp '{"tag_name":"v-stub"}' 200
    fi ;;
  *scripts/deploy-common.sh*)
    if [ "${CURL_STUB_HELPER_MODE:-ok}" = "fail" ]; then exit 22; fi
    if [ "${CURL_STUB_HELPER_MODE:-ok}" = "partial" ]; then
      printf '# truncated helper\nsv_env_value() { printf "x"; }\n' > "${_out:-/dev/stdout}"
    elif [ -n "${_out:-}" ] && [ -n "${SV_DEPLOY_COMMON:-}" ]; then cp "$SV_DEPLOY_COMMON" "$_out"
    elif [ -n "${REAL_HELPER:-}" ]; then cat "$REAL_HELPER" > "${_out:-/dev/stdout}"
    fi ;;
  *) _emit_resp '{"status":"ok"}' 200 ;;
esac
exit 0
EOF
cat > "$STUB_BIN/git" <<'EOF'
#!/usr/bin/env bash
# Redirect fetch and ls-remote to a local test remote/SHA when configured;
# delegate everything else to real git.
if [ "${1:-}" = "-C" ] && [ "${3:-}" = "fetch" ]; then
  _dir="$2"; _sha=""; _unshallow=""
  for _a in "$@"; do
    [ "$_a" = "--unshallow" ] && _unshallow="--unshallow"
    _sha="$_a"
  done
  exec "$REAL_GIT" -C "$_dir" fetch --no-tags ${_unshallow:+"$_unshallow"} "$TEST_REMOTE" "$_sha"
fi
if [ "${1:-}" = "ls-remote" ]; then
  if [ -n "${STUB_LS_REMOTE_OUT:-}" ]; then
    printf '%b' "$STUB_LS_REMOTE_OUT"
    exit 0
  fi
  if [ -n "${CURL_STUB_API_SHA:-}" ]; then
    printf '%s\trefs/tags/%s\n' "${STUB_TAG_OBJ_SHA:-$CURL_STUB_API_SHA}" "${CURL_STUB_API_TAG:-v-stub}"
    if [ -n "${STUB_TAG_OBJ_SHA:-}" ]; then
      printf '%s\trefs/tags/%s^{}\n' "$CURL_STUB_API_SHA" "${CURL_STUB_API_TAG:-v-stub}"
    fi
    exit 0
  fi
  if [ -n "${TEST_REMOTE:-}" ]; then
    shift
    _args=()
    for _a in "$@"; do
      case "$_a" in
        https://github.com/itsaygea/secretvault.git) _args+=("$TEST_REMOTE") ;;
        *) _args+=("$_a") ;;
      esac
    done
    exec "$REAL_GIT" ls-remote "${_args[@]}"
  fi
fi
exec "$REAL_GIT" "$@"
EOF
cat > "$STUB_BIN/ptyrun.py" <<'EOF'
import os, pty, select, sys, time
cwd, answer, cmd = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3:]
wait_for = os.environ.get("PTYRUN_WAIT_FOR", "").encode()
pid, fd = pty.fork()
if pid == 0:
    os.chdir(cwd)
    os.execvp(cmd[0], cmd)
seen = b""
sent = False
def emit(data):
    if data:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
status = None
deadline = time.time() + 25
while time.time() < deadline:
    wpid, st = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        status = st
        break
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if data:
            emit(data)
            seen += data
    if not sent and (not wait_for or wait_for in seen):
        os.write(fd, answer.encode())
        sent = True
if status is None:
    os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
    sys.stdout.write("[ptyrun timeout]\n")
while True:
    r, _, _ = select.select([fd], [], [], 0.2)
    if not r:
        break
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    emit(data)
sys.exit(os.waitstatus_to_exitcode(status))
EOF
cat > "$STUB_BIN/pg_dump" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$STUB_BIN/pg_dumpall" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$STUB_BIN/docker" "$STUB_BIN/curl" "$STUB_BIN/git" "$STUB_BIN/pg_dump" "$STUB_BIN/pg_dumpall"

pty_run() { # cwd answer logfile cmd...
  local cwd="$1" answer="$2" log="$3"
  shift 3
  timeout 30 python3 "$STUB_BIN/ptyrun.py" "$cwd" "$answer" "$@" > "$log" 2>&1
}

# --- upgrade-server.sh sandboxes --------------------------------------------
STAMPED_PW="stamp3dP4ssw0rd"
SB=""; APP=""; BKP=""; HEAD_SHA=""

make_upgrade_sandbox() {
  SB="$WORK/$1"; APP="$SB/app"; BKP="$SB/backups"
  mkdir -p "$APP/bundled"
  cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
  cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
  cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
  printf '# Sandbox\n' > "$APP/README.md"
  printf 'POSTGRES_PASSWORD=testpgpw\nPGRST_JWT_SECRET=testjwt\nSECRETVAULT_MASTER_KEY=deadbeef\n' > "$APP/.env"
  chmod 600 "$APP/.env"
  "$REAL_GIT" -C "$APP" init -q -b main
  "$REAL_GIT" -C "$APP" config user.email test@example.invalid
  "$REAL_GIT" -C "$APP" config user.name Sandbox
  "$REAL_GIT" -C "$APP" add bundled/postgres-init.sql docker-compose.yml docker-compose.bundled.yml README.md
  "$REAL_GIT" -C "$APP" commit -qm init
  HEAD_SHA="$("$REAL_GIT" -C "$APP" rev-parse HEAD)"
}

stamp_template() { sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$APP/bundled/postgres-init.sql"; }

run_upgrade() {
  ( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="${TEST_REMOTE:-}" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_HELPER_MODE="${CURL_STUB_HELPER_MODE:-ok}" CURL_STUB_API_SHA="${CURL_STUB_API_SHA:-}" \
      SECRETVAULT_COMPOSE_MODE="${SECRETVAULT_COMPOSE_MODE:-bundled}" DOCKER_STUB_LOG="$SB/docker.log" \
      DOCKER_STUB_LABEL_WORKING_DIR="${DOCKER_STUB_LABEL_WORKING_DIR:-}" \
      DOCKER_STUB_LABEL_CONFIG_FILES="${DOCKER_STUB_LABEL_CONFIG_FILES:-}" \
      timeout 60 bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" "$@" \
      > "$SB/out.log" 2>&1 )
}

# Piped form (curl | bash -s): stdin is the script itself, so no sibling
# helper exists and the /dev/tty confirmation path is the only prompt route.
run_upgrade_piped() {
  ( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="${TEST_REMOTE:-}" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_HELPER_MODE="${CURL_STUB_HELPER_MODE:-ok}" CURL_STUB_API_SHA="${CURL_STUB_API_SHA:-}" \
      SECRETVAULT_COMPOSE_MODE="${SECRETVAULT_COMPOSE_MODE:-bundled}" DOCKER_STUB_LOG="$SB/docker.log" \
      DOCKER_STUB_LABEL_WORKING_DIR="${DOCKER_STUB_LABEL_WORKING_DIR:-}" \
      DOCKER_STUB_LABEL_CONFIG_FILES="${DOCKER_STUB_LABEL_CONFIG_FILES:-}" \
      timeout 60 bash -s -- --dir "$APP" --backup-dir "$BKP" "$@" \
      < "$REPO_ROOT/upgrade-server.sh" > "$SB/out.log" 2>&1 )
}

assert_untouched() { # desc-prefix: tracked still stamped, .env has no SV pw, no rendered
  assert_contains "$1: tracked file still stamped" "$APP/bundled/postgres-init.sql" "$STAMPED_PW"
  assert_not_contains "$1: .env unchanged" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD"
  assert_no_file "$1: no rendered file" "$APP/bundled/postgres-init.rendered.sql"
}

echo "== upgrade: stamped-only heal (already at release) =="
make_upgrade_sandbox s1; stamp_template
run_upgrade --ref "$HEAD_SHA" --yes; rc=$?
assert_eq "s1 exit 0" "$rc" 0
assert_contains "s1 tracked template restored" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_not_contains "s1 tracked template unstamped" "$APP/bundled/postgres-init.sql" "$STAMPED_PW"
assert_contains "s1 password persisted to .env" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"
assert_contains "s1 rendered carries password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"
assert_not_contains "s1 rendered has no placeholder" "$APP/bundled/postgres-init.rendered.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_not_contains "s1 no spurious warning" "$SB/out.log" "no SV_AUTHENTICATOR_PASSWORD found"
if "$REAL_GIT" -C "$APP" diff --quiet; then pass "s1 working tree clean for tracked files"; else fail "s1 working tree clean for tracked files"; fi
assert_contains "s1 bundled deploy runs migrate explicitly" "$SB/docker.log" "run --rm migrate"
if find "$BKP" -name SHA256SUMS -print -quit | grep -q .; then pass "s1 already-at-release backup written"; else fail "s1 already-at-release backup written"; fi
if find "$BKP" -name secretvault.pg_dump -print -quit | grep -q .; then pass "s1 already-at-release database backup written"; else fail "s1 already-at-release database backup written"; fi
S1_BACKUP_ENV="$(find "$BKP" -name .env -print -quit 2>/dev/null)"
if [ -n "$S1_BACKUP_ENV" ] && ! grep -q "SV_AUTHENTICATOR_PASSWORD" "$S1_BACKUP_ENV"; then
  pass "s1 backup .env predates heal"
else
  fail "s1 backup .env predates heal"
fi
S1_BACKUP_TGZ="$(find "$BKP" -name secretvault-project.tgz -print -quit 2>/dev/null)"
if [ -n "$S1_BACKUP_TGZ" ] && tar -xOzf "$S1_BACKUP_TGZ" ./bundled/postgres-init.sql 2>/dev/null | grep -q "$STAMPED_PW"; then
  pass "s1 project backup predates heal"
else
  fail "s1 project backup predates heal"
fi

echo "== upgrade: extra local change beyond stamp stops =="
make_upgrade_sandbox s2; stamp_template
printf '\n-- operator note\n' >> "$APP/bundled/postgres-init.sql"
run_upgrade --ref "$HEAD_SHA" --yes; rc=$?
assert_ne "s2 exit non-zero" "$rc" 0
assert_contains "s2 says why" "$SB/out.log" "beyond the legacy stamped authenticator password"
assert_contains "s2 extra change preserved" "$APP/bundled/postgres-init.sql" "operator note"
assert_not_contains "s2 .env unchanged" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD"
assert_no_file "s2 no rendered file" "$APP/bundled/postgres-init.rendered.sql"

echo "== upgrade: invalid ref leaves checkout untouched =="
make_upgrade_sandbox s3; stamp_template
run_upgrade --ref deadbeef --yes; rc=$?
assert_ne "s3 exit non-zero" "$rc" 0
assert_untouched s3

echo "== upgrade: detached HEAD leaves checkout untouched =="
make_upgrade_sandbox s4; stamp_template
"$REAL_GIT" -C "$APP" checkout -q --detach HEAD
run_upgrade --ref "$HEAD_SHA" --yes; rc=$?
assert_ne "s4 exit non-zero" "$rc" 0
assert_untouched s4

echo "== upgrade: lock held leaves checkout untouched =="
make_upgrade_sandbox s5; stamp_template
mkdir -p "$BKP"
exec 9>"$BKP/.server-upgrade.lock"
flock 9 || fail "s5 could not take lock"
run_upgrade --ref "$HEAD_SHA" --yes; rc=$?
exec 9>&-
assert_ne "s5 exit non-zero" "$rc" 0
assert_untouched s5

echo "== upgrade: dry run changes nothing =="
make_upgrade_sandbox s6; stamp_template
run_upgrade --ref "$HEAD_SHA" --dry-run; rc=$?
assert_eq "s6 exit 0" "$rc" 0
assert_contains "s6 dry notice" "$SB/out.log" "a real run would preserve its password"
assert_untouched s6

echo "== upgrade: declined confirmation leaves checkout untouched =="
make_upgrade_sandbox s7; stamp_template
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" SECRETVAULT_COMPOSE_MODE=bundled \
    DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$SB" "n\n" "$SB/out.log" bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" --ref "$HEAD_SHA" ); rc=$?
assert_ne "s7 exit non-zero" "$rc" 0
assert_untouched s7

echo "== upgrade: normal fast-forward path heals then applies =="
make_upgrade_sandbox s8
"$REAL_GIT" -C "$APP" clone -q --bare "$APP" "$SB/remote.git"
printf '# Release 2\n' >> "$APP/README.md"
"$REAL_GIT" -C "$APP" add README.md
"$REAL_GIT" -C "$APP" commit -qm release2
RELEASE_SHA="$("$REAL_GIT" -C "$APP" rev-parse HEAD)"
"$REAL_GIT" -C "$APP" push -q "$SB/remote.git" main
"$REAL_GIT" -C "$APP" reset -q --hard "$HEAD_SHA"
stamp_template
TEST_REMOTE="$SB/remote.git" run_upgrade --ref "$RELEASE_SHA" --yes; rc=$?
assert_eq "s8 exit 0" "$rc" 0
assert_eq "s8 HEAD advanced to release" "$("$REAL_GIT" -C "$APP" rev-parse HEAD)" "$RELEASE_SHA"
assert_contains "s8 tracked template restored" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_contains "s8 password persisted to .env" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"
assert_contains "s8 rendered carries password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"
assert_contains "s8 heal reported" "$SB/out.log" "authenticator password preserved in .env"
if find "$BKP" -name .env -print -quit | grep -q .; then pass "s8 backup taken before heal"; else fail "s8 backup taken before heal"; fi

echo "== upgrade: .env password wins over stamped when both present =="
make_upgrade_sandbox s9; stamp_template
printf "SV_AUTHENTICATOR_PASSWORD='envpw123ABC'\n" >> "$APP/.env"
run_upgrade --ref "$HEAD_SHA" --yes; rc=$?
assert_eq "s9 exit 0" "$rc" 0
assert_contains "s9 .env keeps its password" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='envpw123ABC'"
assert_contains "s9 rendered uses .env password" "$APP/bundled/postgres-init.rendered.sql" "envpw123ABC"
assert_not_contains "s9 rendered ignores stamped" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"

echo "== install: existing bundled .env renders init SQL on fast path =="
SB="$WORK/i1"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD='pgpw'\nPGRST_JWT_SECRET='jwt'\nSV_AUTHENTICATOR_PASSWORD='envpw123ABC'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i1 exit 0" "$rc" 0
assert_file "i1 rendered file created" "$APP/bundled/postgres-init.rendered.sql"
assert_contains "i1 rendered carries .env password" "$APP/bundled/postgres-init.rendered.sql" "envpw123ABC"
assert_not_contains "i1 rendered has no placeholder" "$APP/bundled/postgres-init.rendered.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_mode_644 "i1 rendered readable by postgres user" "$APP/bundled/postgres-init.rendered.sql"
assert_contains "i1 compose up uses bundled overlay" "$SB/docker.log" "docker-compose.bundled.yml"

echo "== install: legacy stamped template supplies password on fast path =="
SB="$WORK/i2"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD='pgpw'\nPGRST_JWT_SECRET='jwt'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i2 exit 0" "$rc" 0
assert_contains "i2 rendered carries stamped password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"
assert_not_contains "i2 rendered has no placeholder" "$APP/bundled/postgres-init.rendered.sql" "__SV_AUTHENTICATOR_PASSWORD__"

echo "== install: external .env fast path renders nothing =="
SB="$WORK/i3"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_DATABASE_URL='postgresql://u:p@db:5432/x'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i3 exit 0" "$rc" 0
assert_no_file "i3 no rendered file" "$APP/bundled/postgres-init.rendered.sql"
assert_not_contains "i3 compose up without bundled overlay" "$SB/docker.log" "docker-compose.bundled.yml"

echo "== helper: .env reading, bundled rule, legacy password, render =="
. "$REPO_ROOT/scripts/deploy-common.sh"
HDIR="$WORK/helper"; mkdir -p "$HDIR/bundled"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$HDIR/bundled/postgres-init.sql"
printf 'POSTGRES_PASSWORD=\nPGRST_JWT_SECRET=\n' > "$HDIR/e1.env"
if sv_env_is_bundled "$HDIR/e1.env"; then fail "h1 blank credentials not bundled"; else pass "h1 blank credentials not bundled"; fi
printf "POSTGRES_PASSWORD=''\nPGRST_JWT_SECRET='jwtsecret'\n" > "$HDIR/e2.env"
if sv_env_is_bundled "$HDIR/e2.env"; then fail "h2 quoted-empty password not bundled"; else pass "h2 quoted-empty password not bundled"; fi
printf 'POSTGRES_PASSWORD="pgpw"\nPGRST_JWT_SECRET=jwtsecret\nPOSTGRES_PASSWORD=lastwins\n' > "$HDIR/e3.env"
if sv_env_is_bundled "$HDIR/e3.env"; then pass "h3 filled credentials are bundled"; else fail "h3 filled credentials are bundled"; fi
assert_eq "h3 last value wins, quotes stripped" "$(sv_env_value "$HDIR/e3.env" POSTGRES_PASSWORD)" "lastwins"
if sv_env_value "$HDIR/e3.env" MISSING_KEY >/dev/null 2>&1; then fail "h4 missing key returns non-zero"; else pass "h4 missing key returns non-zero"; fi
printf "SV_AUTHENTICATOR_PASSWORD='envpw999'\n" > "$HDIR/e4.env"
sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$HDIR/bundled/postgres-init.sql"
assert_eq "h5 .env password wins over stamped" "$(sv_authenticator_password "$HDIR" "$HDIR/e4.env")" "envpw999"
printf '# none\n' > "$HDIR/e5.env"
assert_eq "h6 stamped template fallback" "$(sv_authenticator_password "$HDIR" "$HDIR/e5.env")" "$STAMPED_PW"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$HDIR/bundled/postgres-init.sql"
assert_eq "h7 placeholder yields empty" "$(sv_authenticator_password "$HDIR" "$HDIR/e5.env")" ""
if sv_render_bundled_init "$HDIR"; then fail "h8 render without password fails"; else pass "h8 render without password fails"; fi
assert_no_file "h8 nothing rendered" "$HDIR/bundled/postgres-init.rendered.sql"

printf '# top comment\nPORT=3004\nSECRETVAULT_MASTER_KEY=oldkey\nUNKNOWN_X = spaced value\nSECRETVAULT_DATABASE_SSL_CA_FILE=/path/ca.pem\n# trailing comment\n' > "$HDIR/e6.env"
sv_env_apply "$HDIR/e6.env" "$HDIR/e6.out" "SECRETVAULT_MASTER_KEY=newkey" "PORT=3004" "ADDED_KEY=addedval" "MISSING_EMPTY="
assert_contains "h9 sv_env_apply replaces changed key" "$HDIR/e6.out" "SECRETVAULT_MASTER_KEY='newkey'"
assert_contains "h9 unchanged key line verbatim" "$HDIR/e6.out" "PORT=3004"
assert_contains "h9 unknown spaced line verbatim" "$HDIR/e6.out" "UNKNOWN_X = spaced value"
assert_contains "h9 TLS CA line verbatim" "$HDIR/e6.out" "SECRETVAULT_DATABASE_SSL_CA_FILE=/path/ca.pem"
assert_contains "h9 comments verbatim" "$HDIR/e6.out" "# top comment"
assert_contains "h9 missing changed key appended" "$HDIR/e6.out" "ADDED_KEY='addedval'"
assert_not_contains "h9 missing empty key not appended" "$HDIR/e6.out" "MISSING_EMPTY"
printf 'SECRETVAULT_MASTER_KEY=oldkey\n' > "$HDIR/e7.env"
chmod 644 "$HDIR/e7.env"
H_BACKUP="$(sv_env_backup "$HDIR/e7.env")"
assert_file "h10 timestamped backup created" "$H_BACKUP"
if [ "$(basename "$H_BACKUP")" != "${H_BACKUP##*/}" ]; then fail "h10 backup basename"; fi
case "$(basename "$H_BACKUP")" in e7.env.backup-*) pass "h10 backup name is timestamped" ;; *) fail "h10 backup name is timestamped (got: $H_BACKUP)" ;; esac
if [ "$(stat -c %a "$H_BACKUP")" = "600" ]; then pass "h10 backup mode 0600"; else fail "h10 backup mode 0600 (got: $(stat -c %a "$H_BACKUP"))"; fi
if cmp -s "$HDIR/e7.env" "$H_BACKUP"; then pass "h10 backup content identical"; else fail "h10 backup content identical"; fi

echo "== install: blank POSTGRES_PASSWORD= (.env.example) fast path is external =="
SB="$WORK/i4"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_DATABASE_URL='postgresql://u:p@db:5432/x'\nPOSTGRES_PASSWORD=\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i4 exit 0 (does not abort as bundled)" "$rc" 0
assert_no_file "i4 no rendered file" "$APP/bundled/postgres-init.rendered.sql"
assert_not_contains "i4 compose up without bundled overlay" "$SB/docker.log" "docker-compose.bundled.yml"

echo "== install: quoted-empty POSTGRES_PASSWORD='' fast path is external =="
SB="$WORK/i5"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_DATABASE_URL='postgresql://u:p@db:5432/x'\nPOSTGRES_PASSWORD=''\nPGRST_JWT_SECRET='jwtsecret'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i5 exit 0" "$rc" 0
assert_no_file "i5 no rendered file" "$APP/bundled/postgres-init.rendered.sql"
assert_not_contains "i5 compose up without bundled overlay" "$SB/docker.log" "docker-compose.bundled.yml"

echo "== install: reconfigure (answer yes) preserves existing bundled secrets =="
SB="$WORK/i6"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_UI_PASSWORD='adminpw1'\nPOSTGRES_PASSWORD='oldpgpw123'\nPGRST_JWT_SECRET='oldjwtsecret123'\nSV_AUTHENTICATOR_PASSWORD='oldauthpw123'\nSECRETVAULT_SUPABASE_SERVICE_KEY='stale'\nSECRETVAULT_DATABASE_URL='postgresql://secretvault:oldpgpw123@postgres:5432/secretvault'\n" > "$APP/.env"
chmod 600 "$APP/.env"
b64url_t() { openssl base64 -A 2>/dev/null | tr '/+' '_-' | tr -d '='; }
_th=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url_t)
_tp=$(printf '{"role":"service_role","iss":"secretvault-bundled","iat":1735689600,"exp":4070908800,"ref":"bundled"}' | b64url_t)
EXPECTED_SVCKEY="$_th.$_tp.$(printf '%s' "$_th.$_tp" | openssl dgst -sha256 -mac HMAC -macopt "key:oldjwtsecret123" -binary 2>/dev/null | b64url_t)"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" 'y\n1\n\n\n\n\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i6 exit 0" "$rc" 0
assert_contains "i6 postgres password preserved" "$APP/.env" "POSTGRES_PASSWORD='oldpgpw123'"
assert_contains "i6 JWT secret preserved" "$APP/.env" "PGRST_JWT_SECRET='oldjwtsecret123'"
assert_contains "i6 authenticator password preserved" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='oldauthpw123'"
assert_contains "i6 app JWT secret equals preserved PGRST secret" "$APP/.env" "SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret123'"
assert_contains "i6 service key re-minted from preserved secret" "$APP/.env" "SECRETVAULT_SUPABASE_SERVICE_KEY='$EXPECTED_SVCKEY'"
assert_not_contains "i6 stale service key replaced" "$APP/.env" "'stale'"
assert_contains "i6 rendered carries preserved authenticator" "$APP/bundled/postgres-init.rendered.sql" "oldauthpw123"

echo "== upgrade: blank POSTGRES_PASSWORD= auto-detects external (dry run) =="
make_upgrade_sandbox s10
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD=\nPGRST_JWT_SECRET=\nSECRETVAULT_DATABASE_URL='postgresql://u:p@db:5432/x'\n" > "$APP/.env"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 60 bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" --ref "$HEAD_SHA" --dry-run \
    > "$SB/out.log" 2>&1 ); rc=$?
assert_eq "s10 exit 0" "$rc" 0
assert_contains "s10 external detected" "$SB/out.log" "external PostgreSQL"
assert_no_file "s10 no rendered file" "$APP/bundled/postgres-init.rendered.sql"

echo "== upgrade: piped (curl|bash -s) one-command heal+upgrade, helper fetched =="
make_upgrade_sandbox s11; stamp_template
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    SV_DEPLOY_COMMON="$REPO_ROOT/scripts/deploy-common.sh" \
    DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 60 bash -s -- --dir "$APP" --backup-dir "$BKP" --ref "$HEAD_SHA" --yes \
    < "$REPO_ROOT/upgrade-server.sh" > "$SB/out.log" 2>&1 ); rc=$?
assert_eq "s11 exit 0" "$rc" 0
assert_contains "s11 template restored" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_contains "s11 password persisted to .env" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"
assert_contains "s11 rendered carries password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"
assert_contains "s11 explicit migrate ran" "$SB/out.log" "bundled migrations applied (migrate one-shot)"

echo "== piped upgrade: helper fetched at resolved release commit, stale checkout helper ignored =="
make_upgrade_sandbox p1
"$REAL_GIT" -C "$APP" clone -q --bare "$APP" "$SB/remote.git"
printf '# Release 2\n' >> "$APP/README.md"
"$REAL_GIT" -C "$APP" add README.md
"$REAL_GIT" -C "$APP" commit -qm release2
RELEASE2_SHA="$("$REAL_GIT" -C "$APP" rev-parse HEAD)"
"$REAL_GIT" -C "$APP" push -q "$SB/remote.git" main
"$REAL_GIT" -C "$APP" reset -q --hard "$HEAD_SHA"
stamp_template
mkdir -p "$APP/scripts"
printf "sv_env_value() { printf 'wrong'; }\nsv_env_is_bundled() { return 1; }\nsv_stamped_authenticator_password() { printf 'wrongpw'; }\nsv_authenticator_password() { printf 'wrongpw'; }\nsv_render_bundled_init() { return 1; }\n" > "$APP/scripts/deploy-common.sh"
TEST_REMOTE="$SB/remote.git" CURL_STUB_API_SHA="$RELEASE2_SHA" run_upgrade_piped --yes; rc=$?
assert_eq "p1 exit 0" "$rc" 0
assert_contains "p1 helper fetched at resolved release" "$SB/curl.log" "/$RELEASE2_SHA/scripts/deploy-common.sh"
assert_not_contains "p1 helper never fetched from main" "$SB/curl.log" "/main/scripts/deploy-common.sh"
assert_eq "p1 HEAD advanced to release" "$("$REAL_GIT" -C "$APP" rev-parse HEAD)" "$RELEASE2_SHA"
assert_contains "p1 password persisted (fetched helper, not stale)" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"
assert_contains "p1 rendered carries password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"

echo "== piped upgrade: helper fetch failure changes nothing =="
make_upgrade_sandbox p2; stamp_template
CURL_STUB_HELPER_MODE=fail run_upgrade_piped --ref "$HEAD_SHA" --yes; rc=$?
assert_ne "p2 exit non-zero" "$rc" 0
assert_contains "p2 says why" "$SB/out.log" "could not load scripts/deploy-common.sh"
assert_untouched p2

echo "== piped upgrade: partial helper fetch changes nothing =="
make_upgrade_sandbox p3; stamp_template
CURL_STUB_HELPER_MODE=partial run_upgrade_piped --ref "$HEAD_SHA" --yes; rc=$?
assert_ne "p3 exit non-zero" "$rc" 0
assert_contains "p3 says incomplete" "$SB/out.log" "incomplete"
assert_untouched p3

echo "== piped upgrade: confirmation accepted via /dev/tty =="
make_upgrade_sandbox p4; stamp_template
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" DOCKER_STUB_LOG="$SB/docker.log" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    pty_run "$SB" "y\n" "$SB/out.log" env PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
      bash -c 'cat "$1" | bash -s -- --dir "$2" --backup-dir "$3" --ref "$4"' \
      _ "$REPO_ROOT/upgrade-server.sh" "$APP" "$BKP" "$HEAD_SHA" ); rc=$?
assert_eq "p4 exit 0" "$rc" 0
assert_contains "p4 template restored" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"

# Interactive discovery helpers: a second nested install under the first.
make_nested_install() {
  local dir="$1"
  mkdir -p "$dir/bundled"
  cp "$REPO_ROOT/bundled/postgres-init.sql" "$dir/bundled/postgres-init.sql"
  cp "$REPO_ROOT/docker-compose.yml" "$dir/docker-compose.yml"
  cp "$REPO_ROOT/docker-compose.bundled.yml" "$dir/docker-compose.bundled.yml"
  printf 'POSTGRES_PASSWORD=testpgpw\nPGRST_JWT_SECRET=testjwt\nSECRETVAULT_MASTER_KEY=deadbeef\n' > "$dir/.env"
  chmod 600 "$dir/.env"
  "$REAL_GIT" -C "$dir" init -q -b main
  "$REAL_GIT" -C "$dir" config user.email test@example.invalid
  "$REAL_GIT" -C "$dir" config user.name Sandbox
  "$REAL_GIT" -C "$dir" add bundled/postgres-init.sql docker-compose.yml docker-compose.bundled.yml
  "$REAL_GIT" -C "$dir" commit -qm nested
  NESTED_SHA="$("$REAL_GIT" -C "$dir" rev-parse HEAD)"
  sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$dir/bundled/postgres-init.sql"
}
pty_piped_plain() { # cwd answer logfile; PTY_API_SHA overrides the release
  local cwd="$1" answer="$2" log="$3"
  mkdir -p "$SB/home"
  ( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" DOCKER_STUB_LOG="$SB/docker.log" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_API_SHA="${PTY_API_SHA:-$HEAD_SHA}" HOME="$SB/home" \
      DOCKER_STUB_LABEL_WORKING_DIR="${DOCKER_STUB_LABEL_WORKING_DIR:-}" \
      DOCKER_STUB_LABEL_CONFIG_FILES="${DOCKER_STUB_LABEL_CONFIG_FILES:-}" \
      pty_run "$cwd" "$answer" "$log" env PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
        REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
        CURL_STUB_API_SHA="${PTY_API_SHA:-$HEAD_SHA}" HOME="$SB/home" \
        SECRETVAULT_COMPOSE_MODE="${SECRETVAULT_COMPOSE_MODE:-bundled}" \
        DOCKER_STUB_LOG="$SB/docker.log" \
        DOCKER_STUB_LABEL_WORKING_DIR="${DOCKER_STUB_LABEL_WORKING_DIR:-}" \
        DOCKER_STUB_LABEL_CONFIG_FILES="${DOCKER_STUB_LABEL_CONFIG_FILES:-}" \
        bash -c 'cat "$1" | bash -s' _ "$REPO_ROOT/upgrade-server.sh" )
}

echo "== interactive: plain piped run in an install dir preselects it, shows mode+target =="
make_upgrade_sandbox x1; stamp_template
pty_piped_plain "$APP" "\ny\n" "$SB/out.log"; rc=$?
assert_eq "x1 exit 0" "$rc" 0
assert_contains "x1 screen lists install" "$SB/out.log" "Existing SecretVault install"
assert_contains "x1 screen shows bundled mode" "$SB/out.log" "bundled PostgreSQL"
assert_contains "x1 screen shows target release" "$SB/out.log" "target release:"
assert_contains "x1 template restored" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"

echo "== interactive: picking #2 upgrades that install only =="
make_upgrade_sandbox x2; stamp_template
make_nested_install "$APP/secretvault"
PTY_API_SHA="$NESTED_SHA" pty_piped_plain "$APP" "2\ny\n" "$SB/out.log"; rc=$?
assert_eq "x2 exit 0" "$rc" 0
assert_contains "x2 nested template restored" "$APP/secretvault/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_contains "x2 outer install untouched (still stamped)" "$APP/bundled/postgres-init.sql" "$STAMPED_PW"

echo "== interactive: no candidate detected, typed path is used =="
make_upgrade_sandbox x3; stamp_template
pty_piped_plain "$SB" "$APP\ny\n" "$SB/out.log"; rc=$?
assert_eq "x3 exit 0" "$rc" 0
assert_contains "x3 screen reports none detected" "$SB/out.log" "No existing SecretVault install was detected"
assert_contains "x3 typed-path install healed" "$APP/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"

echo "== interactive: q at the picker changes nothing =="
make_upgrade_sandbox x4; stamp_template
pty_piped_plain "$APP" "q\n" "$SB/out.log"; rc=$?
assert_ne "x4 exit non-zero" "$rc" 0
assert_untouched x4

echo "== interactive: plain piped run with no tty and no --yes exits clearly =="
make_upgrade_sandbox x5; stamp_template
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    CURL_STUB_API_SHA="$HEAD_SHA" HOME="$SB/home" SECRETVAULT_COMPOSE_MODE=bundled \
    DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 30 setsid --wait bash -s < "$REPO_ROOT/upgrade-server.sh" > "$SB/out.log" 2>&1 ); rc=$?
assert_ne "x5 exit non-zero" "$rc" 0
assert_contains "x5 says re-run with --dir --yes" "$SB/out.log" "--dir <path> --yes"
assert_untouched x5

echo "== install: piped fetches helper and renders on existing-.env fast path =="
SB="$WORK/i7"; APP="$SB/app"
mkdir -p "$APP/bundled" "$SB/home"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD='pgpw'\nPGRST_JWT_SECRET='jwt'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" env PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" \
      DOCKER_STUB_LOG="$SB/docker.log" CURL_STUB_API_SHA="0123456789abcdef0123456789abcdef01234567" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" HOME="$SB/home" \
      bash -c 'cat "$1" | bash -s' _ "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i7 exit 0" "$rc" 0
assert_contains "i7 helper was fetched" "$SB/curl.log" "scripts/deploy-common.sh"
assert_contains "i7 rendered carries stamped password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"

echo "== install: piped helper fetch failure aborts before rendering =="
SB="$WORK/i8"; APP="$SB/app"
mkdir -p "$APP/bundled" "$SB/home"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
sed -i "s/__SV_AUTHENTICATOR_PASSWORD__/$STAMPED_PW/" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD='pgpw'\nPGRST_JWT_SECRET='jwt'\n" > "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" env PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" \
      DOCKER_STUB_LOG="$SB/docker.log" CURL_STUB_API_SHA="0123456789abcdef0123456789abcdef01234567" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_HELPER_MODE=fail HOME="$SB/home" \
      bash -c 'cat "$1" | bash -s' _ "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "i8 exit non-zero" "$rc" 0
assert_contains "i8 says could not load" "$SB/out.log" "could not load scripts/deploy-common.sh"
assert_no_file "i8 no rendered file" "$APP/bundled/postgres-init.rendered.sql"

# --- follow-up review fixes ------------------------------------------------
write_bad_helper() {
  local path="$1"
  mkdir -p "$(dirname "$path")"
  cat > "$path" <<'EOF'
sv_env_value() { printf '%s' ""; }
sv_env_is_bundled() { return 1; }
sv_stamped_authenticator_password() { printf '%s' ""; }
sv_authenticator_password() { printf '%s' ""; }
sv_render_bundled_init() { return 1; }
EOF
}

echo "== helper trust: piped upgrade ignores local helper even at matching HEAD =="
make_upgrade_sandbox h1; stamp_template
write_bad_helper "$APP/scripts/deploy-common.sh"
"$REAL_GIT" -C "$APP" add scripts/deploy-common.sh
"$REAL_GIT" -C "$APP" commit -qm "checkout with local helper"
H1_SHA="$("$REAL_GIT" -C "$APP" rev-parse HEAD)"
stamp_template
run_upgrade_piped --ref "$H1_SHA" --yes; rc=$?
assert_eq "h1 exit 0" "$rc" 0
assert_contains "h1 helper fetched at release commit" "$SB/curl.log" "/$H1_SHA/scripts/deploy-common.sh"
assert_contains "h1 fetched helper healed password" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"
assert_contains "h1 rendered carries password" "$APP/bundled/postgres-init.rendered.sql" "$STAMPED_PW"

echo "== helper trust: file run ignores sibling helper outside its checkout =="
make_upgrade_sandbox h2; stamp_template
cp "$REPO_ROOT/upgrade-server.sh" "$SB/copied-upgrade.sh"
write_bad_helper "$SB/scripts/deploy-common.sh"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 60 bash "$SB/copied-upgrade.sh" --dir "$APP" --backup-dir "$BKP" --ref "$HEAD_SHA" --yes \
    > "$SB/out.log" 2>&1 ); rc=$?
assert_eq "h2 exit 0" "$rc" 0
assert_contains "h2 sibling helper not used, fetched at ref" "$SB/curl.log" "/$HEAD_SHA/scripts/deploy-common.sh"
assert_contains "h2 fetched helper healed password" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='$STAMPED_PW'"

echo "== upgrade: Ctrl-C at confirmation leaves no lock, backup, or file change =="
make_upgrade_sandbox c1; stamp_template
FAKE_RELEASE="0123456789abcdef0123456789abcdef01234567"
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    PTYRUN_WAIT_FOR="[y/N]" \
    pty_run "$SB" "\x03" "$SB/out.log" bash "$REPO_ROOT/upgrade-server.sh" \
      --dir "$APP" --backup-dir "$BKP" --ref "$FAKE_RELEASE" ); rc=$?
assert_ne "c1 ctrl-C non-zero" "$rc" 0
assert_no_file "c1 no lock/backup directory before confirmation" "$BKP"
assert_untouched c1

echo "== interactive: unrelated compose project with matching container name is not offered =="
make_upgrade_sandbox d1
mkdir -p "$SB/other"
printf 'services:\n  unrelated:\n    image: busybox\n    container_name: secretvault-mcp\n' > "$SB/other/docker-compose.yml"
printf 'FOO=bar\n' > "$SB/other/.env"
PTY_API_SHA="$HEAD_SHA" DOCKER_STUB_LABEL_WORKING_DIR="$SB/other" \
  DOCKER_STUB_LABEL_CONFIG_FILES="$SB/other/docker-compose.yml" \
  pty_piped_plain "$SB/other" "q\n" "$SB/out.log"; rc=$?
assert_ne "d1 unrelated project cancels non-zero" "$rc" 0
assert_contains "d1 unrelated project not detected" "$SB/out.log" "No existing SecretVault install was detected"
assert_not_contains "d1 unrelated project not offered" "$SB/out.log" "Existing SecretVault install(s) found"

echo "== upgrade: compose labels from another directory are ignored =="
make_upgrade_sandbox d2
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_DATABASE_URL='postgresql://u:p@db:5432/x'\n" > "$APP/.env"
mkdir -p "$SB/other"
printf '# other\n' > "$SB/other/docker-compose.yml"
SECRETVAULT_COMPOSE_MODE=auto DOCKER_STUB_LABEL_WORKING_DIR="$SB/other" \
  DOCKER_STUB_LABEL_CONFIG_FILES="$SB/other/docker-compose.bundled.yml" \
  run_upgrade --ref "$HEAD_SHA" --dry-run; rc=$?
assert_eq "d2 exit 0" "$rc" 0
assert_contains "d2 selected install is external" "$SB/out.log" "external PostgreSQL"
assert_not_contains "d2 foreign labels ignored" "$SB/out.log" "bundled PostgreSQL Compose service"

echo "== interactive: mistyped path re-prompts and relative path selects nested install =="
make_upgrade_sandbox x6; stamp_template
make_nested_install "$APP/secretvault"
PTY_API_SHA="$NESTED_SHA" pty_piped_plain "$APP" "/no/such/install\nsecretvault\ny\n" "$SB/out.log"; rc=$?
assert_eq "x6 exit 0" "$rc" 0
assert_contains "x6 mistyped path reported" "$SB/out.log" "Cannot use '/no/such/install'"
assert_contains "x6 relative path nested healed" "$APP/secretvault/bundled/postgres-init.sql" "__SV_AUTHENTICATOR_PASSWORD__"
assert_contains "x6 outer untouched" "$APP/bundled/postgres-init.sql" "$STAMPED_PW"

echo "== interactive: unreadable install location is reported unreadable =="
make_upgrade_sandbox x7; stamp_template
chmod 000 "$APP/.env"
PTY_API_SHA="$HEAD_SHA" DOCKER_STUB_LABEL_WORKING_DIR="$APP" \
  DOCKER_STUB_LABEL_CONFIG_FILES="$APP/docker-compose.yml" \
  pty_piped_plain "$SB" "q\n" "$SB/out.log"; rc=$?
chmod 600 "$APP/.env"
assert_ne "x7 unreadable cancels non-zero" "$rc" 0
assert_contains "x7 unreadable reported" "$SB/out.log" "unreadable"
assert_not_contains "x7 not misdescribed as external" "$SB/out.log" "external PostgreSQL"
assert_untouched x7

echo "== interactive: typed unreadable path re-prompts as unreadable =="
make_upgrade_sandbox x8; stamp_template
chmod 000 "$APP/.env"
PTY_API_SHA="$HEAD_SHA" pty_piped_plain "$SB" "$APP\nq\n" "$SB/out.log"; rc=$?
chmod 600 "$APP/.env"
assert_ne "x8 exit non-zero after q" "$rc" 0
assert_contains "x8 typed unreadable reported" "$SB/out.log" "Cannot use '$APP': is unreadable"
assert_untouched x8

echo "== install: reconfigure external keeps existing secrets/settings (Enter keeps) =="
SB="$WORK/i9"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.example.com'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://olduser:old%40pass@db.old:6543/olddb?sslmode=require'
SECRETVAULT_DATABASE_SSL='false'
SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'
SECRETVAULT_EGRESS_ALLOWLIST='https://api.old.example.com'
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
ENV
chmod 600 "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" 'y\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i9 exit 0" "$rc" 0
assert_contains "i9 master key preserved" "$APP/.env" "SECRETVAULT_MASTER_KEY='abc123'"
assert_contains "i9 supabase url preserved" "$APP/.env" "SECRETVAULT_SUPABASE_URL='https://old.example.com'"
assert_contains "i9 service key preserved" "$APP/.env" "SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'"
assert_contains "i9 db url preserved" "$APP/.env" "SECRETVAULT_DATABASE_URL='postgresql://olduser:old%40pass@db.old:6543/olddb?sslmode=require'"
assert_contains "i9 db ssl preserved (original line untouched)" "$APP/.env" "SECRETVAULT_DATABASE_SSL='false'"
assert_contains "i9 pgrst secret preserved" "$APP/.env" "SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'"
assert_contains "i9 admin password preserved" "$APP/.env" "SECRETVAULT_UI_PASSWORD='oldadminpass'"
assert_contains "i9 allowed origins preserved" "$APP/.env" "SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'"
assert_contains "i9 egress allowlist preserved" "$APP/.env" "SECRETVAULT_EGRESS_ALLOWLIST='https://api.old.example.com'"
assert_not_contains "i9 example db host not written" "$APP/.env" "db.example.com"
assert_not_contains "i9 example supabase url not written" "$APP/.env" "supabase.example.com"

echo "== install: reconfigure Supabase keeps existing secrets/settings (Enter keeps) =="
SB="$WORK/i10"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.supabase.co'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://postgres:oldpass@db.old.supabase.co:5432/postgres'
SECRETVAULT_DATABASE_SSL='true'
SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'
SECRETVAULT_EGRESS_ALLOWLIST=''
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
ENV
chmod 600 "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" 'y\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i10 exit 0" "$rc" 0
assert_contains "i10 supabase url preserved" "$APP/.env" "SECRETVAULT_SUPABASE_URL='https://old.supabase.co'"
assert_contains "i10 service key preserved" "$APP/.env" "SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'"
assert_contains "i10 db url preserved" "$APP/.env" "SECRETVAULT_DATABASE_URL='postgresql://postgres:oldpass@db.old.supabase.co:5432/postgres'"
assert_contains "i10 pgrst secret preserved" "$APP/.env" "SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'"
assert_contains "i10 admin password preserved" "$APP/.env" "SECRETVAULT_UI_PASSWORD='oldadminpass'"
assert_not_contains "i10 example supabase url not written" "$APP/.env" "supabase.example.com"

echo "== install: reconfigure Enter-keeps decoded/quoted existing values without rejecting =="
SB="$WORK/i11"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.example.com'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://old%27user:pa%27ss%5c@db.old:6543/olddb?sslmode=require'
SECRETVAULT_DATABASE_SSL='false'
SECRETVAULT_PGRST_JWT_SECRET="old'jwtsecret"
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS="https://old.example.com/with'quote"
SECRETVAULT_EGRESS_ALLOWLIST=''
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
ENV
chmod 600 "$APP/.env"
cp "$APP/.env" "$SB/original.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" 'y\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i11 exit 0 (Enter keeps decoded DB parts and quoted secrets)" "$rc" 0
assert_contains "i11 db url preserved verbatim" "$APP/.env" "SECRETVAULT_DATABASE_URL='postgresql://old%27user:pa%27ss%5c@db.old:6543/olddb?sslmode=require'"
assert_contains "i11 pgrst secret preserved verbatim" "$APP/.env" "SECRETVAULT_PGRST_JWT_SECRET=\"old'jwtsecret\""
assert_contains "i11 allowed origins preserved verbatim" "$APP/.env" "SECRETVAULT_ALLOWED_ORIGINS=\"https://old.example.com/with'quote\""
if cmp -s "$SB/original.env" "$APP/.env"; then pass "i11 .env untouched when Enter keeps everything"; else fail "i11 .env untouched when Enter keeps everything"; fi

echo "== install: newly typed DB password with quote is URL-encoded, not rejected =="
SB="$WORK/i12"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.example.com'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://olduser:oldpass@db.old:6543/olddb'
SECRETVAULT_DATABASE_SSL='false'
SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'
SECRETVAULT_EGRESS_ALLOWLIST=''
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
ENV
chmod 600 "$APP/.env"
I12_ANS=$'y\n\n\n\n\n\n'
I12_ANS+="new'pass"$'\n'
I12_ANS+=$'\n\n\n\n\n\n\n\n\n\n\n\n'
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "$I12_ANS" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "i12 exit 0 (typed DB password is encoded)" "$rc" 0
assert_contains "i12 db url carries encoded password" "$APP/.env" "SECRETVAULT_DATABASE_URL='postgresql://olduser:new%27pass@db.old:6543/olddb'"
assert_not_contains "i12 raw typed password not written" "$APP/.env" "new'pass"

echo "== upgrade: --backup-dir canonicalized before inside-install check =="
make_upgrade_sandbox v1
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 60 bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "./app/backups" \
      --ref "$HEAD_SHA" --dry-run > "$SB/out.log" 2>&1 ); rc=$?
assert_ne "v1 relative inside backup dir rejected" "$rc" 0
assert_contains "v1 says outside install" "$SB/out.log" "backup directory must be outside the deployment directory"
assert_no_file "v1 no inside backup dir created" "$APP/backups"
ln -s "$APP" "$SB/link-to-app"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
    REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    timeout 60 bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$SB/link-to-app/backups" \
      --ref "$HEAD_SHA" --dry-run > "$SB/out.log" 2>&1 ); rc=$?
assert_ne "v1 symlink inside backup dir rejected" "$rc" 0
assert_contains "v1 symlink says outside install" "$SB/out.log" "backup directory must be outside the deployment directory"
assert_no_file "v1 no symlink backup dir created" "$APP/backups"

echo "== install: bundled reconfigure with key file edits only the changed key =="
# $1 = sandbox name, $2 = key-file line, $3 = assertion prefix
run_keyfile_reconf() {
  SB="$WORK/$1"; APP="$SB/app"
  mkdir -p "$APP/bundled"
  cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
  cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
  cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
  {
    printf '# operator comment — do not lose me\n'
    printf '%s\n' "$2"
    printf "SECRETVAULT_SUPABASE_URL='http://postgrest-proxy:8000'\n"
    printf "SECRETVAULT_SUPABASE_SERVICE_KEY='svc-old'\n"
    printf "SECRETVAULT_DATABASE_URL='postgresql://secretvault:oldpgpw@postgres:5432/secretvault'\n"
    printf "SECRETVAULT_DATABASE_SSL='false'\n"
    printf "SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret123'\n"
    printf "SECRETVAULT_UI_PASSWORD='adminpw1'\n"
    printf "SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'\n"
    printf "SECRETVAULT_EGRESS_ALLOWLIST=''\n"
    printf "SECRETVAULT_PUBLISH_HOST='127.0.0.1'\n"
    printf 'PORT=3004\nNODE_ENV=production\nFUTURE_SETTING=keep-me\n'
    printf 'SECRETVAULT_DATABASE_SSL_CA_FILE=/etc/ssl/ca.pem\n'
    printf "SECRETVAULT_DATABASE_SSL_CA='-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----'\n"
    printf 'SECRETVAULT_DATABASE_SSL_SERVERNAME=pg.internal\n'
    printf "POSTGRES_DB='secretvault'\nPOSTGRES_USER='secretvault'\n"
    printf "POSTGRES_PASSWORD='oldpgpw123'\nPGRST_JWT_SECRET='oldjwtsecret123'\nSV_AUTHENTICATOR_PASSWORD='oldauthpw123'\n"
    printf '# trailing operator note\n'
  } > "$APP/.env"
  chmod 640 "$APP/.env"
  cp "$APP/.env" "$SB/original.env"
  ( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
      pty_run "$APP" 'y\n\nhttps://new.example.com\n\n\n\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
  assert_eq "$3 exit 0" "$rc" 0
  assert_contains "$3 only allowed-origins changed" "$APP/.env" "SECRETVAULT_ALLOWED_ORIGINS='https://new.example.com'"
  assert_contains "$3 key-file line preserved verbatim" "$APP/.env" "$2"
  assert_not_contains "$3 no plain master key generated/written" "$APP/.env" "SECRETVAULT_MASTER_KEY='"
  assert_not_contains "$3 no master-key generation prompt" "$SB/out.log" "Automatically generate a random 32-byte key"
  assert_contains "$3 leading comment preserved" "$APP/.env" "# operator comment — do not lose me"
  assert_contains "$3 trailing comment preserved" "$APP/.env" "# trailing operator note"
  assert_contains "$3 PORT preserved" "$APP/.env" "PORT=3004"
  assert_contains "$3 NODE_ENV preserved" "$APP/.env" "NODE_ENV=production"
  assert_contains "$3 unknown key preserved" "$APP/.env" "FUTURE_SETTING=keep-me"
  assert_contains "$3 TLS CA file preserved" "$APP/.env" "SECRETVAULT_DATABASE_SSL_CA_FILE=/etc/ssl/ca.pem"
  assert_contains "$3 TLS CA preserved" "$APP/.env" "SECRETVAULT_DATABASE_SSL_CA='-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----'"
  assert_contains "$3 TLS servername preserved" "$APP/.env" "SECRETVAULT_DATABASE_SSL_SERVERNAME=pg.internal"
  assert_contains "$3 postgres password preserved" "$APP/.env" "POSTGRES_PASSWORD='oldpgpw123'"
  assert_contains "$3 authenticator password preserved" "$APP/.env" "SV_AUTHENTICATOR_PASSWORD='oldauthpw123'"
  assert_contains "$3 admin password preserved" "$APP/.env" "SECRETVAULT_UI_PASSWORD='adminpw1'"
  if [ "$(stat -c %a "$APP/.env")" = "640" ]; then pass "$3 original mode preserved (640)"; else fail "$3 original mode preserved (640) (got: $(stat -c %a "$APP/.env"))"; fi
  _bk="$(find "$APP" -maxdepth 1 -name '.env.backup-*' -print -quit)"
  if [ -n "$_bk" ]; then pass "$3 timestamped backup exists"; else fail "$3 timestamped backup exists"; fi
  if [ -n "$_bk" ] && [ "$(stat -c %a "$_bk")" = "600" ]; then pass "$3 backup mode 0600"; else fail "$3 backup mode 0600"; fi
  if [ -n "$_bk" ] && cmp -s "$SB/original.env" "$_bk"; then pass "$3 backup is the pre-edit original"; else fail "$3 backup is the pre-edit original"; fi
  if find "$APP" -maxdepth 1 -name '.env.tmp.*' -print -quit | grep -q .; then fail "$3 no temp file left behind"; else pass "$3 no temp file left behind"; fi
}
run_keyfile_reconf r1 "SECRETVAULT_MASTER_KEY_FILE=/run/secrets/master_key" "r1"
run_keyfile_reconf r1b "MASTER_KEY_FILE=/run/secrets/master_key" "r1b"

echo "== install: external reconfigure preserves unknown keys, comments, TLS, PORT =="
SB="$WORK/r2"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
# my own header comment
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.example.com'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://olduser:old%40pass@db.old:6543/olddb?sslmode=require'
SECRETVAULT_DATABASE_SSL='false'
SECRETVAULT_DATABASE_SSL_CA_FILE=/etc/ssl/ca.pem
SECRETVAULT_DATABASE_SSL_SERVERNAME=pg.internal
SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'
SECRETVAULT_EGRESS_ALLOWLIST='https://api.old.example.com'
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
PORT=3004
NODE_ENV=production
FUTURE_SETTING=keep-me
# my own footer comment
ENV
chmod 600 "$APP/.env"
cp "$APP/.env" "$SB/original.env"
R2_ANS=$'y\n'
for _r2 in 01 02 03 04 05 06 07 08 09 10 11; do R2_ANS+=$'\n'; done
R2_ANS+=$'https://new-ext.example.com\n\n\n\n'
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "$R2_ANS" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "r2 exit 0" "$rc" 0
assert_contains "r2 only allowed-origins changed" "$APP/.env" "SECRETVAULT_ALLOWED_ORIGINS='https://new-ext.example.com'"
assert_contains "r2 header comment preserved" "$APP/.env" "# my own header comment"
assert_contains "r2 footer comment preserved" "$APP/.env" "# my own footer comment"
assert_contains "r2 PORT preserved" "$APP/.env" "PORT=3004"
assert_contains "r2 NODE_ENV preserved" "$APP/.env" "NODE_ENV=production"
assert_contains "r2 unknown key preserved" "$APP/.env" "FUTURE_SETTING=keep-me"
assert_contains "r2 TLS CA file preserved" "$APP/.env" "SECRETVAULT_DATABASE_SSL_CA_FILE=/etc/ssl/ca.pem"
assert_contains "r2 TLS servername preserved" "$APP/.env" "SECRETVAULT_DATABASE_SSL_SERVERNAME=pg.internal"
assert_contains "r2 db url line untouched verbatim" "$APP/.env" "SECRETVAULT_DATABASE_URL='postgresql://olduser:old%40pass@db.old:6543/olddb?sslmode=require'"
assert_contains "r2 master key preserved" "$APP/.env" "SECRETVAULT_MASTER_KEY='abc123'"
_bk="$(find "$APP" -maxdepth 1 -name '.env.backup-*' -print -quit)"
if [ -n "$_bk" ] && cmp -s "$SB/original.env" "$_bk"; then pass "r2 timestamped backup is the pre-edit original"; else fail "r2 timestamped backup is the pre-edit original"; fi
assert_contains "env backups are gitignored" "$REPO_ROOT/.gitignore" ".env.backup-*"

echo "== install: Ctrl-C during reconfigure prompts leaves original untouched =="
SB="$WORK/r3"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
printf "SECRETVAULT_MASTER_KEY='abc123'\nPOSTGRES_PASSWORD='pgpw'\nPGRST_JWT_SECRET='jwt'\nPORT=3004\n# keep me\n" > "$APP/.env"
chmod 600 "$APP/.env"
cp "$APP/.env" "$SB/original.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    PTYRUN_WAIT_FOR="update configuration" \
    pty_run "$APP" "\x03" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "r3 ctrl-C non-zero" "$rc" 0
if cmp -s "$SB/original.env" "$APP/.env"; then pass "r3 original .env untouched after Ctrl-C"; else fail "r3 original .env untouched after Ctrl-C"; diff "$SB/original.env" "$APP/.env" || true; fi
if find "$APP" -maxdepth 1 -name '.env.tmp.*' -print -quit | grep -q .; then fail "r3 no temp file left behind"; else pass "r3 no temp file left behind"; fi

echo "== interactive: checkout whose .env has only empty key lines is not offered =="
make_upgrade_sandbox r4
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY=
SECRETVAULT_MASTER_KEY_FILE=''
POSTGRES_PASSWORD=testpgpw
PGRST_JWT_SECRET=testjwt
ENV
chmod 600 "$APP/.env"
pty_piped_plain "$APP" "q\n" "$SB/out.log"; rc=$?
assert_ne "r4 empty-key checkout cancels non-zero" "$rc" 0
assert_contains "r4 empty-key checkout not detected" "$SB/out.log" "No existing SecretVault install was detected"
assert_not_contains "r4 empty-key checkout not offered" "$SB/out.log" "Existing SecretVault install(s) found"

echo "== review blockers: symlinked .env refused by the installer =="
SB="$WORK/f1"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSV_AUTHENTICATOR_PASSWORD='envpw123ABC'\n" > "$SB/target.env"
chmod 600 "$SB/target.env"
cp "$SB/target.env" "$SB/target.orig"
ln -s "$SB/target.env" "$APP/.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "f1 symlinked .env refused" "$rc" 0
assert_contains "f1 refusal says symbolic link" "$SB/out.log" "must not be a symbolic link"
if [ -L "$APP/.env" ]; then pass "f1 link left in place"; else fail "f1 link left in place"; fi
if cmp -s "$SB/target.orig" "$SB/target.env"; then pass "f1 link target unchanged"; else fail "f1 link target unchanged"; fi
assert_no_file "f1 nothing rendered" "$APP/bundled/postgres-init.rendered.sql"

echo "== review blocker 2: one key rule for read, write, bundled detection =="
printf "export POSTGRES_PASSWORD='exportpw'\n  PGRST_JWT_SECRET=indentedpw\n" > "$HDIR/e8.env"
assert_eq "f2 reads export-prefixed key" "$(sv_env_value "$HDIR/e8.env" POSTGRES_PASSWORD)" "exportpw"
assert_eq "f2 reads indented key" "$(sv_env_value "$HDIR/e8.env" PGRST_JWT_SECRET)" "indentedpw"
if sv_env_is_bundled "$HDIR/e8.env"; then pass "f2 bundled detection shares the rule"; else fail "f2 bundled detection shares the rule"; fi
sv_env_apply "$HDIR/e8.env" "$HDIR/e8.out" "POSTGRES_PASSWORD=exportpw" "PGRST_JWT_SECRET=indentedpw"
assert_contains "f2 export line verbatim when unchanged" "$HDIR/e8.out" "export POSTGRES_PASSWORD='exportpw'"
assert_contains "f2 indented line verbatim when unchanged" "$HDIR/e8.out" "  PGRST_JWT_SECRET=indentedpw"

echo "== review blocker 3: unquotable values refused in sv_env_apply =="
printf 'K=old\n' > "$HDIR/e9.env"
if sv_env_apply "$HDIR/e9.env" "$HDIR/e9.out" "K=bad'value" 2>"$HDIR/e9.log"; then fail "f3 apply refuses single-quote value"; else pass "f3 apply refuses single-quote value"; fi
assert_contains "f3 refusal explains why" "$HDIR/e9.log" "cannot be quoted for Docker Compose"
assert_not_contains "f3 bad value not written" "$HDIR/e9.out" "bad'value"
if sv_env_apply "$HDIR/e9.env" "$HDIR/e9.out" "K=bad\\" 2>/dev/null; then fail "f3 apply refuses trailing-backslash value"; else pass "f3 apply refuses trailing-backslash value"; fi

echo "== review blocker 3 (prompt): installer refuses a single-quote newly typed unencoded value =="
SB="$WORK/f3"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cat > "$APP/.env" <<'ENV'
SECRETVAULT_MASTER_KEY='abc123'
SECRETVAULT_SUPABASE_URL='https://old.example.com'
SECRETVAULT_SUPABASE_SERVICE_KEY='old-service-key'
SECRETVAULT_DATABASE_URL='postgresql://olduser:oldpass@db.old:6543/olddb?sslmode=require'
SECRETVAULT_DATABASE_SSL='false'
SECRETVAULT_PGRST_JWT_SECRET='oldjwtsecret'
SECRETVAULT_UI_PASSWORD='oldadminpass'
SECRETVAULT_ALLOWED_ORIGINS='https://old.example.com'
SECRETVAULT_EGRESS_ALLOWLIST=''
SECRETVAULT_PUBLISH_HOST='127.0.0.1'
ENV
chmod 600 "$APP/.env"
cp "$APP/.env" "$SB/original.env"
F3_ANS=$'y\n\n\n\n\n\n\n\n\n\n\n'
F3_ANS+="bad'pass"$'\n'
F3_ANS+=$'\n\n\n\n\n\n\n\n\n'
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "$F3_ANS" "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "f3 prompt refuses single-quote value" "$rc" 0
assert_contains "f3 prompt refusal explains why" "$SB/out.log" "cannot be written to .env safely"
if cmp -s "$SB/original.env" "$APP/.env"; then pass "f3 .env unchanged after prompt refusal"; else fail "f3 .env unchanged after prompt refusal"; fi

echo "== review blocker 4: placeholder substitution is literal =="
assert_eq "f4 literal replace keeps & and backslash" "$(sv_literal_replace 'PW __SV_AUTHENTICATOR_PASSWORD__ end' '__SV_AUTHENTICATOR_PASSWORD__' 'a&b\c')" 'PW a&b\c end'
sv_render_bundled_init "$HDIR" 'a&b\c'
assert_contains "f4 rendered password is literal" "$HDIR/bundled/postgres-init.rendered.sql" "a&b\c"
assert_not_contains "f4 rendered has no placeholder" "$HDIR/bundled/postgres-init.rendered.sql" "__SV_AUTHENTICATOR_PASSWORD__"

echo "== also: changing a multiline-valued key is refused =="
printf 'SECRETVAULT_MASTER_KEY="abc\ndef"\nPORT=3004\n' > "$HDIR/e11.env"
if sv_env_apply "$HDIR/e11.env" "$HDIR/e11.out" "SECRETVAULT_MASTER_KEY=newkey" 2>"$HDIR/e11.log"; then fail "f5 multiline change refused"; else pass "f5 multiline change refused"; fi
assert_contains "f5 refusal says multiline" "$HDIR/e11.log" "multiline"
assert_not_contains "f5 new key not written" "$HDIR/e11.out" "newkey"

echo "== also: init SQL renders only after confirmation =="
SB="$WORK/f6"; APP="$SB/app"
mkdir -p "$APP/bundled"
cp "$REPO_ROOT/docker-compose.yml" "$APP/docker-compose.yml"
cp "$REPO_ROOT/docker-compose.bundled.yml" "$APP/docker-compose.bundled.yml"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$APP/bundled/postgres-init.sql"
printf "SECRETVAULT_MASTER_KEY='abc123'\nSECRETVAULT_UI_PASSWORD='adminpw1'\nPOSTGRES_PASSWORD='oldpgpw123'\nPGRST_JWT_SECRET='oldjwtsecret123'\nSV_AUTHENTICATOR_PASSWORD='oldauthpw123'\nSECRETVAULT_SUPABASE_SERVICE_KEY='stale'\nSECRETVAULT_DATABASE_URL='postgresql://secretvault:oldpgpw123@postgres:5432/secretvault'\n" > "$APP/.env"
chmod 600 "$APP/.env"
cp "$APP/.env" "$SB/original.env"
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" 'y\n1\n\n\nn\n' "$SB/out.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "f6 abort at egress confirmation exits non-zero" "$rc" 0
assert_no_file "f6 nothing rendered before confirmation" "$APP/bundled/postgres-init.rendered.sql"
if cmp -s "$SB/original.env" "$APP/.env"; then pass "f6 .env unchanged after abort"; else fail "f6 .env unchanged after abort"; fi

echo "== installers: --ref rejects mutable refs and missing git fails clearly =="
SB="$WORK/r1"; mkdir -p "$SB/nogit"
for tool in docker openssl curl node npx grep tr printf; do
  t="$(command -v "$tool" 2>/dev/null || true)"
  [ -n "$t" ] && ln -sfn "$t" "$SB/nogit/$tool"
done
bash "$REPO_ROOT/install-server.sh" --ref main > "$SB/srv-ref.log" 2>&1; rc=$?
assert_ne "r1 install-server rejects --ref main" "$rc" 0
assert_contains "r1 install-server --ref error" "$SB/srv-ref.log" "40-character commit SHA"
bash "$REPO_ROOT/install-client.sh" --ref v0.2.0 > "$SB/cli-ref.log" 2>&1; rc=$?
assert_ne "r2 install-client rejects --ref tag" "$rc" 0
assert_contains "r2 install-client --ref error" "$SB/cli-ref.log" "40-character commit SHA"
env -i HOME="$SB" PATH="$SB/nogit" "$(command -v bash)" "$REPO_ROOT/install-server.sh" > "$SB/srv-nogit.log" 2>&1; rc=$?
assert_ne "r3 install-server fails without git" "$rc" 0
assert_contains "r3 install-server missing git message" "$SB/srv-nogit.log" "git is required"
env -i HOME="$SB" PATH="$SB/nogit" "$(command -v bash)" "$REPO_ROOT/install-client.sh" > "$SB/cli-nogit.log" 2>&1; rc=$?
assert_ne "r4 install-client fails without git" "$rc" 0
assert_contains "r4 install-client missing git message" "$SB/cli-nogit.log" "git is required"

echo "== installers: refuse SECRETVAULT_TARBALL_SHA256 and parse --ref= =="
SECRETVAULT_TARBALL_SHA256=deadbeef bash "$REPO_ROOT/install-server.sh" > "$SB/srv-tar.log" 2>&1; rc=$?
assert_ne "r5 install-server refuses SECRETVAULT_TARBALL_SHA256" "$rc" 0
assert_contains "r5 install-server tarball error" "$SB/srv-tar.log" "SECRETVAULT_TARBALL_SHA256"
SECRETVAULT_TARBALL_SHA256=deadbeef bash "$REPO_ROOT/install-client.sh" > "$SB/cli-tar.log" 2>&1; rc=$?
assert_ne "r6 install-client refuses SECRETVAULT_TARBALL_SHA256" "$rc" 0
assert_contains "r6 install-client tarball error" "$SB/cli-tar.log" "SECRETVAULT_TARBALL_SHA256"
SECRETVAULT_TARBALL_SHA256= bash "$REPO_ROOT/install-server.sh" > "$SB/srv-tar-empty.log" 2>&1; rc=$?
assert_ne "r5b install-server refuses empty SECRETVAULT_TARBALL_SHA256" "$rc" 0
assert_contains "r5b install-server empty tarball error" "$SB/srv-tar-empty.log" "SECRETVAULT_TARBALL_SHA256"
SECRETVAULT_TARBALL_SHA256= bash "$REPO_ROOT/install-client.sh" > "$SB/cli-tar-empty.log" 2>&1; rc=$?
assert_ne "r6b install-client refuses empty SECRETVAULT_TARBALL_SHA256" "$rc" 0
assert_contains "r6b install-client empty tarball error" "$SB/cli-tar-empty.log" "SECRETVAULT_TARBALL_SHA256"
bash "$REPO_ROOT/install-server.sh" --ref=main > "$SB/srv-refeq.log" 2>&1; rc=$?
assert_ne "r7 install-server rejects --ref=main" "$rc" 0
assert_contains "r7 install-server --ref= error" "$SB/srv-refeq.log" "40-character commit SHA"
bash "$REPO_ROOT/install-client.sh" --ref=v0.2.0 > "$SB/cli-refeq.log" 2>&1; rc=$?
assert_ne "r8 install-client rejects --ref=tag" "$rc" 0
assert_contains "r8 install-client --ref= error" "$SB/cli-refeq.log" "40-character commit SHA"

echo "== regression: install-server --ref=<sha> is on main and upgradable =="
SB="$WORK/r9"; mkdir -p "$SB/src" "$SB/parent" "$SB/backups"
cp "$REPO_ROOT/docker-compose.yml" "$REPO_ROOT/docker-compose.bundled.yml" "$SB/src/"
mkdir -p "$SB/src/scripts" "$SB/src/bundled"
cp "$REPO_ROOT/scripts/deploy-common.sh" "$SB/src/scripts/"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$SB/src/bundled/"
"$REAL_GIT" -C "$SB/src" init -q -b main
"$REAL_GIT" -C "$SB/src" config user.email test@example.com
"$REAL_GIT" -C "$SB/src" config user.name test
"$REAL_GIT" -C "$SB/src" add -A
"$REAL_GIT" -C "$SB/src" commit -q -m "release 1"
PREV_SHA="$("$REAL_GIT" -C "$SB/src" rev-parse HEAD)"
printf '# release 2\n' > "$SB/src/README.md"
"$REAL_GIT" -C "$SB/src" add README.md
"$REAL_GIT" -C "$SB/src" commit -q -m "release 2"
NEXT_SHA="$("$REAL_GIT" -C "$SB/src" rev-parse HEAD)"
"$REAL_GIT" clone -q --bare "$SB/src" "$SB/remote.git"
"$REAL_GIT" -C "$SB/remote.git" config uploadpack.allowReachableSHA1InWant true
"$REAL_GIT" -C "$SB/remote.git" config uploadpack.allowAnySHA1InWant true
# Stub git for install/upgrade redirects only the GitHub URL via insteadOf.
# Answers: dir=app, key=1(gen), backend=1(bundled), admin=1(gen), cors, egress, egress Y, host.
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    DOCKER_STUB_LOG="$SB/docker.log" \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="url.file://$SB/remote.git.insteadOf" \
    GIT_CONFIG_VALUE_0="https://github.com/itsaygea/secretvault.git" \
    PTYRUN_WAIT_FOR="Directory to install SecretVault" \
    pty_run "$SB/parent" 'app\n1\n1\n1\nhttp://localhost:3004\n\nY\n127.0.0.1\n' "$SB/install.log" \
    bash "$REPO_ROOT/install-server.sh" "--ref=$PREV_SHA" ); rc=$?
assert_eq "r9 install-server --ref= exits 0" "$rc" 0
assert_eq "r9 pinned install is on main branch" "$("$REAL_GIT" -C "$SB/parent/app" branch --show-current)" "main"
assert_eq "r9 pinned install is at PREV_SHA" "$("$REAL_GIT" -C "$SB/parent/app" rev-parse HEAD)" "$PREV_SHA"
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$SB/parent/app" --backup-dir "$SB/backups" --ref "$NEXT_SHA" --yes \
    > "$SB/upgrade.log" 2>&1 ); rc=$?
assert_eq "r9 upgrade after --ref install exits 0" "$rc" 0
assert_eq "r9 upgraded checkout is at NEXT_SHA" "$("$REAL_GIT" -C "$SB/parent/app" rev-parse HEAD)" "$NEXT_SHA"
assert_eq "r9 upgraded checkout is on main" "$("$REAL_GIT" -C "$SB/parent/app" branch --show-current)" "main"

echo "== regression: upgrade-server refuses detached HEAD without changing anything =="
"$REAL_GIT" -C "$SB/parent/app" checkout -q --detach "$PREV_SHA"
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$SB/parent/app" --backup-dir "$SB/backups2" --ref "$NEXT_SHA" --yes \
    > "$SB/upgrade-detached.log" 2>&1 ); rc=$?
assert_ne "r10 upgrade detached HEAD exits non-zero" "$rc" 0
assert_contains "r10 detached message explains no changes" "$SB/upgrade-detached.log" "no changes were made"
assert_contains "r10 detached message gives safe checkout command" "$SB/upgrade-detached.log" "checkout -b main"
assert_eq "r10 detached HEAD left untouched" "$("$REAL_GIT" -C "$SB/parent/app" rev-parse HEAD)" "$PREV_SHA"
assert_eq "r10 detached checkout still detached" "$("$REAL_GIT" -C "$SB/parent/app" branch --show-current)" ""

echo "== stage 1b: latest GitHub Release default, annotated tags, rate limits, ahead check =="
make_upgrade_sandbox rel1
"$REAL_GIT" -C "$APP" clone -q --bare "$APP" "$SB/remote.git"
"$REAL_GIT" -C "$SB/remote.git" config uploadpack.allowReachableSHA1InWant true
"$REAL_GIT" -C "$SB/remote.git" config uploadpack.allowAnySHA1InWant true
# Create an annotated tag pointing to HEAD_SHA (v0.2.0), then advance main to AHEAD_SHA
"$REAL_GIT" -C "$APP" tag -a -m "Release v0.2.0" v0.2.0 "$HEAD_SHA"
"$REAL_GIT" -C "$APP" push -q "$SB/remote.git" v0.2.0
printf '# Ahead commit\n' >> "$APP/README.md"
"$REAL_GIT" -C "$APP" add README.md
"$REAL_GIT" -C "$APP" commit -qm "ahead of release"
AHEAD_SHA="$("$REAL_GIT" -C "$APP" rev-parse HEAD)"
"$REAL_GIT" -C "$APP" push -q "$SB/remote.git" main

# 1. upgrade-server.sh resolves annotated tag to commit SHA and refuses to downgrade ahead install
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_LOG="$SB/curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" --yes \
    > "$SB/ahead.log" 2>&1 ); rc=$?
assert_eq "rel1 upgrade ahead exits 0" "$rc" 0
assert_contains "rel1 upgrade ahead says ahead" "$SB/ahead.log" "already ahead of the latest release"
assert_eq "rel1 upgrade ahead leaves HEAD untouched" "$("$REAL_GIT" -C "$APP" rev-parse HEAD)" "$AHEAD_SHA"
assert_not_contains "rel1 upgrade never calls commits/main" "$SB/curl.log" "commits/main"

# 2. upgrade-server.sh rate limit (HTTP 429) fails clearly without falling back to main
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_CODE="429" CURL_STUB_LOG="$SB/curl-429.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" --yes \
    > "$SB/429.log" 2>&1 ); rc=$?
assert_ne "rel1 upgrade 429 exits non-zero" "$rc" 0
assert_contains "rel1 upgrade 429 mentions rate limit" "$SB/429.log" "rate limit"

# 3. install-server.sh rate limit (HTTP 403) fails clearly without falling back to main
mkdir -p "$SB/srv-403-dir"
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_CODE="403" CURL_STUB_LOG="$SB/srv-403-curl.log" \
    PTYRUN_WAIT_FOR="Directory to install SecretVault" \
    pty_run "$SB/srv-403-dir" 'app\n' "$SB/srv-403.log" bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "rel1 install-server 403 exits non-zero" "$rc" 0
assert_contains "rel1 install-server 403 mentions rate limit" "$SB/srv-403.log" "rate limit"

# 4. install-client.sh rate limit (HTTP 429) fails clearly without falling back to main
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_CODE="429" \
    bash "$REPO_ROOT/install-client.sh" > "$SB/cli-429.log" 2>&1 ); rc=$?
assert_ne "rel1 install-client 429 exits non-zero" "$rc" 0
assert_contains "rel1 install-client 429 mentions rate limit" "$SB/cli-429.log" "rate limit"

# 5. install-client.sh ahead-of-release marker exits 0 and does nothing
mkdir -p "$SB/cli-home/.local/share/secretvault-cli"
printf '%s\n' "$AHEAD_SHA" > "$SB/cli-home/.local/share/secretvault-cli/current-commit"
( cd "$SB" && HOME="$SB/cli-home" PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="ahead" \
    bash "$REPO_ROOT/install-client.sh" > "$SB/cli-ahead.log" 2>&1 ); rc=$?
assert_eq "rel1 install-client ahead exits 0" "$rc" 0
assert_contains "rel1 install-client ahead says ahead" "$SB/cli-ahead.log" "already ahead of the latest release"
assert_eq "rel1 install-client ahead marker unchanged" "$(cat "$SB/cli-home/.local/share/secretvault-cli/current-commit")" "$AHEAD_SHA"

# 5b. install-client.sh detects persistent-runtime symlink without current-commit marker (blocker 1)
mkdir -p "$SB/cli-nomarker/.local/share/secretvault-cli/$AHEAD_SHA/packages/mcp-server/dist" "$SB/cli-nomarker/.local/bin"
touch "$SB/cli-nomarker/.local/share/secretvault-cli/$AHEAD_SHA/packages/mcp-server/dist/index.js"
ln -s "$SB/cli-nomarker/.local/share/secretvault-cli/$AHEAD_SHA/packages/mcp-server/dist/index.js" "$SB/cli-nomarker/.local/bin/secretvault"
( cd "$SB" && HOME="$SB/cli-nomarker" PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="ahead" \
    bash "$REPO_ROOT/install-client.sh" > "$SB/cli-nomarker.log" 2>&1 ); rc=$?
assert_eq "rel1 install-client no-marker ahead exits 0" "$rc" 0
assert_contains "rel1 install-client no-marker says ahead" "$SB/cli-nomarker.log" "already ahead of the latest release"

# 5c. install-client.sh refuses diverged compare status (blocker 2)
( cd "$SB" && HOME="$SB/cli-home" PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="diverged" \
    bash "$REPO_ROOT/install-client.sh" > "$SB/cli-diverged.log" 2>&1 ); rc=$?
assert_ne "rel1 install-client diverged exits non-zero" "$rc" 0
assert_contains "rel1 install-client diverged names --ref" "$SB/cli-diverged.log" "--ref"
assert_contains "rel1 install-client diverged says diverged" "$SB/cli-diverged.log" "diverged"

# 5d. install-client.sh refuses HTTP 200 JSON missing top-level status (blocker 3)
( cd "$SB" && HOME="$SB/cli-home" PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_RAW='{}' \
    bash "$REPO_ROOT/install-client.sh" > "$SB/cli-missing-status.log" 2>&1 ); rc=$?
assert_ne "rel1 install-client missing status exits non-zero" "$rc" 0
assert_contains "rel1 install-client missing status names --ref" "$SB/cli-missing-status.log" "--ref"

# 5e. upgrade-server.sh on a real --depth 1 shallow clone ahead of release (blocker 4)
"$REAL_GIT" clone -q --depth 1 "file://$SB/remote.git" "$SB/shallow-app"
cp "$APP/.env" "$SB/shallow-app/.env"
"$REAL_GIT" -C "$SB/shallow-app" config --list >/dev/null
SHALLOW_BKP="$SB/shallow-backups"
mkdir -p "$SHALLOW_BKP"
SHALLOW_ENV_BEFORE="$(cat "$SB/shallow-app/.env")"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="ahead" CURL_STUB_LOG="$SB/shallow-curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$SB/shallow-app" --backup-dir "$SHALLOW_BKP" --dry-run \
    > "$SB/shallow-dry.log" 2>&1 ); rc=$?
assert_eq "rel1 shallow dry-run ahead exits 0" "$rc" 0
assert_contains "rel1 shallow dry-run ahead says ahead" "$SB/shallow-dry.log" "already ahead of the latest release"
assert_not_contains "rel1 shallow dry-run ahead shows no update plan" "$SB/shallow-dry.log" "update plan"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="ahead" CURL_STUB_LOG="$SB/shallow-curl.log" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$SB/shallow-app" --backup-dir "$SHALLOW_BKP" --yes \
    > "$SB/shallow-yes.log" 2>&1 ); rc=$?
assert_eq "rel1 shallow yes ahead exits 0" "$rc" 0
assert_contains "rel1 shallow yes ahead says ahead" "$SB/shallow-yes.log" "already ahead of the latest release"
assert_eq "rel1 shallow remains shallow" "$("$REAL_GIT" -C "$SB/shallow-app" rev-parse --is-shallow-repository)" "true"
assert_eq "rel1 shallow creates no lock" "$(test -e "$SB/shallow-app/.server-upgrade.lock" && echo yes || echo no)" "no"
assert_eq "rel1 shallow creates no backup" "$(ls -A "$SHALLOW_BKP")" ""
assert_eq "rel1 shallow env unchanged" "$(cat "$SB/shallow-app/.env")" "$SHALLOW_ENV_BEFORE"
( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_COMPARE_STATUS="diverged" \
    SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
    bash "$REPO_ROOT/upgrade-server.sh" --dir "$SB/shallow-app" --backup-dir "$SHALLOW_BKP" --yes \
    > "$SB/shallow-div.log" 2>&1 ); rc=$?
assert_ne "rel1 shallow diverged exits non-zero" "$rc" 0
assert_contains "rel1 shallow diverged names --ref" "$SB/shallow-div.log" "--ref"
assert_eq "rel1 shallow diverged remains shallow" "$("$REAL_GIT" -C "$SB/shallow-app" rev-parse --is-shallow-repository)" "true"

# 6. install-server.sh resolves annotated tag to commit SHA (not tag object SHA)
"$REAL_GIT" -C "$APP" checkout -q --force "$HEAD_SHA"
mkdir -p "$SB/rel-src" "$SB/rel-parent"
cp "$REPO_ROOT/docker-compose.yml" "$REPO_ROOT/docker-compose.bundled.yml" "$SB/rel-src/"
mkdir -p "$SB/rel-src/scripts" "$SB/rel-src/bundled"
cp "$REPO_ROOT/scripts/deploy-common.sh" "$SB/rel-src/scripts/"
cp "$REPO_ROOT/bundled/postgres-init.sql" "$SB/rel-src/bundled/"
"$REAL_GIT" -C "$SB/rel-src" init -q -b main
"$REAL_GIT" -C "$SB/rel-src" config user.email test@example.com
"$REAL_GIT" -C "$SB/rel-src" config user.name test
"$REAL_GIT" -C "$SB/rel-src" add -A
"$REAL_GIT" -C "$SB/rel-src" commit -qm "release v0.2.0"
REL_COMMIT_SHA="$("$REAL_GIT" -C "$SB/rel-src" rev-parse HEAD)"
"$REAL_GIT" -C "$SB/rel-src" tag -a -m "v0.2.0 annotated" v0.2.0 "$REL_COMMIT_SHA"
REL_TAG_OBJ_SHA="$("$REAL_GIT" -C "$SB/rel-src" rev-parse refs/tags/v0.2.0)"
assert_ne "rel1 annotated tag obj != commit sha" "$REL_TAG_OBJ_SHA" "$REL_COMMIT_SHA"
"$REAL_GIT" clone -q --bare "$SB/rel-src" "$SB/rel-remote.git"
"$REAL_GIT" -C "$SB/rel-remote.git" config uploadpack.allowReachableSHA1InWant true
"$REAL_GIT" -C "$SB/rel-remote.git" config uploadpack.allowAnySHA1InWant true
( PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="$SB/rel-remote.git" \
    CURL_STUB_API_TAG="v0.2.0" CURL_STUB_LOG="$SB/rel-srv-curl.log" \
    DOCKER_STUB_LOG="$SB/rel-docker.log" \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="url.file://$SB/rel-remote.git.insteadOf" \
    GIT_CONFIG_VALUE_0="https://github.com/itsaygea/secretvault.git" \
    PTYRUN_WAIT_FOR="Directory to install SecretVault" \
    pty_run "$SB/rel-parent" 'app\n1\n1\n1\nhttp://localhost:3004\n\nY\n127.0.0.1\n' "$SB/rel-srv-install.log" \
    bash "$REPO_ROOT/install-server.sh" ); rc=$?
assert_eq "rel1 install-server default release exits 0" "$rc" 0
assert_eq "rel1 install-server checked out peeled commit" "$("$REAL_GIT" -C "$SB/rel-parent/app" rev-parse HEAD)" "$REL_COMMIT_SHA"
assert_contains "rel1 install-server used releases/latest" "$SB/rel-srv-curl.log" "releases/latest"

echo "== stage 2: server-only secretvault shim =="
SHIM_WORK="$WORK/shim"
mkdir -p "$SHIM_WORK/home/.local/bin" "$SHIM_WORK/server" "$SHIM_WORK/server2"
cat > "$SHIM_WORK/server/upgrade-server.sh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$(dirname "$0")/stub-args.txt"
EOF
chmod +x "$SHIM_WORK/server/upgrade-server.sh"
SHIM_SERVER_CANON="$(cd "$SHIM_WORK/server" && pwd -P)"
SHIM_TARGET="$SHIM_WORK/home/.local/bin/secretvault"
install_shim_for() {
  # Clean PATH: a real 'secretvault' on the runner's PATH must not suppress
  # the shim here (that case has its own test below).
  ( HOME="$SHIM_WORK/home" bash -c 'export PATH=/usr/bin:/bin; . "$1"; sv_install_server_shim "$2"' _ "$REPO_ROOT/scripts/deploy-common.sh" "$1" > "$2" 2>&1 )
}
install_shim_for "$SHIM_WORK/server" "$SHIM_WORK/install.log"; rc=$?
assert_eq "shim install rc" "$rc" "0"
assert_file "shim installed" "$SHIM_TARGET"
assert_contains "shim carries marker" "$SHIM_TARGET" "# secretvault-server-shim:1"
assert_contains "shim points at server checkout" "$SHIM_TARGET" "SERVER_DIR=$SHIM_SERVER_CANON"
bash -n "$SHIM_TARGET"; rc=$?
assert_eq "shim is valid bash" "$rc" "0"
# A foreign command at the same path must never be overwritten.
printf '#!/bin/sh\necho hand-written\n' > "$SHIM_TARGET"
install_shim_for "$SHIM_WORK/server" "$SHIM_WORK/foreign.log"; rc=$?
assert_eq "shim foreign-command rc" "$rc" "0"
assert_contains "shim foreign note" "$SHIM_WORK/foreign.log" "leaving it untouched"
assert_contains "shim foreign content preserved" "$SHIM_TARGET" "hand-written"
assert_not_contains "shim foreign not replaced" "$SHIM_TARGET" "secretvault-server-shim"
# Our own marked shim is refreshed when the server dir changes.
rm -f "$SHIM_TARGET"
install_shim_for "$SHIM_WORK/server" "$SHIM_WORK/install.log"; rc=$?
assert_eq "shim reinstall rc" "$rc" "0"
install_shim_for "$SHIM_WORK/server2" "$SHIM_WORK/refresh.log"; rc=$?
assert_eq "shim refresh rc" "$rc" "0"
assert_contains "shim refreshed to new server" "$SHIM_TARGET" "SERVER_DIR=$(cd "$SHIM_WORK/server2" && pwd -P)"
rm -f "$SHIM_TARGET"
install_shim_for "$SHIM_WORK/server" "$SHIM_WORK/install.log"; rc=$?
assert_eq "shim restore rc" "$rc" "0"
# Flag translation against a stub upgrader that records its arguments.
rm -f "$SHIM_WORK/server/stub-args.txt"
"$SHIM_TARGET" update --yes > "$SHIM_WORK/run-yes.log" 2>&1; rc=$?
assert_eq "shim --yes rc" "$rc" "0"
assert_contains "shim --yes passes --dir" "$SHIM_WORK/server/stub-args.txt" "--dir"
assert_contains "shim --yes passes server dir" "$SHIM_WORK/server/stub-args.txt" "$SHIM_SERVER_CANON"
assert_contains "shim --yes passes --yes" "$SHIM_WORK/server/stub-args.txt" "--yes"
rm -f "$SHIM_WORK/server/stub-args.txt"
"$SHIM_TARGET" update --check > "$SHIM_WORK/run-check.log" 2>&1; rc=$?
assert_eq "shim --check rc" "$rc" "0"
assert_contains "shim --check maps to --dry-run" "$SHIM_WORK/server/stub-args.txt" "--dry-run"
rm -f "$SHIM_WORK/server/stub-args.txt"
"$SHIM_TARGET" update --component client > "$SHIM_WORK/run-client.log" 2>&1; rc=$?
assert_ne "shim --component client refused" "$rc" "0"
assert_no_file "shim --component client never runs upgrader" "$SHIM_WORK/server/stub-args.txt"
rm -f "$SHIM_WORK/server/stub-args.txt"
"$SHIM_TARGET" update --version aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --yes > "$SHIM_WORK/run-version.log" 2>&1; rc=$?
assert_eq "shim --version rc" "$rc" "0"
assert_contains "shim --version maps to --ref" "$SHIM_WORK/server/stub-args.txt" "--ref"
assert_contains "shim --version passes sha" "$SHIM_WORK/server/stub-args.txt" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
rm -f "$SHIM_WORK/server/stub-args.txt"
"$SHIM_TARGET" update > "$SHIM_WORK/run-bare.log" 2>&1; rc=$?
assert_eq "shim bare update rc" "$rc" "0"
assert_eq "shim bare update leaves dir to picker" "$(tr -d '[:space:]' < "$SHIM_WORK/server/stub-args.txt")" ""
"$SHIM_TARGET" > "$SHIM_WORK/run-bare-command.log" 2>&1; rc=$?
assert_eq "shim non-update command rc" "$rc" "1"
assert_contains "shim non-update explains server-only" "$SHIM_WORK/run-bare-command.log" "server-only install"
# Blocker: a client CLI outside ~/.local/bin must not be shadowed — with any
# other 'secretvault' on PATH the shim is not created at all.
mkdir -p "$SHIM_WORK/global-bin"
printf '#!/bin/sh\necho real-client\n' > "$SHIM_WORK/global-bin/secretvault"
chmod +x "$SHIM_WORK/global-bin/secretvault"
rm -f "$SHIM_TARGET"
( HOME="$SHIM_WORK/home" bash -c 'export PATH="$1:/usr/bin:/bin"; . "$2"; sv_install_server_shim "$3"' _ "$SHIM_WORK/global-bin" "$REPO_ROOT/scripts/deploy-common.sh" "$SHIM_WORK/server" > "$SHIM_WORK/shadow.log" 2>&1 ); rc=$?
assert_eq "shim shadow-skip rc" "$rc" "0"
assert_no_file "shim not created when another secretvault is on PATH" "$SHIM_TARGET"
assert_contains "shim shadow-skip note" "$SHIM_WORK/shadow.log" "skipping the server shim"
# Blocker: install-client.sh must treat the marked shim as "no client"
# (detect returns 1/absent, not 2/unknown) so the install replaces it.
sed -n '/^  detect_installed_commit()/,/^  }$/p' "$REPO_ROOT/install-client.sh" > "$SHIM_WORK/detect.sh"
mkdir -p "$SHIM_WORK/cli-home/.local/bin"
install_shim_for "$SHIM_WORK/server" "$SHIM_WORK/install.log"; rc=$?
assert_eq "shim reinstall after shadow test rc" "$rc" "0"
cp "$SHIM_TARGET" "$SHIM_WORK/cli-home/.local/bin/secretvault"
( export HOME="$SHIM_WORK/cli-home"; . "$SHIM_WORK/detect.sh"; detect_installed_commit >/dev/null 2>&1 ); rc=$?
assert_eq "install-client detect treats shim as no client" "$rc" "1"
printf '#!/bin/sh\necho hand-written\n' > "$SHIM_WORK/cli-home/.local/bin/secretvault"
( export HOME="$SHIM_WORK/cli-home"; . "$SHIM_WORK/detect.sh"; detect_installed_commit >/dev/null 2>&1 ); rc=$?
assert_eq "install-client detect still unknown for foreign bin" "$rc" "2"
# Non-blocker fix: the shim temp file comes from mktemp, never a predictable $$ name.
assert_not_contains "shim temp is not predictable" "$REPO_ROOT/scripts/deploy-common.sh" '.secretvault-shim.$$.tmp'
assert_contains "shim temp uses mktemp" "$REPO_ROOT/scripts/deploy-common.sh" 'mktemp "$bin_dir/.secretvault-shim.XXXXXX"'
# Blocker: running as root against another user's HOME must skip the shim
# without creating ~/.local (root would own it, locking the user out).
# id/stat are stubbed because the suite runs unprivileged; the guard reads
# exactly `id -u` and `stat %u $HOME`, so the stubs decide both answers.
SHIM_ROOT_HOME="$SHIM_WORK/root-home"
SHIM_ROOT_STUB="$SHIM_WORK/root-stub-bin"
mkdir -p "$SHIM_ROOT_HOME" "$SHIM_ROOT_STUB"
cat > "$SHIM_ROOT_STUB/id" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = "-u" ] && { echo 0; exit 0; }
echo "stub id: only -u is supported" >&2; exit 1
EOF
cat > "$SHIM_ROOT_STUB/stat" <<EOF
#!/usr/bin/env bash
for _a in "\$@"; do
  if [ "\$_a" = "$SHIM_ROOT_HOME" ]; then echo 1000; exit 0; fi
done
exec "$(command -v stat)" "\$@"
EOF
chmod +x "$SHIM_ROOT_STUB/id" "$SHIM_ROOT_STUB/stat"
( HOME="$SHIM_ROOT_HOME" bash -c 'export PATH="$1:/usr/bin:/bin"; . "$2"; sv_install_server_shim "$3"' _ "$SHIM_ROOT_STUB" "$REPO_ROOT/scripts/deploy-common.sh" "$SHIM_WORK/server" > "$SHIM_WORK/root-skip.log" 2>&1 ); rc=$?
assert_eq "shim root/other-owner rc" "$rc" "0"
assert_contains "shim root/other-owner note" "$SHIM_WORK/root-skip.log" "running as root but HOME"
assert_contains "shim root/other-owner says skipping" "$SHIM_WORK/root-skip.log" "skipping the 'secretvault update' shim"
assert_no_file "shim root/other-owner creates no .local" "$SHIM_ROOT_HOME/.local"
# A normal user is unaffected even under umask 077: the guard is root-only,
# so the shim still installs into their own HOME.
SHIM_UMASK_HOME="$SHIM_WORK/umask-home"
mkdir -p "$SHIM_UMASK_HOME"
( HOME="$SHIM_UMASK_HOME" bash -c 'umask 077; export PATH=/usr/bin:/bin; . "$1"; sv_install_server_shim "$2"' _ "$REPO_ROOT/scripts/deploy-common.sh" "$SHIM_WORK/server2" > "$SHIM_WORK/umask.log" 2>&1 ); rc=$?
assert_eq "shim normal user umask 077 rc" "$rc" "0"
assert_file "shim normal user umask 077 installs" "$SHIM_UMASK_HOME/.local/bin/secretvault"

echo ""
echo "passed: $PASS_N  failed: $FAIL_N"
[ "$FAIL_N" -eq 0 ]
