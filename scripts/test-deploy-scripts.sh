#!/usr/bin/env bash
# Focused regression tests for upgrade-server.sh legacy heal and
# install-server.sh existing-.env fast path (bundled postgres-init render).
# Stub docker/curl/git-fetch; no network, no real containers.
# Run: bash scripts/test-deploy-scripts.sh   (exits non-zero on any failure)

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REAL_GIT="$(command -v git)"
for c in python3 flock mktemp timeout setsid; do
  command -v "$c" >/dev/null 2>&1 || { echo "missing required command: $c" >&2; exit 2; }
done

WORK="$(mktemp -d)"
STUB_BIN="$WORK/stub-bin"
mkdir -p "$STUB_BIN"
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
  *) : ;;
esac
exit 0
EOF
cat > "$STUB_BIN/curl" <<'EOF'
#!/usr/bin/env bash
# Logs every invocation; serves release-API + helper fetches from env
# fixtures (modes: ok|fail|partial); anything else answers ok.
printf '%s\n' "$*" >> "${CURL_STUB_LOG:-/dev/null}"
_out=""; _url=""; _prev=""
for _a in "$@"; do
  [ "$_prev" = "-o" ] && _out="$_a"
  case "$_a" in http*://*) _url="$_a" ;; esac
  _prev="$_a"
done
case "$_url" in
  *api.github.com*|*/api/main*)
    if [ -n "${CURL_STUB_API_SHA:-}" ]; then printf '{"sha":"%s"}\n' "$CURL_STUB_API_SHA"; else echo '{"status":"ok"}'; fi ;;
  *scripts/deploy-common.sh*)
    if [ "${CURL_STUB_HELPER_MODE:-ok}" = "fail" ]; then exit 22; fi
    if [ "${CURL_STUB_HELPER_MODE:-ok}" = "partial" ]; then
      printf '# truncated helper\nsv_env_value() { printf "x"; }\n' > "${_out:-/dev/stdout}"
    elif [ -n "${_out:-}" ] && [ -n "${SV_DEPLOY_COMMON:-}" ]; then cp "$SV_DEPLOY_COMMON" "$_out"
    elif [ -n "${REAL_HELPER:-}" ]; then cat "$REAL_HELPER" > "${_out:-/dev/stdout}"
    fi ;;
  *) echo '{"status":"ok"}' ;;
esac
exit 0
EOF
cat > "$STUB_BIN/git" <<'EOF'
#!/usr/bin/env bash
# Redirect only fetch (to a local bare test remote); delegate everything else.
if [ "${1:-}" = "-C" ] && [ "${3:-}" = "fetch" ]; then
  _dir="$2"; _sha=""
  for _a in "$@"; do _sha="$_a"; done
  exec "$REAL_GIT" -C "$_dir" fetch --no-tags "$TEST_REMOTE" "$_sha"
fi
exec "$REAL_GIT" "$@"
EOF
cat > "$STUB_BIN/ptyrun.py" <<'EOF'
import os, pty, select, sys, time
cwd, answer, cmd = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.chdir(cwd)
    os.execvp(cmd[0], cmd)
os.write(fd, answer.encode())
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
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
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
    sys.stdout.buffer.write(data)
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
      SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
      timeout 60 bash "$REPO_ROOT/upgrade-server.sh" --dir "$APP" --backup-dir "$BKP" "$@" \
      > "$SB/out.log" 2>&1 )
}

# Piped form (curl | bash -s): stdin is the script itself, so no sibling
# helper exists and the /dev/tty confirmation path is the only prompt route.
run_upgrade_piped() {
  ( cd "$SB" && PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="${TEST_REMOTE:-}" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_HELPER_MODE="${CURL_STUB_HELPER_MODE:-ok}" CURL_STUB_API_SHA="${CURL_STUB_API_SHA:-}" \
      SECRETVAULT_COMPOSE_MODE=bundled DOCKER_STUB_LOG="$SB/docker.log" \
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
      pty_run "$cwd" "$answer" "$log" env PATH="$STUB_BIN:$PATH" REAL_GIT="$REAL_GIT" TEST_REMOTE="" \
        REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
        CURL_STUB_API_SHA="${PTY_API_SHA:-$HEAD_SHA}" HOME="$SB/home" SECRETVAULT_COMPOSE_MODE=bundled \
        DOCKER_STUB_LOG="$SB/docker.log" \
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
( PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
    pty_run "$APP" "n\n" "$SB/out.log" env PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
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
    pty_run "$APP" "n\n" "$SB/out.log" env PATH="$STUB_BIN:$PATH" DOCKER_STUB_LOG="$SB/docker.log" \
      REAL_HELPER="$REPO_ROOT/scripts/deploy-common.sh" CURL_STUB_LOG="$SB/curl.log" \
      CURL_STUB_HELPER_MODE=fail HOME="$SB/home" \
      bash -c 'cat "$1" | bash -s' _ "$REPO_ROOT/install-server.sh" ); rc=$?
assert_ne "i8 exit non-zero" "$rc" 0
assert_contains "i8 says could not load" "$SB/out.log" "could not load scripts/deploy-common.sh"
assert_no_file "i8 no rendered file" "$APP/bundled/postgres-init.rendered.sql"

echo ""
echo "passed: $PASS_N  failed: $FAIL_N"
[ "$FAIL_N" -eq 0 ]
