# shellcheck shell=bash disable=SC2154
# (SC2154: the variables come from oxarium-install, which this block is part of.)
# The platform's own backup in oxarium-install (self-host.md "The platform's own backup, and a lost
# server"): one block of functions, kept in its own file until it moves into oxarium-install.
# It uses oxarium-install's helpers (die, log, need_root, with_backend_env, secret_from, one_line,
# stage_release, tmpdir, tmp_room, version_of, cmd_install) and these call sites there:
#
#   cmd_install, after backend.env is written:   [ -z "$RESTORE_DIR" ] || restore_env
#   cmd_install, before containerd, the sockets and the backend are enabled (a socket would start
#   the backend on the unfenced database after a reboot):   [ -z "$RESTORE_DIR" ] || restore_database
#   cmd_install, at its end (both ways):          platform_backup_install "$storage"; platform_key_notice
#   cmd_install, the admin account and setup link: skipped when $RESTORE_DIR is set
#   cmd_upgrade, before the new release starts:   platform_backup_before_upgrade "$old" "$no_backup"
#   cmd_upgrade, --no-backup:                     no_backup=true
#   cleanup:                                      platform_cleanup
#   cmd_status:                                   platform_backup_status
#   cmd_uninstall:                                platform_backup_uninstall "$purge"
#   cmd_uninstall --purge, before it asks:        platform_key_purge_warning
#   case:  backup) shift; cmd_backup "$@" ;;  recovery-key) shift; cmd_recovery_key "$@" ;;
#          restore) shift; cmd_restore "$@" ;;

# --- the platform's own backup ------------------------------------------------

PLATFORM_KEY=$ETC/recovery.key
# Without a bucket, the upgrade's backups (the last two stay).
PLATFORM_BACKUP_DIR=/var/lib/oxarium/platform-backups
PLATFORM_UNITS="oxarium-platform-backup.service oxarium-platform-backup.timer"
PG_RESTORE=/usr/lib/postgresql/$PG_MAJOR/bin/pg_restore
RESTORE_DIR=""
PLATFORM_TIMER_STOPPED=false

has_bucket() { grep -q '^BACKUP_S3_BUCKET=.' "$ETC/backend.env" 2>/dev/null; }

# One run of `oxarium-backend platform-backup <args>` as the timer's unit runs it (user oxarium,
# the key and backend.env as credentials, the same limits), its output here. `key` is the key file.
platform_run() { # key args...
  local key="$1"
  shift
  systemd-run --quiet --wait --pipe --collect --service-type=exec \
    --unit="oxarium-platform-backup-run-$$" \
    -p User=oxarium -p Group=oxarium \
    -p EnvironmentFile="$ETC/backend.env" -p EnvironmentFile="$ETC/release.env" \
    -p LoadCredential="recovery.key:$key" -p LoadCredential="backend.env:$ETC/backend.env" \
    -p CacheDirectory=oxarium-platform-backup -p CacheDirectoryMode=0700 \
    -p MemoryMax=96M -p OOMScoreAdjust=500 -p Nice=10 -p IOSchedulingClass=idle -p UMask=0077 \
    -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
    -p ReadWritePaths="-$PLATFORM_BACKUP_DIR/.incoming" \
    "$PREFIX/current/oxarium-backend" platform-backup "$@"
}

# Waits for a run of the timer that is under way (a dump never runs beside a migration).
platform_wait_idle() {
  local deadline=$((SECONDS + 3600))
  while systemctl is-active -q oxarium-platform-backup.service 2>/dev/null; do
    [ $SECONDS -lt $deadline ] || die "a platform backup has run for an hour (journalctl -u oxarium-platform-backup)"
    sleep 2
  done
}

# Writes a backup to a file of root's: the run (user oxarium) writes into .incoming, root moves it.
platform_backup_to() { # key target
  install -d -m 0711 "$PLATFORM_BACKUP_DIR"
  install -d -m 0700 -o oxarium -g oxarium "$PLATFORM_BACKUP_DIR/.incoming"
  local part
  part="$PLATFORM_BACKUP_DIR/.incoming/$(date -u +%Y%m%dT%H%M%SZ)-$$.oxp"
  if ! platform_run "$1" --to "$part"; then
    rm -f "$part"
    return 1
  fi
  [ ! -e "$2" ] || { rm -f "$part"; die "$2 exists: a backup is never written over a file"; }
  # Out of the backend user's directory first (mv renames a link itself, never what it points
  # at); then only a regular file with one name is taken, and chown/chmod act in root's directory.
  local staged="$PLATFORM_BACKUP_DIR/.staged-$$.oxp"
  rm -f "$staged"
  mv -T "$part" "$staged" || die "the backup run left no file"
  if [ ! -f "$staged" ] || [ -L "$staged" ] || [ "$(stat -c %h "$staged")" != 1 ]; then
    rm -f "$staged"
    die "the backup run left something that is not a plain file: refused"
  fi
  chown -h root:root "$staged" && chmod 0600 "$staged" && mv -T "$staged" "$2"
}

# At the end of install (and of restore): the key, the units, the timer when there is a bucket.
platform_backup_install() { # storage(true/false)
  if [ ! -f "$PLATFORM_KEY" ]; then
    "$PREFIX/current/oxarium-backend" recovery-key --new "$PLATFORM_KEY" >/dev/null || die "could not make the recovery key"
  fi
  chown root:root "$PLATFORM_KEY" && chmod 0600 "$PLATFORM_KEY"
  local u
  for u in $PLATFORM_UNITS; do install -m 0644 "$RELEASE_DIR/selfhost/$u" "$UNITS/$u"; done
  systemctl daemon-reload
  if $1; then
    systemctl enable -q --now oxarium-platform-backup.timer
  else
    systemctl disable -q --now oxarium-platform-backup.timer 2>/dev/null || true
  fi
}

# The notice at the end of install: the key once on a terminal, never in a log.
platform_key_notice() {
  echo
  if [ -t 1 ] && [ "${YES:-false}" != true ]; then
    echo "  Recovery key (the bucket and this key bring the whole platform back; keep it away from this server):"
    echo
    echo "    $("$PREFIX/current/oxarium-backend" recovery-key --show "$PLATFORM_KEY")"
    echo
    echo "  Shown once here; 'sudo oxarium-install recovery-key' prints it again."
  else
    echo "  Recovery key: 'sudo oxarium-install recovery-key' prints it. Keep it away from this server."
  fi
}

# Before an upgrade (a migration cannot be undone): the timer stops, a backup is made, and only
# then does the new release start. No backup, no upgrade, unless --no-backup says so.
platform_backup_before_upgrade() { # old_version no_backup(true/false)
  [ -f "$PLATFORM_KEY" ] || { log "no recovery key: no platform backup before the upgrade"; return 0; }
  if $2; then
    log "no platform backup before the upgrade (--no-backup)"
    return 0
  fi
  if systemctl is-enabled -q oxarium-platform-backup.timer 2>/dev/null; then
    systemctl stop oxarium-platform-backup.timer
    PLATFORM_TIMER_STOPPED=true
  fi
  platform_wait_idle
  if has_bucket; then
    log "platform backup before the upgrade (to the bucket)"
    platform_run "$PLATFORM_KEY" --now ||
      die "the platform backup failed: no upgrade (journalctl; --no-backup upgrades without one)"
  else
    local target
    target="$PLATFORM_BACKUP_DIR/$(date -u +%Y%m%dT%H%M%SZ)-$1.oxp"
    log "platform backup before the upgrade (no bucket: $target)"
    platform_backup_to "$PLATFORM_KEY" "$target" ||
      die "the platform backup failed: no upgrade (--no-backup upgrades without one)"
    # The last two stay.
    find "$PLATFORM_BACKUP_DIR" -maxdepth 1 -name '*.oxp' -type f -printf '%T@ %p\n' | sort -rn | tail -n +3 |
      cut -d' ' -f2- | while IFS= read -r f; do rm -f -- "$f"; done
  fi
}

# From cleanup, on every exit: the timer runs again whatever became of the upgrade, and a
# restore's directory (the key, the dump, backend.env) is gone.
platform_cleanup() {
  if $PLATFORM_TIMER_STOPPED; then
    systemctl start oxarium-platform-backup.timer 2>/dev/null || true
    PLATFORM_TIMER_STOPPED=false
  fi
  if [ -n "$RESTORE_DIR" ]; then rm -rf "$RESTORE_DIR"; fi
}

# `oxarium-install backup [--now] | --to <file>`
cmd_backup() {
  need_root
  local to=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --now) shift; continue ;;
      --to) [ $# -ge 2 ] || die "--to needs a file"; to="$2"; shift 2 ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  [ -f "$PLATFORM_KEY" ] || die "no recovery key ($PLATFORM_KEY)"
  if [ -n "$to" ]; then
    [ ! -e "$to" ] || die "$to exists: a backup is never written over a file"
    local tmp
    tmp="$PLATFORM_BACKUP_DIR/.to-$$.oxp"
    platform_backup_to "$PLATFORM_KEY" "$tmp" || die "the platform backup failed"
    # Across file systems mv copies; the target's directory is the operator's choice.
    mv -T "$tmp" "$to" || { rm -f "$tmp"; die "cannot write $to"; }
    log "platform backup written to $to"
  else
    has_bucket || die "no bucket is set: oxarium-install backup --to <file>"
    platform_wait_idle
    platform_run "$PLATFORM_KEY" --now || die "the platform backup failed"
  fi
}

# `oxarium-install recovery-key [--new]`
cmd_recovery_key() {
  need_root
  [ -f "$PLATFORM_KEY" ] || die "no recovery key ($PLATFORM_KEY)"
  case "${1:-}" in
    "")
      echo "Keep this away from the server: the bucket and this key bring the whole platform back." >&2
      "$PREFIX/current/oxarium-backend" recovery-key --show "$PLATFORM_KEY"
      ;;
    --new)
      # A key somebody else may have seen: a backup with the new one at once, then every older
      # object goes. The old key stays in use until that backup is in the bucket.
      local new="$PLATFORM_KEY.new"
      rm -f "$new"
      "$PREFIX/current/oxarium-backend" recovery-key --new "$new" >/dev/null || die "could not make a key"
      chown root:root "$new" && chmod 0600 "$new"
      if has_bucket; then
        # platform_cleanup starts the timer again on every exit, Ctrl-C and die included.
        if systemctl is-active -q oxarium-platform-backup.timer; then
          systemctl stop oxarium-platform-backup.timer
          PLATFORM_TIMER_STOPPED=true
        fi
        platform_wait_idle
        if ! platform_run "$new" --now --drop-older; then
          rm -f "$new"
          die "the backup with the new key failed: the old key stays"
        fi
        mv -T "$new" "$PLATFORM_KEY"
        platform_cleanup
        log "new recovery key; the bucket holds only a backup made with it"
      else
        mv -T "$new" "$PLATFORM_KEY"
        log "new recovery key (no bucket: files written before stay with the old one)"
      fi
      echo "Keep this away from the server:" >&2
      "$PREFIX/current/oxarium-backend" recovery-key --show "$PLATFORM_KEY"
      ;;
    *) die "recovery-key takes nothing or --new" ;;
  esac
}

# For cmd_status: the timer and the last attempts.
platform_backup_status() {
  local state last good
  state=$(systemctl is-active oxarium-platform-backup.timer 2>/dev/null || true)
  [ "$state" = active ] || state="off$(has_bucket || echo ' (no bucket: oxarium-install backup --to <file>)')"
  printf '  %-24s %s\n' platform-backup "$state"
  command -v psql >/dev/null || return 0
  good=$(runuser -u postgres -- psql -XAtq -d oxarium -c \
    "SELECT to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || 'Z, ' || pg_size_pretty(bytes) FROM platform_backups
     WHERE object_key IS NOT NULL ORDER BY started_at DESC LIMIT 1" 2>/dev/null || true)
  last=$(runuser -u postgres -- psql -XAtq -d oxarium -c \
    "SELECT to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || 'Z: ' || left(error, 200) FROM platform_backups
     ORDER BY started_at DESC LIMIT 1" 2>/dev/null || true)
  printf '  %-24s %s\n' "  last good" "${good:-none}"
  case "$last" in *": "?*) printf '  %-24s %s\n' "  last attempt failed" "${last}" ;; esac
}

# For cmd_uninstall: the units, and what a restore cut short leaves (the key and the dump in
# plain text) whatever the mode; the upgrade's backup files with --purge.
platform_backup_uninstall() { # purge(true/false)
  systemctl disable -q --now $PLATFORM_UNITS 2>/dev/null || true
  local u
  for u in $PLATFORM_UNITS; do rm -f "$UNITS/$u"; done
  rm -rf /var/lib/oxarium-restore.*
  if $1; then rm -rf "$PLATFORM_BACKUP_DIR"; fi
}

# For cmd_uninstall --purge, before its question.
platform_key_purge_warning() {
  [ -f "$PLATFORM_KEY" ] || return 0
  echo "  $PLATFORM_KEY goes too: without that key nobody can open the backups in the bucket."
  echo "  Keep it first: sudo oxarium-install recovery-key"
}

# --- restore ------------------------------------------------------------------

# `oxarium-install restore --recovery-key-file <file> (--s3-* | --file <object>) [--at <time>]
#   --version <v> | --from <dir> [install's machine options: --advertise-address, --tls*, --sandbox,
#   --public-port, ...] [--yes]`
cmd_restore() {
  need_root
  [ ! -e "$PREFIX/current" ] || die "Oxarium is installed here already: restore wants a fresh server"
  # What an uninstall without --purge, or a restore that failed, leaves: the way out is named.
  local leftover=""
  [ ! -e "$ETC/backend.env" ] || leftover="$ETC/backend.env"
  if [ -z "$leftover" ] && command -v psql >/dev/null &&
    [ "$(runuser -u postgres -- psql -XAtqc "SELECT 1 FROM pg_database WHERE datname = 'oxarium'" 2>/dev/null)" = 1 ]; then
    leftover="the database oxarium"
  fi
  [ -z "$leftover" ] ||
    die "this server still has $leftover (an uninstall without --purge, or a restore that failed): oxarium-install uninstall --purge, then the same restore"
  local key_file="" file="" at="" from="" version="" base="$BASE_URL_DEFAULT" yes=false
  local s3_endpoint="" s3_region=auto s3_bucket="" s3_key_id="" s3_secret_file="" s3_path_style=false s3_prefix=""
  local tls_given=false
  local -a pass=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes | --s3-path-style) ;;
      *) [ $# -ge 2 ] || die "$1 needs a value" ;;
    esac
    case "$1" in
      --recovery-key-file) key_file="$2" ;;
      --file) file="$2" ;;
      --at) at="$2" ;;
      --from) from="$2" ;;
      --version) version="$2" ;;
      --base-url) base="$2" ;;
      --yes) yes=true; shift; continue ;;
      --s3-endpoint) s3_endpoint="$2" ;;
      --s3-region) s3_region="$2" ;;
      --s3-bucket) s3_bucket="$2" ;;
      --s3-access-key-id) s3_key_id="$2" ;;
      --s3-secret-access-key-file) s3_secret_file="$2" ;;
      --s3-path-style) s3_path_style=true; shift; continue ;;
      --s3-prefix) s3_prefix="$2" ;;
      --domain | --registry | --analytics | --local-s3 | --admin-* | --workspace-name | --setup-*)
        die "$1 comes from the backup" ;;
      --tls | --tls-cert | --tls-key) tls_given=true; pass+=("$1" "$2") ;;
      --s3-*) die "unknown argument: $1" ;;
      *) pass+=("$1" "$2") ;;
    esac
    shift 2
  done
  [ -r "$key_file" ] || die "give --recovery-key-file (the key as written down, or the key file)"
  [ -n "$version$from" ] || die "give --version (the backup's release or a newer one) or --from"
  [ -z "$at" ] || [ -z "$file" ] || die "--at or --file, not both"
  local bucket=false
  if [ -n "$s3_endpoint$s3_bucket$s3_key_id$s3_secret_file" ]; then
    [ -n "$s3_endpoint" ] && [ -n "$s3_bucket" ] && [ -n "$s3_key_id" ] && [ -r "$s3_secret_file" ] ||
      die "the bucket needs all of --s3-endpoint, --s3-bucket, --s3-access-key-id, --s3-secret-access-key-file"
    bucket=true
  fi
  $bucket || [ -n "$file" ] || die "give the bucket (--s3-*) or --file <object>"
  for v in s3_endpoint s3_region s3_bucket s3_key_id s3_prefix at; do one_line "--${v//_/-}" "${!v}" >/dev/null; done

  tmp_room
  tmpdir
  local v
  v=$(stage_release "$from" "$version" "$base")
  local bin="$PREFIX/releases/$v/oxarium-backend"

  # 1. Open it before anything changes: the whole object read, every chunk checked.
  RESTORE_DIR=$(mktemp -d /var/lib/oxarium-restore.XXXXXX) || die "cannot make a directory in /var/lib"
  chmod 0700 "$RESTORE_DIR"
  local key="$RESTORE_DIR/recovery.key" object="$RESTORE_DIR/platform.oxp" opened
  install -m 0600 "$key_file" "$key"
  if [ -n "$file" ]; then
    install -m 0600 "$file" "$object" || die "cannot read $file"
    opened=$("$bin" platform-open --key "$key" --file "$object") || die "the backup cannot be opened (above)"
  else
    local secret
    secret=$(secret_from --s3-secret-access-key-file "$s3_secret_file")
    opened=$(BACKUP_S3_ENDPOINT="$s3_endpoint" BACKUP_S3_REGION="$s3_region" BACKUP_S3_BUCKET="$s3_bucket" \
      BACKUP_S3_ACCESS_KEY_ID="$s3_key_id" BACKUP_S3_SECRET_ACCESS_KEY="$secret" \
      BACKUP_S3_FORCE_PATH_STYLE="$s3_path_style" BACKUP_S3_PREFIX="$s3_prefix" \
      "$bin" platform-open --key "$key" --download "$object" ${at:+--at "$at"}) ||
      die "the backup cannot be opened (above)"
    secret=""
  fi
  local made release host
  made=$(jq -er .meta.created_at <<<"$opened") release=$(jq -er .meta.release <<<"$opened")
  host=$(jq -r '.meta.console_host // "?"' <<<"$opened")
  # The backup's release or a newer one, never an older one.
  if [ "$(printf '%s\n%s\n' "$release" "$v" | sort -V | head -1)" != "$release" ]; then
    die "the backup was made by release $release: give --version $release or newer (this is $v)"
  fi
  echo "Backup of $host, made $made by release $release:"
  jq -r '.meta.counts | "  \(.workspaces) workspaces, \(.projects) projects, \(.databases) databases"' <<<"$opened"
  jq -r '.entries[] | "  \(.name) (\(.bytes) bytes)"' <<<"$opened"
  if ! $yes; then
    [ -t 0 ] || die "give --yes to restore without a question"
    local answer
    read -r -p "Restore it on this server with release $v? [y/N] " answer
    [[ "$answer" =~ ^[Yy] ]] || die "nothing changed"
  fi

  # 2. The second read: the entries into the private directory (a cut one leaves nothing).
  "$bin" platform-open --key "$key" --file "$object" --extract "$RESTORE_DIR/content" >/dev/null ||
    die "the backup could not be extracted (nothing changed)"
  rm -f "$object"
  RESTORE_CREATED_AT=$made

  # The install's choices come from the backup's backend.env; the machine's from here.
  local env="$RESTORE_DIR/content/backend.env" apps domain port
  apps=$(sed -n 's/^APPS_DOMAIN=//p' "$env" | tail -1)
  domain=${apps#apps.}
  [[ "$domain" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "the backup's backend.env has no usable APPS_DOMAIN"
  port=$(sed -n 's/^PUBLIC_EDGE_PORT=//p' "$env" | tail -1)
  local -a args=(--domain "$domain" --from "$PREFIX/releases/$v")
  [ -z "$port" ] || args+=(--public-port "$port")
  grep -q '^REGISTRY_HOST=' "$env" || args+=(--registry off)
  case "$(sed -n 's/^ANALYTICS_V2=//p' "$env" | tail -1)" in on) args+=(--analytics full) ;; off) args+=(--analytics off) ;; esac
  if ! $tls_given; then
    if [ -f "$RESTORE_DIR/content/operator-cert.pem" ]; then
      args+=(--tls-cert "$RESTORE_DIR/content/operator-cert.pem" --tls-key "$RESTORE_DIR/content/operator-key.pem")
    else
      args+=(--tls self-signed)
    fi
  fi
  if $bucket; then
    args+=(--s3-endpoint "$s3_endpoint" --s3-region "$s3_region" --s3-bucket "$s3_bucket"
      --s3-access-key-id "$s3_key_id" --s3-secret-access-key-file "$s3_secret_file")
    ! $s3_path_style || args+=(--s3-path-style)
    [ -z "$s3_prefix" ] || args+=(--s3-prefix "$s3_prefix")
  fi
  install -d -m 0750 "$ETC"
  install -m 0600 -o root -g root "$key" "$PLATFORM_KEY"
  # 2.-4. install with the backup's settings; restore_env and restore_database run inside it.
  cmd_install "${args[@]}" "${pass[@]}"
  rm -rf "$RESTORE_DIR"
  RESTORE_DIR=""

  # 5. What has to point here, and what did not come back.
  echo
  echo "Restored from the backup of $made."
  echo "  Point console.$domain, *.apps.$domain and *.auth.$domain at this server; custom domains of apps too."
  [ "${RESTORE_IMAGE_LOST:-0}" = 0 ] ||
    echo "  $RESTORE_IMAGE_LOST app(s) had their image in the old server's registry: deploy them again."
  echo "  Databases come back one at a time from the bucket (the console shows each)."
  [ -z "${RESTORE_OLD_NODES:-}" ] ||
    echo "  If $RESTORE_OLD_NODES still runs, stop it: its apps go on using its old databases, and within 10 minutes it stops its backups."
  [ -z "${RESTORE_NO_BACKUP:-}" ] ||
    echo "  Not in the bucket, so not coming back (never backed up): $RESTORE_NO_BACKUP"
}

# Inside cmd_install, after it wrote backend.env: the backup's settings, but this machine's
# database passwords, addresses, sizes and bucket.
restore_env() {
  local env="$ETC/backend.env" old="$RESTORE_DIR/content/backend.env" out="$ETC/backend.env.restore"
  # What this install wrote for this machine wins; everything else comes from the backup.
  local machine='^(DATABASE_URL|MIGRATION_DATABASE_URL|DB_MAX_CONNECTIONS|TRUSTED_PROXIES|AGENT_[A-Z_]*|ROUTER_CONTROL_ADDR|COMPUTE_SANDBOX|BACKUP_S3_[A-Z_]*|DB_FREE_MEMORY_MB|DB_PAID_MEMORY_MB|APP_FREE_MEMORY_MB|APP_PAID_MEMORY_MB|ROUTER_MEMORY_MB|HTTP_ROUTER_MEMORY_MB|DASHBOARD_DIR|[A-Z_]*_TLS_(CERT|KEY)_FILE)='
  {
    echo "# Written by oxarium-install restore from the backup of $RESTORE_CREATED_AT. Secrets: keep this file 0600."
    grep -E "$machine" "$env"
    # The backup's lines, without this machine's keys, the setup token and BACKUP_S3_* of the old bucket.
    grep -vE "$machine" "$old" | grep -vE '^(SETUP_TOKEN=|# Written by oxarium-install)'
    # Settings this release writes that the backup does not have.
    local line k
    while IFS= read -r line; do
      case "$line" in '' | '#'*) continue ;; esac
      k=${line%%=*}
      [[ "$line" =~ $machine ]] || [ "$k" = SETUP_TOKEN ] || grep -q "^$k=" "$old" || echo "$line"
    done < "$env"
  } > "$out"
  chmod 0600 "$out" && mv -T "$out" "$env"
}

# Inside cmd_install, before the backend's first start: the dump, then `recover` (migrations of
# this release, no console session left, the old node removed, databases waiting for restore).
restore_database() {
  local url pw
  url=$(sed -n 's/^MIGRATION_DATABASE_URL=//p' "$ETC/backend.env" | tail -1)
  pw=${url#postgres://oxarium_owner:}
  pw=${pw%%@*}
  log "restoring the control-plane database"
  # The password through the environment, never the command line; one transaction: all or nothing.
  PGPASSWORD="$pw" "$PG_RESTORE" --exit-on-error --single-transaction --no-owner --no-acl \
    -h "$PG_SOCKET_DIR" -U oxarium_owner -d oxarium "$RESTORE_DIR/content/db.dump" ||
    die "pg_restore failed (nothing restored; the backend was never started): oxarium-install uninstall --purge, then the same restore"
  rm -f "$RESTORE_DIR/content/db.dump"
  local answer
  answer=$(with_backend_env "$PREFIX/current/oxarium-backend" recover --backup-time "$RESTORE_CREATED_AT") ||
    die "recover failed (the database is restored but not fenced, and nothing starts the backend): oxarium-install uninstall --purge, then the same restore"
  RESTORE_IMAGE_LOST=$(jq -r '.image_lost // 0' <<<"$answer")
  log "recovered: epoch $(jq -r .epoch <<<"$answer"), $(jq -r '.databases_restoring | length' <<<"$answer") database(s) to restore"
  RESTORE_NO_BACKUP=$(jq -r '.no_backup | join(", ")' <<<"$answer")
  RESTORE_OLD_NODES=$(jq -r '.nodes_removed | join(", ")' <<<"$answer")
}
