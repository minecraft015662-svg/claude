#!/usr/bin/env bash
# VPanel installer and manager (menu).
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/minecraft015662-svg/claude/main/install.sh)
#
# After installing, just type:  vpanel      to open this menu again.
# Non-interactive:  vpanel install | update | uninstall | start | stop | restart | status | reset-admin

set -u
REPO="${VPANEL_REPO:-minecraft015662-svg/claude}"          # GitHub  user/repo
BRANCH="${VPANEL_BRANCH:-main}"
APP="${VPANEL_APP:-/opt/vpanel}"
DATA="${VPANEL_DATA_DIR:-/opt/vpanel-data}"
ENVF="${VPANEL_ENV:-/etc/vpanel.env}"
BIN="${VPANEL_BIN:-/usr/local/bin/vpanel}"
UNIT="/etc/systemd/system/vpanel.service"
SVC=vpanel

C0=$'\e[0m'; CB=$'\e[1m'; CG=$'\e[32m'; CR=$'\e[31m'; CY=$'\e[33m'; CC=$'\e[36m'; CD=$'\e[2m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s✔%s %s\n' "$CG" "$C0" "$*"; }
warn() { printf '%s!%s %s\n' "$CY" "$C0" "$*"; }
die()  { printf '%s✘ %s%s\n' "$CR" "$*" "$C0"; return 1; }
ask()  { local a; read -r -p "$1 " a </dev/tty || a=""; printf '%s' "${a:-${2:-}}"; }
pause(){ read -r -p "${CD}Press Enter to continue…${C0}" _ </dev/tty || true; }

need_root() { [ "$(id -u)" = 0 ] || { die "Run as root:  sudo vpanel   (or: sudo bash install.sh)"; exit 1; }; }
has_systemd() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }
is_installed() { [ -f "$APP/server.py" ] && [ -f "$ENVF" ]; }
get_env() { [ -f "$ENVF" ] && grep -E "^$1=" "$ENVF" | head -1 | cut -d= -f2- || true; }
set_env() {
  local v; v=$(printf '%s' "$2" | sed -e 's/[\\&|]/\\&/g')
  if grep -qE "^$1=" "$ENVF" 2>/dev/null; then sed -i "s|^$1=.*|$1=$v|" "$ENVF"; else printf '%s=%s\n' "$1" "$2" >> "$ENVF"; fi
}
public_ip() { curl -fsS4 --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1"; }

# ---------- service control (systemd, or plain background process if there is no systemd)
PIDF="$DATA/panel.pid"
svc() {
  case "$1" in
    start)
      if has_systemd; then systemctl start "$SVC"
      else
        svc stop >/dev/null 2>&1
        ( set -a; . "$ENVF"; set +a; cd "$APP"; nohup "$APP/venv/bin/python" "$APP/server.py" >>"$DATA/panel.log" 2>&1 & echo $! > "$PIDF" )
      fi ;;
    stop)
      if has_systemd; then systemctl stop "$SVC" 2>/dev/null
      elif [ -f "$PIDF" ]; then kill "$(cat "$PIDF")" 2>/dev/null; rm -f "$PIDF"; fi ;;
    restart) svc stop; sleep 1; svc start ;;
  esac
}
is_running() {
  if has_systemd; then systemctl is-active --quiet "$SVC"
  else [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; fi
}

# ---------- install steps
install_deps() {
  say "${CB}Installing system packages…${C0}"
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip curl tar ca-certificates
  elif command -v dnf >/dev/null; then dnf install -y -q python3 python3-pip curl tar
  elif command -v yum >/dev/null; then yum install -y -q python3 python3-pip curl tar
  elif command -v apk >/dev/null; then apk add --quiet python3 py3-pip curl tar
  elif command -v pacman >/dev/null; then pacman -Sy --noconfirm --needed python python-pip curl tar
  else warn "Unknown package manager. Make sure python3 (with venv), pip, curl and tar are installed."; fi
  command -v python3 >/dev/null || { die "python3 is missing"; return 1; }
}

fetch_code() {
  local here tmp; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
  tmp="$(mktemp -d)"
  if [ -n "$here" ] && [ -f "$here/server.py" ] && [ -f "$here/index.html" ]; then
    say "Using local files from $here"; cp -r "$here"/. "$tmp"/
  else
    case "$REPO" in YOUR_USER/*) die "Set your GitHub repo first: edit REPO at the top of install.sh, or run  VPANEL_REPO=youruser/vpanel bash install.sh"; return 1;; esac
    say "Downloading github.com/$REPO ($BRANCH)…"
    curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar -xz -C "$tmp" --strip-components=1 || { die "Download failed. Check REPO / BRANCH and that the repo is public."; return 1; }
  fi
  [ -f "$tmp/server.py" ] || { die "server.py not found in the downloaded files"; return 1; }
  mkdir -p "$APP"
  find "$APP" -mindepth 1 -maxdepth 1 ! -name venv -exec rm -rf {} +
  cp -r "$tmp"/. "$APP"/ && rm -rf "$tmp" "$APP/.git"
  find "$APP" -name '*.sh' -exec sed -i 's/\r$//' {} + 2>/dev/null
}

make_venv() {
  say "${CB}Setting up Python environment…${C0}"
  [ -x "$APP/venv/bin/python" ] || python3 -m venv ${VPANEL_VENV_FLAGS:-} "$APP/venv" || { die "python3 -m venv failed (install python3-venv)"; return 1; }
  "$APP/venv/bin/pip" install -q --disable-pip-version-check -r "$APP/requirements.txt" || warn "Some packages failed to install; check your internet and run Update."
}

write_unit() {
  id vpanel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin vpanel 2>/dev/null || true
  chown -R vpanel:vpanel "$DATA" 2>/dev/null || true
  chmod 640 "$ENVF" 2>/dev/null; chgrp vpanel "$ENVF" 2>/dev/null || true
  cat > "$UNIT" <<EOF
[Unit]
Description=VPanel
After=network-online.target
Wants=network-online.target

[Service]
User=vpanel
EnvironmentFile=$ENVF
WorkingDirectory=$APP
ExecStart=$APP/venv/bin/python $APP/server.py
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload; systemctl enable "$SVC" >/dev/null 2>&1
}

do_install() {
  need_root
  if is_installed; then warn "VPanel is already installed. Use Update, or Uninstall first."; return; fi
  install_deps || return
  fetch_code || return
  make_venv || return
  mkdir -p "$DATA"
  local port url ip
  port=$(ask "Port to run the panel on [5000]:" 5000)
  ip=$(public_ip)
  url=$(ask "Public URL of this panel [http://$ip:$port]:" "http://$ip:$port")
  cat > "$ENVF" <<EOF
PORT=$port
HOST=0.0.0.0
BASE_URL=$url
VPANEL_DATA=$DATA
TRUST_PROXY=0
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
DISCORD_CLIENT_ID=
DISCORD_CLIENT_SECRET=
EOF
  chmod 600 "$ENVF"
  has_systemd && write_unit || warn "No systemd found: VPanel will run as a background process (it will not auto-start on reboot)."
  install -m755 "$APP/install.sh" "$BIN" 2>/dev/null && sed -i 's/\r$//' "$BIN" || true
  command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q active && { ufw allow "$port"/tcp >/dev/null && ok "Opened port $port in ufw"; }
  svc start; sleep 2
  if is_running; then
    ok "VPanel is running"
    say ""
    say "  ${CB}Open:${C0}   ${CC}$url${C0}"
    say "  ${CB}Login:${C0}  username ${CB}admin${C0}  password ${CB}admin${C0}   ${CY}(change it in Settings)${C0}"
    say "  ${CB}Menu:${C0}   type ${CB}vpanel${C0} any time"
    say "  If the page does not open, allow TCP port $port in your cloud firewall."
  else die "VPanel did not start. See:  tail -n 40 $DATA/panel.log   (or journalctl -u $SVC)"; fi
}

do_update() {
  need_root; is_installed || { warn "Not installed yet."; return; }
  fetch_code || return
  make_venv || return
  has_systemd && write_unit
  install -m755 "$APP/install.sh" "$BIN" 2>/dev/null && sed -i 's/\r$//' "$BIN" || true
  svc restart; sleep 2; is_running && ok "Updated and restarted (your data was kept)" || die "Did not restart. Check the logs."
}

do_uninstall() {
  need_root; is_installed || { warn "Not installed."; return; }
  [ "$(ask "${CR}Uninstall VPanel?${C0} [y/N]:" n)" = "y" ] || { say "Cancelled."; return; }
  local keep; keep=$(ask "Keep your data (users, nodes, settings)? [Y/n]:" y)
  svc stop
  if has_systemd; then systemctl disable "$SVC" >/dev/null 2>&1; rm -f "$UNIT"; systemctl daemon-reload; fi
  rm -rf "$APP" "$ENVF"
  [ "$keep" = "n" ] || [ "$keep" = "N" ] && { rm -rf "$DATA"; ok "Data deleted"; } || say "Data kept in $DATA"
  rm -f "$BIN"
  ok "VPanel uninstalled"
}

do_status() {
  is_installed || { warn "Not installed."; return; }
  is_running && ok "Running" || die "Stopped"
  say "URL:  $(get_env BASE_URL)   Port: $(get_env PORT)   Data: $DATA"
  say ""; if has_systemd; then journalctl -u "$SVC" -n 25 --no-pager 2>/dev/null; else tail -n 25 "$DATA/panel.log" 2>/dev/null; fi
}

do_reset_admin() {
  need_root; is_installed || { warn "Not installed."; return; }
  ( set -a; . "$ENVF"; set +a; cd "$APP"; "$APP/venv/bin/python" "$APP/server.py" --reset-admin ) && chown -R vpanel:vpanel "$DATA" 2>/dev/null
  ok "Sign in with  admin / admin  and change the password in Settings."
}

do_port_url() {
  need_root; is_installed || { warn "Not installed."; return; }
  local p u; p=$(ask "Port [$(get_env PORT)]:" "$(get_env PORT)"); u=$(ask "Public URL [$(get_env BASE_URL)]:" "$(get_env BASE_URL)")
  set_env PORT "$p"; set_env BASE_URL "$u"
  command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q active && ufw allow "$p"/tcp >/dev/null
  svc restart; sleep 2; is_running && ok "Saved and restarted: $u" || die "Did not restart. Check the logs."
}

do_oauth() {
  need_root; is_installed || { warn "Not installed."; return; }
  local b; b=$(get_env BASE_URL)
  say "Redirect URIs to register:"; say "  Google : $b/auth/google/callback"; say "  Discord: $b/auth/discord/callback"; say ""
  set_env GOOGLE_CLIENT_ID "$(ask 'Google client ID (Enter to skip):' "$(get_env GOOGLE_CLIENT_ID)")"
  set_env GOOGLE_CLIENT_SECRET "$(ask 'Google client secret:' "$(get_env GOOGLE_CLIENT_SECRET)")"
  set_env DISCORD_CLIENT_ID "$(ask 'Discord client ID (Enter to skip):' "$(get_env DISCORD_CLIENT_ID)")"
  set_env DISCORD_CLIENT_SECRET "$(ask 'Discord client secret:' "$(get_env DISCORD_CLIENT_SECRET)")"
  svc restart; sleep 2; ok "Saved. Google/Discord buttons are live when their keys are set."
}

menu() {
  while true; do
    clear 2>/dev/null
    local state
    if is_installed; then is_running && state="${CG}installed, running${C0}  ${CD}$(get_env BASE_URL)${C0}" || state="${CY}installed, stopped${C0}"; else state="${CD}not installed${C0}"; fi
    say "${CB}${CC}  VPanel${C0}  ${CD}VPS control panel${C0}"
    say "  Status: $state"
    say ""
    say "   ${CB}1${C0}) Install"
    say "   ${CB}2${C0}) Update"
    say "   ${CB}3${C0}) Uninstall"
    say "   ${CB}4${C0}) Start      ${CB}5${C0}) Stop      ${CB}6${C0}) Restart"
    say "   ${CB}7${C0}) Status and logs"
    say "   ${CB}8${C0}) Change port / public URL"
    say "   ${CB}9${C0}) Reset admin login to admin / admin"
    say "  ${CB}10${C0}) Set Google / Discord login keys"
    say "   ${CB}0${C0}) Exit"
    say ""
    case "$(ask 'Choose an option:' 0)" in
      1) do_install; pause;;
      2) do_update; pause;;
      3) do_uninstall; pause;;
      4) need_root; svc start; sleep 1; is_running && ok "Started" || die "Could not start"; pause;;
      5) need_root; svc stop; ok "Stopped"; pause;;
      6) need_root; svc restart; sleep 1; is_running && ok "Restarted" || die "Could not start"; pause;;
      7) do_status; pause;;
      8) do_port_url; pause;;
      9) do_reset_admin; pause;;
      10) do_oauth; pause;;
      0|q|exit) say "Bye."; exit 0;;
      *) ;;
    esac
  done
}

case "${1:-menu}" in
  menu) menu;;
  install) do_install;;
  update) do_update;;
  uninstall) do_uninstall;;
  start) need_root; svc start;;
  stop) need_root; svc stop;;
  restart) need_root; svc restart;;
  status) do_status;;
  reset-admin) do_reset_admin;;
  *) say "Usage: vpanel [install|update|uninstall|start|stop|restart|status|reset-admin]";;
esac
