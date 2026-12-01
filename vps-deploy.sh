#!/usr/bin/env bash
# vps-deploy.sh - chay runbook-deploy.md (SIEM-raw) theo tung giai doan tren VPS.
#
# Cach dung (chay bang user thuong co sudo, KHONG can dung trong repo):
#   bash vps-deploy.sh pre                 # A0: kiem tra OS/ao hoa/tai nguyen (khong sua gi)
#   bash vps-deploy.sh A                   # A1-A6: Docker, sysctl, swap, goi, daemon.json, NTP
#   --- dang xuat, SSH lai (de nhan nhom docker) ---
#   bash vps-deploy.sh B                   # B1-B5: clone repo, cau hinh rieng VPS, tai goi agent
#   bash vps-deploy.sh C                   # deploy.sh + kiem tra port/indexer/correlator/chung chi
#   bash vps-deploy.sh D admin             # doi mat khau admin (nhap tu ban phim, khong qua tham so)
#   bash vps-deploy.sh D kibanaserver      # bat buoc (tu 01/12/2026); wazuh-wui doi tay theo runbook D6
#   bash vps-deploy.sh E                   # 3 endpoint + attacker + agent + localfile + FIM
#   bash vps-deploy.sh G                   # do nang luc, recall, 1 chuoi tan cong, ghi moc FP
#   bash vps-deploy.sh H                   # health_snapshot + cron
#   bash vps-deploy.sh status              # tieu chi chap nhan / kiem tra hang ngay (chi doc)
#
# Moi lan chay ghi log vao ~/vps-deploy-logs/<giai-doan>-<thoi-gian>.log.
# Script KHONG in mat khau. Chay lai mot giai doan nhieu lan khong gay hong.
# Thoat ma 1 neu co kiem tra KHONG DAT.

set -uo pipefail

REPO_URL="${REPO_URL:-https://github.com/tahhnn/ontheroof.git}"
REPO="${REPO:-$HOME/SIEM-raw}"
SN="$REPO/docker/single-node"
ENV_FILE="$SN/.env"
USERS_YML="$SN/config/wazuh_indexer/internal_users.yml"
AUTHD_PASS="$SN/config/wazuh_manager/authd.pass"
MGR="siem-raw-wazuh.manager-1"
IDX="siem-raw-wazuh.indexer-1"
AGENT_DEB="wazuh-agent_4.9.2-1_amd64.deb"
AGENT_URL="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/$AGENT_DEB"
COMPOSE_MIN="2.24.4"
RUN_DAYS_MARGIN=30          # chung chi phai con han it nhat 30 ngay (25 ngay + du phong)
ENDPOINTS="erp01 fs01 pc01"
LOG_DIR="$HOME/vps-deploy-logs"
FAILS=0

# ---------------------------------------------------------------- tien ich
c_ok()   { printf '\033[32m[PASS]\033[0m %s\n' "$*"; }
c_fail() { printf '\033[31m[FAIL]\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
c_warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*"; }
step()   { printf '\n\033[1;34m== %s ==\033[0m\n' "$*"; }
die()    { printf '\033[31m[STOP]\033[0m %s\n' "$*"; printf 'Log: %s\n' "${LOGFILE:-}"; exit 1; }
now_iso(){ TZ=Asia/Ho_Chi_Minh date -Iseconds; }

# check "mo ta" "regex mong doi" "lenh"  -> PASS neu output khop regex
check() {
  local desc="$1" re="$2" cmd="$3" out
  out="$(eval "$cmd" 2>&1)"
  if printf '%s' "$out" | grep -Eq -- "$re"; then
    c_ok "$desc"
  else
    c_fail "$desc"
    printf '       output: %s\n' "$(printf '%s' "$out" | tail -5 | tr '\n' ' ' | cut -c1-400)"
  fi
}

# Nhu check nhung cho toi da $4 giay (moi 10 giay thu lai)
wait_check() {
  local desc="$1" re="$2" cmd="$3" t="${4:-120}" i=0
  while [ "$i" -lt "$t" ]; do
    eval "$cmd" 2>/dev/null | grep -Eq -- "$re" && break
    printf '.'; sleep 10; i=$((i + 10))
  done
  [ "$i" -gt 0 ] && echo
  check "$desc" "$re" "$cmd"
}

finish() {
  if [ "$FAILS" -gt 0 ]; then
    printf '\n\033[31mGiai doan %s: %d kiem tra KHONG DAT.\033[0m Gui file log nay cho Claude:\n  %s\n' "$1" "$FAILS" "$LOGFILE"
    exit 1
  fi
  printf '\n\033[32mGiai doan %s: DAT het.\033[0m Log: %s\n' "$1" "$LOGFILE"
}

ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
need_docker() { docker info >/dev/null 2>&1 || die "Khong goi duoc docker khi khong sudo. Dang xuat roi SSH lai sau giai doan A."; }
need_repo()   { [ -d "$REPO/.git" ] || die "Chua co repo $REPO. Chay giai doan B truoc."; cd "$REPO" || die "Khong cd duoc $REPO"; }
env_val()     { grep "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2-; }
idx_code()    { curl -sk -m 20 -o /dev/null -w '%{http_code}' -u "$1:$2" "https://127.0.0.1:9200/$3"; }
idx_get()     { curl -sk -m 20 -u "admin:$(env_val INDEXER_PASSWORD)" "https://127.0.0.1:9200/$1"; }

journal() {   # journal "buoc" "ghi chu" -> data/results/deploy-log.md
  [ -d "$REPO/.git" ] || return 0
  local f="$REPO/data/results/deploy-log.md"
  mkdir -p "$REPO/data/results"
  [ -f "$f" ] || printf '| Thoi diem (gio VN) | Buoc | Ket qua / ghi chu |\n|---|---|---|\n' > "$f"
  printf '| %s | %s | %s |\n' "$(now_iso)" "$1" "$2" >> "$f"
}

# Kiem tra port that dang nghe: 9200/443/55500/514 chi o 127.0.0.1; 1514/1515 phai mo
port_audit() {
  sudo ss -tulpnH 2>/dev/null | awk '
    { n = split($5, a, ":"); port = a[n]; addr = substr($5, 1, length($5) - length(port) - 1) }
    port ~ /^(9200|443|55500|514)$/ && addr != "127.0.0.1" { bad = bad " " port "@" addr }
    port ~ /^(1514|1515)$/ { open[port] = 1 }
    END {
      if (bad != "") print "PHOI_RA_NGOAI:" bad
      if (!open[1514] || !open[1515]) print "THIEU_1514_1515"
      if (bad == "" && open[1514] && open[1515]) print "ok"
    }'
}

# ---------------------------------------------------------------- A0
stage_pre() {
  step "A0. OS, ao hoa, tai nguyen"
  # shellcheck disable=SC1091
  . /etc/os-release
  check "Ubuntu jammy|noble (hien: ${VERSION_CODENAME:-?})" '^(jammy|noble)$' 'echo "${VERSION_CODENAME:-}"'
  # VM day du (kvm/vmware/xen/hyperv...) deu duoc; chi container (OpenVZ/LXC) khong doi duoc vm.max_map_count
  check "Khong phai container (hien: $(systemd-detect-virt 2>/dev/null))" '^none$' 'systemd-detect-virt --container'
  check "Kien truc x86_64" '^x86_64$' 'uname -m'
  check "CPU >= 4 (hien: $(nproc))" '^ok$' '[ "$(nproc)" -ge 4 ] && echo ok'
  check "RAM >= ~8 GB" '^ok$' "awk '/MemTotal/{print (\$2>=7500000)?\"ok\":\"thieu \"\$2\" kB\"}' /proc/meminfo"
  local free_gb; free_gb="$(df -BG --output=avail / | tail -1 | tr -dc 0-9)"
  check "O / con trong >= 30 GB (hien: ${free_gb} GB)" '^ok$' '[ "$free_gb" -ge 30 ] && echo ok'
  [ "$free_gb" -ge 40 ] || c_warn "Duoi 40 GB khuyen nghi: theo doi cot disk trong health.log hang ngay (> 80% thi xu ly)"
  check "Co quyen sudo" '^ok$' 'sudo -v && echo ok'
  finish A0
}

# ---------------------------------------------------------------- A
stage_A() {
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${VERSION_CODENAME:-}" in jammy|noble) ;; *) die "OS ${VERSION_CODENAME:-?} khong ho tro. Cai lai Ubuntu 22.04/24.04 (so tay 8.5)." ;; esac
  sudo -v || die "Can sudo"
  local relogin=0

  step "A4. Goi co ban (lam truoc vi A5 can python3)"
  sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    git curl openssl cron python3 python3-requests python-is-python3 >/dev/null \
    || c_fail "apt-get install that bai"

  step "A1. Docker + Compose plugin"
  if command -v docker >/dev/null 2>&1; then
    echo "Docker da co: $(docker --version)"
  else
    curl -fsSL https://get.docker.com | sudo sh || die "Cai Docker that bai"
  fi
  if ! id -nG "$USER" | grep -qw docker; then
    sudo usermod -aG docker "$USER" && relogin=1
  fi

  step "A2. vm.max_map_count"
  sudo sysctl -w vm.max_map_count=262144 >/dev/null
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf >/dev/null

  step "A3. Swap 4 GB"
  if swapon --show=NAME --noheadings | grep -qx /swapfile; then
    echo "/swapfile da bat, bo qua."
  elif [ -e /swapfile ]; then
    c_warn "/swapfile ton tai nhung chua bat - thu bat lai"
    sudo swapon /swapfile || c_fail "Khong bat duoc /swapfile co san (kiem tra tay)"
  else
    sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile \
      || c_fail "Tao swap that bai"
  fi
  grep -q '^/swapfile ' /etc/fstab || echo "/swapfile none swap sw 0 0" | sudo tee -a /etc/fstab >/dev/null

  step "A5. daemon.json (GOP vao file co san, khong ghi de; co ban sao luu)"
  local merged
  merged="$(sudo python3 - <<'PY'
import json, os, shutil, time
p = "/etc/docker/daemon.json"
d = {}
if os.path.exists(p) and os.path.getsize(p) > 0:
    d = json.load(open(p))          # JSON hong -> exception -> dung script
before = json.dumps(d, sort_keys=True)
d["log-driver"] = "json-file"
d.setdefault("log-opts", {}).update({"max-size": "50m", "max-file": "3"})
if json.dumps(d, sort_keys=True) == before:
    print("UNCHANGED")
else:
    os.makedirs("/etc/docker", exist_ok=True)
    if os.path.exists(p):
        shutil.copy2(p, p + ".bak-" + time.strftime("%Y%m%d%H%M%S"))
    json.dump(d, open(p, "w"), indent=2)
    print("CHANGED")
PY
)" || die "daemon.json hien tai khong phai JSON hop le - sua tay /etc/docker/daemon.json"
  echo "daemon.json: $merged"
  if [ "$merged" = "CHANGED" ]; then
    sudo systemctl restart docker || die "Docker khong khoi dong lai duoc: sudo journalctl -u docker -n 20"
  fi

  step "A6. Dong ho"
  timedatectl | grep -q 'synchronized: yes' || sudo timedatectl set-ntp true

  step "Kiem tra giai doan A"
  local cv
  cv="$(sudo docker compose version --short 2>/dev/null | sed 's/^v//')"
  check "docker compose >= $COMPOSE_MIN (hien: ${cv:-khong co})" '^ok$' 'ver_ge "$cv" "$COMPOSE_MIN" && echo ok'
  check "vm.max_map_count = 262144" '= 262144$' 'sysctl vm.max_map_count'
  check "Swap >= 4 GB" '^ok$' "free -m | awk '/^Swap:/{print (\$2>=3900)?\"ok\":\"swap \"\$2\" MB\"}'"
  wait_check "System clock synchronized: yes" 'synchronized: yes' 'timedatectl' 60
  check "Docker logging driver = json-file" '^json-file$' "sudo docker info --format '{{.LoggingDriver}}'"
  check "Dich vu cron dang chay (can cho giai doan H)" '^active$' 'systemctl is-active cron'

  if [ "$relogin" = 1 ] || ! docker info >/dev/null 2>&1; then
    printf '\n\033[1;33m>>> Da them %s vao nhom docker. DANG XUAT va SSH lai truoc khi chay giai doan B. <<<\033[0m\n' "$USER"
  fi
  finish A
}

# ---------------------------------------------------------------- B
stage_B() {
  need_docker
  step "B1. Lay code"
  if [ -d "$REPO/.git" ]; then
    echo "Repo da co tai $REPO (khong tu pull)."
  else
    git clone "$REPO_URL" "$REPO" || die "git clone that bai"
  fi
  cd "$REPO" || die "cd $REPO"
  local commit; commit="$(git log --oneline -1)"
  echo "Commit: $commit"
  git status -sb | head -5

  step "B2. skip-worktree cho file chua mat khau"
  git update-index --skip-worktree docker/single-node/.env docker/single-node/config/wazuh_indexer/internal_users.yml docker/single-node/config/wazuh_dashboard/wazuh.yml

  step "B3. Lop ghi de VPS (COMPOSE_FILE)"
  if grep -q '^COMPOSE_FILE=' "$ENV_FILE"; then
    grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.vps.yml' "$ENV_FILE" \
      || c_fail ".env da co COMPOSE_FILE khac gia tri mong doi - sua tay"
  else
    [ -n "$(tail -c1 "$ENV_FILE")" ] && echo >> "$ENV_FILE"
    echo "COMPOSE_FILE=docker-compose.yml:docker-compose.vps.yml" >> "$ENV_FILE"
  fi

  step "B4. ossec.vps.conf + authd.pass"
  sed 's#<use_password>no</use_password>#<use_password>yes</use_password>#' \
    "$SN/config/wazuh_manager/ossec.conf" > "$SN/config/wazuh_manager/ossec.vps.conf"
  if [ -s "$AUTHD_PASS" ]; then
    echo "authd.pass da co, GIU NGUYEN (doi se lam agent da enroll khong khop)."
  else
    openssl rand -hex 16 > "$AUTHD_PASS"
    printf '\033[1;33mDa tao authd.pass. Tu chay "cat %s" va luu vao trinh quan ly mat khau. KHONG dan vao chat.\033[0m\n' "$AUTHD_PASS"
  fi

  step "B5. Goi agent cho endpoint container"
  if [ -d "$AGENT_DEB" ]; then
    c_warn "$AGENT_DEB dang la THU MUC (Docker tao khi thieu file) - xoa"
    rmdir "$AGENT_DEB" 2>/dev/null || sudo rm -rf -- "$REPO/$AGENT_DEB"
  fi
  [ -s "$AGENT_DEB" ] || curl -fsSLO "$AGENT_URL" || c_fail "Tai $AGENT_DEB that bai"

  step "Kiem tra giai doan B"
  check "ossec.vps.conf co use_password yes" '<use_password>yes</use_password>' "grep use_password '$SN/config/wazuh_manager/ossec.vps.conf'"
  # Sua ossec.conf ma quen chay lai B4 thi manager van doc ban cu (gap 22/11/2026 khi sua active response)
  check "ossec.vps.conf dong bo voi ossec.conf (chi khac use_password)" '^ok$' "sed 's#<use_password>no</use_password>#<use_password>yes</use_password>#' '$SN/config/wazuh_manager/ossec.conf' | cmp -s - '$SN/config/wazuh_manager/ossec.vps.conf' && echo ok"
  check "authd.pass ton tai, khong rong" '^ok$' "[ -s '$AUTHD_PASS' ] && echo ok"
  check "Port quan tri trong compose config bind 127.0.0.1; 1514/1515 mo" '^ok$' "(cd '$SN' && docker compose config --format json) | python3 -c '
import json, sys
c = json.load(sys.stdin); bad = []; seen = set()
for name, s in c[\"services\"].items():
    for p in s.get(\"ports\", []):
        pub = str(p.get(\"published\", \"\")); ip = p.get(\"host_ip\", \"\"); seen.add(pub)
        if pub in (\"9200\", \"443\", \"55500\", \"514\") and ip != \"127.0.0.1\": bad.append(name + \":\" + pub + \"@\" + (ip or \"0.0.0.0\"))
        if pub in (\"1514\", \"1515\") and ip not in (\"\", \"0.0.0.0\"): bad.append(name + \":\" + pub + \"@\" + ip)
miss = [x for x in (\"9200\", \"443\", \"55500\", \"514\", \"1514\", \"1515\") if x not in seen]
print(\"ok\" if not bad and not miss else \"bad=%s missing=%s\" % (bad, miss))'"
  check "$AGENT_DEB la file > 5 MB" '^ok$' "[ -f '$AGENT_DEB' ] && [ \$(stat -c %s '$AGENT_DEB') -gt 5000000 ] && echo ok"
  check "Goi agent hop le (dpkg-deb doc duoc)" 'wazuh-agent' "dpkg-deb -f '$AGENT_DEB' Package"
  journal "B1 - commit trien khai" "$commit"
  finish B
}

# ---------------------------------------------------------------- C
stage_C() {
  need_docker; need_repo
  grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.vps.yml' "$ENV_FILE" \
    || die "Thieu COMPOSE_FILE trong .env (B3). Dung lai de khong phoi Indexer ra internet."
  [ -f "$AGENT_DEB" ] || die "Thieu $AGENT_DEB (B5)"

  step "C. scripts/deploy.sh"
  bash scripts/deploy.sh || c_fail "deploy.sh tra ma loi"

  step "Kiem tra port (CHAN SOM)"
  local pa; pa="$(port_audit)"
  echo "$pa"
  if printf '%s' "$pa" | grep -q PHOI_RA_NGOAI; then
    die "Port quan tri dang phoi ra internet. Chay: (cd $SN && docker compose up -d) roi chay lai giai doan C. Khong dung -f tu thu muc goc (so tay 9.6)."
  fi
  check "1514/1515 dang nghe" '^ok$' 'echo "$pa"'

  step "Kiem tra giai doan C"
  check "4 service stack dang running" '^ok$' "[ \"\$(cd '$SN' && docker compose ps --status running --services | sort)\" = \"\$(cd '$SN' && docker compose config --services | sort)\" ] && [ \"\$(cd '$SN' && docker compose config --services | wc -l)\" -eq 4 ] && echo ok"
  wait_check "Indexer cluster green/yellow" '"status" : "(green|yellow)"' 'idx_get "_cluster/health?pretty"' 300
  wait_check "Correlator co 'Vong quet xong'" 'Vong quet xong' "cd '$SN' && docker compose logs --tail=20 correlator" 240
  check "Correlator khong co loi 401" '^ok$' "cd '$SN' && docker compose logs --tail=50 correlator | grep -q ' 401' && echo co-401 || echo ok"
  check "Chung chi root-ca con han >= $RUN_DAYS_MARGIN ngay" 'will not expire' "openssl x509 -checkend $((RUN_DAYS_MARGIN * 86400)) -noout -in '$SN/config/certs/root-ca.pem'"
  echo "Han chung chi: $(openssl x509 -enddate -noout -in "$SN/config/certs/root-ca.pem" 2>/dev/null)"
  [ "$FAILS" -eq 0 ] && journal "C - stack len, 4 container running" "port quan tri o 127.0.0.1"
  finish C
}

# ---------------------------------------------------------------- D
stage_D() {
  need_docker; need_repo
  local who="${1:-admin}" envkey
  case "$who" in
    admin) envkey=INDEXER_PASSWORD ;;
    kibanaserver) envkey=DASHBOARD_PASSWORD ;;
    *) die "Chi ho tro: D admin | D kibanaserver" ;;
  esac
  [ -t 0 ] || die "Giai doan D can terminal de nhap mat khau."
  c_warn "Quy trinh D chua kiem chung tren repo nay (so tay 9.5). Script sao luu file truoc khi sua."

  local p1 p2 old hash ts
  read -rsp "Mat khau moi cho $who (>= 16 ky tu, chi chu va so): " p1; echo
  read -rsp "Nhap lai: " p2; echo
  [ "$p1" = "$p2" ] || die "Hai lan nhap khong khop"
  [[ "$p1" =~ ^[A-Za-z0-9]{16,}$ ]] || die "Mat khau phai >= 16 ky tu, chi gom chu va so"
  old="$(env_val "$envkey")"
  [ "$p1" != "$old" ] || die "Mat khau moi trung mat khau cu"

  step "D1. Sinh hash"
  hash="$(docker exec -e P="$p1" "$IDX" bash -c 'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$P"' 2>/dev/null \
          | grep -E '^\$2[aby]\$' | tail -1)"
  [ -n "$hash" ] || die "Khong sinh duoc hash (Indexer chua chay?)"

  step "D2 + D3. Sua internal_users.yml va .env (co ban sao luu)"
  ts="$(date +%Y%m%d%H%M%S)"
  cp -p "$USERS_YML" "$USERS_YML.bak-$ts"
  cp -p "$ENV_FILE" "$ENV_FILE.bak-$ts"
  H="$hash" U="$who" python3 - "$USERS_YML" <<'PY' || die "Sua internal_users.yml that bai"
import os, re, sys
p, u, h = sys.argv[1], os.environ["U"], os.environ["H"]
lines = open(p).read().split("\n"); inside = False; done = False
for i, l in enumerate(lines):
    if re.match(r"^\S", l):
        inside = (l.rstrip() == u + ":")
    elif inside and re.match(r"^\s+hash:", l):
        lines[i] = l[: l.index("hash:")] + 'hash: "' + h + '"'; done = True
if not done:
    sys.exit("khong tim thay dong hash cua user " + u)
open(p, "w").write("\n".join(lines))
PY
  K="$envkey" V="$p1" python3 - "$ENV_FILE" <<'PY' || die "Sua .env that bai"
import os, sys
p, k, v = sys.argv[1], os.environ["K"], os.environ["V"]
lines = open(p).read().split("\n"); done = False
for i, l in enumerate(lines):
    if l.startswith(k + "="):
        lines[i] = k + "=" + v; done = True
if not done:
    sys.exit("khong thay " + k + " trong .env")
open(p, "w").write("\n".join(lines))
PY
  echo "Ban sao luu: *.bak-$ts (rollback: chep de lai roi chay giai doan C)"

  step "D4. deploy.sh (nap lai user, tao lai container co bien moi)"
  bash scripts/deploy.sh || c_fail "deploy.sh tra ma loi"

  step "Kiem tra giai doan D"
  wait_check "Mat khau moi cua $who dang nhap duoc (200)" '^200$' "idx_code '$who' \"\$(env_val $envkey)\" _plugins/_security/authinfo" 180
  check "Mat khau cu cua $who bi tu choi (401)" '^401$' "idx_code '$who' \"\$old\" _plugins/_security/authinfo"
  if [ "$who" = admin ]; then
    sleep 60
    check "Correlator khong co 401 sau khi doi" '^ok$' "cd '$SN' && docker compose logs --since 2m correlator | grep -q ' 401' && echo co-401 || echo ok"
  fi
  local pa; pa="$(port_audit)"
  check "Port quan tri van chi o 127.0.0.1" '^ok$' 'echo "$pa"'
  # 01/12/2026: kibanaserver va wazuh-wui tung giu mat khau mac dinh, container attacker goi duoc
  # API quan tri qua mang Docker. Ca ba tai khoan phai tu choi mat khau mac dinh (wazuh-wui: so tay runbook D6).
  check "admin khong con mat khau mac dinh (401)" '^401$' "idx_code admin SecretPassword _plugins/_security/authinfo"
  check "kibanaserver khong con mat khau mac dinh (401)" '^401$' "idx_code kibanaserver kibanaserver _plugins/_security/authinfo"
  check "wazuh-wui khong con mat khau mac dinh (401)" '^401$' "curl -sk -m 20 -o /dev/null -w '%{http_code}' -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST https://127.0.0.1:55500/security/user/authenticate"
  journal "D - doi mat khau $who" "$([ "$FAILS" -eq 0 ] && echo OK || echo "LOI - xem $LOGFILE")"
  printf '\nTu gio, truoc khi chay script do tren VPS:\n  export INDEXER_PASSWORD="$(grep '"'"'^INDEXER_PASSWORD='"'"' %s | cut -d= -f2-)"\n' "$ENV_FILE"
  finish "D ($who)"
}

# ---------------------------------------------------------------- E
stage_E() {
  need_docker; need_repo
  [ -f "$AGENT_DEB" ] || die "Thieu file $AGENT_DEB (B5) - neu thieu, Docker se tao THU MUC cung ten va dpkg that bai"
  [ -s "$AUTHD_PASS" ] || die "Thieu authd.pass (B4)"

  step "E1. Ba endpoint + attacker"
  docker compose -f docker/agents/docker-compose.yml up -d --build || c_fail "Dung endpoint that bai"
  docker compose -f docker/attacker/docker-compose.yml up -d --build || c_fail "Dung attacker that bai"

  step "E2 + E3. Cai agent, enroll co mat khau, localfile (erp01), FIM realtime (fs01)"
  local pass h; pass="$(cat "$AUTHD_PASS")"
  for h in $ENDPOINTS; do
    echo "--- $h"
    if docker exec "$h" test -x /var/ossec/bin/wazuh-control; then
      echo "Agent da cai, bo qua dpkg."
    else
      docker exec -e PASS="$pass" -e H="$h" "$h" bash -c \
        'WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME="$H" WAZUH_REGISTRATION_PASSWORD="$PASS" dpkg -i /opt/wazuh-agent.deb >/dev/null' \
        || { c_fail "$h: dpkg -i that bai"; continue; }
    fi
    # Du phong cho WAZUH_REGISTRATION_PASSWORD (chua kiem chung): agent doc etc/authd.pass khi enroll
    if ! docker exec "$h" test -s /var/ossec/etc/client.keys; then
      docker exec -e PASS="$pass" "$h" bash -c \
        'printf "%s\n" "$PASS" > /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass'
    fi
    if [ "$h" = erp01 ]; then
      if docker exec erp01 grep -q '/var/log/erpapp/app.log' /var/ossec/etc/ossec.conf; then
        echo "localfile app.log da co."
      else
        docker cp docker/agents/config/erp01-localfile.xml erp01:/tmp/lf.xml
        docker exec erp01 python3 -c "cfg='/var/ossec/etc/ossec.conf'; s=open(cfg).read(); a=open('/tmp/lf.xml').read(); i=s.rfind('</ossec_config>'); open(cfg,'w').write(s[:i]+a+s[i:])"
      fi
    fi
    # FIM realtime /etc/erpapp ca tren erp01: su kien cap quyen (100141, sudo 5402/5403)
    # sinh tren erp01, luat privilege_then_config_change ghep theo agent.name nen file
    # cau hinh bi sua cung phai bao tu erp01 (truoc 22/11/2026 chi bat tren fs01).
    if [ "$h" = fs01 ] || [ "$h" = erp01 ]; then
      docker exec "$h" bash -c '
        grep -q "/etc/erpapp" /var/ossec/etc/ossec.conf || \
        sed -i "s|<directories>/etc,/usr/bin,/usr/sbin</directories>|&\n    <directories realtime=\"yes\" check_all=\"yes\" report_changes=\"yes\">/etc/erpapp</directories>|" /var/ossec/etc/ossec.conf'
      docker exec "$h" grep -q "/etc/erpapp" /var/ossec/etc/ossec.conf || c_fail "$h: khong chen duoc FIM /etc/erpapp (khong tim thay dong neo <directories>/etc,...)"
    fi
    docker exec "$h" /var/ossec/bin/wazuh-control restart >/dev/null || c_fail "$h: wazuh-control restart loi"
  done

  step "Kiem tra giai doan E"
  for h in $ENDPOINTS; do
    wait_check "Agent $h Active" "Name: $h, .*Active" "docker exec $MGR /var/ossec/bin/agent_control -l" 180
  done
  if [ "$FAILS" -gt 0 ]; then
    for h in $ENDPOINTS; do echo "--- ossec.log $h:"; docker exec "$h" tail -8 /var/ossec/logs/ossec.log 2>&1; done
  fi
  wait_check "erp01 doc /var/log/erpapp/app.log" 'app.log' "docker exec erp01 grep 'Analyzing file' /var/ossec/logs/ossec.log" 60
  check "app-logger dang chay tren erp01" '^[1-9]' "docker exec erp01 sh -c 'grep -l \"app-logge[r]\" /proc/[0-9]*/cmdline 2>/dev/null | wc -l'"
  wait_check "fs01 FIM realtime /etc/erpapp" '/etc/erpapp' "docker exec fs01 grep 'Directory set for real time' /var/ossec/logs/ossec.log" 90
  wait_check "erp01 FIM realtime /etc/erpapp" '/etc/erpapp' "docker exec erp01 grep 'Directory set for real time' /var/ossec/logs/ossec.log" 90
  for h in $ENDPOINTS; do
    # Thieu tzdata thi TZ bi bo qua, dong ho van UTC -> log nen lech 7 tieng
    check "$h dong ho gio VN (+07)" '^\+0700$' "docker exec $h date +%z"
    check "$h co iptables (active response firewall-drop)" "^iptables v" "docker exec $h iptables -V"
  done
  local hr dow cnt; hr="$(TZ=Asia/Ho_Chi_Minh date +%H)"; dow="$(TZ=Asia/Ho_Chi_Minh date +%u)"
  sleep 60
  cnt="$(idx_get 'wazuh-alerts-*/_count?q=agent.name:erp01' | grep -o '"count":[0-9]*' | cut -d: -f2)"
  if [ "${cnt:-0}" -gt 0 ]; then c_ok "Co alert tu erp01 (count=$cnt)"
  elif [ "$dow" -le 5 ] && [ "$hr" -ge 8 ] && [ "$hr" -lt 18 ]; then c_fail "Chua co alert tu erp01 trong gio hanh chinh. Thu: docker exec $MGR filebeat test output"
  else c_warn "Chua co alert tu erp01 (ngoai gio hanh chinh, app-logger gan nhu im) - kiem tra lai bang: bash $0 status"
  fi
  [ "$FAILS" -eq 0 ] && journal "E - 3 agent Active" "erp01 fs01 pc01"
  finish E
}

# ---------------------------------------------------------------- G
stage_G() {
  need_docker; need_repo
  export INDEXER_PASSWORD; INDEXER_PASSWORD="$(env_val INDEXER_PASSWORD)"
  mkdir -p data/results
  local sfx=""; [ -e data/results/capacity-day0.txt ] && sfx="-$(date +%Y%m%d%H%M%S)" && c_warn "Da co ket qua day0, ghi ban moi voi hau to $sfx"

  step "G1. Do nang luc lan 1"
  bash scripts/measure_capacity.sh --endpoints 50 --retention 90 | tee "data/results/capacity-day0$sfx.txt" || c_fail "measure_capacity.sh loi"
  step "G2. Recall + do tre lan 1"
  python3 scripts/eval_detection.py --recall | tee "data/results/recall-day0$sfx.txt" || c_fail "eval_detection --recall loi"

  step "G3. Chuoi tan cong that qua attacker"
  local t0 t1 fp
  t0="$(now_iso)"
  docker exec attacker /opt/attack/full-attack.sh fs01 || c_fail "full-attack.sh loi"
  t1="$(now_iso)"
  fp="$(TZ=Asia/Ho_Chi_Minh date -Iseconds -d "@$(( $(date +%s) + 7200 ))")"
  printf '%s %s full-attack.sh fs01 (giai doan G)\n' "$t0" "$t1" >> data/results/attack-log.txt
  journal "G5 - ket thuc kich ban tan cong cuoi" "$t1"
  journal "Bat dau cua so FP (G5 + 2 gio)" "$fp"

  step "Kiem tra giai doan G"
  check "capacity-day0 co noi dung" '^ok$' "[ -s data/results/capacity-day0$sfx.txt ] && echo ok"
  check "recall-day0 co noi dung" '^ok$' "[ -s data/results/recall-day0$sfx.txt ] && echo ok"
  printf '\n\033[1;33mG4: chup anh dashboard ngay bay gio (qua SSH tunnel).\nMoc FP bat dau: %s. Tu gio KHONG chay simulate_attack.py / attacker / benign_traffic.py,\nKHONG cai agent vps-host (alert cua no la tan cong that, --exclude-entity khong loai het) - chi cai o buoc K.\033[0m\n' "$fp"
  finish G
}

# ---------------------------------------------------------------- H
stage_H() {
  need_docker; need_repo
  step "H1. health_snapshot chay tay"
  local line cron_line
  line="$(bash scripts/health_snapshot.sh)"
  echo "$line"
  check "health_snapshot du truong, khong co NA" '^ok$' "printf '%s' \"\$line\" | grep -q '=NA' && echo co-NA || { for k in ts disk mem_mb heap_pct agents_active app_logger alerts correlated containers; do printf '%s' \"\$line\" | grep -q \"\$k=\" || { echo thieu-\$k; exit; }; done; echo ok; }"

  step "H1. Cron 30 phut"
  cron_line="*/30 * * * * cd $REPO && bash scripts/health_snapshot.sh >/dev/null 2>&1"
  if crontab -l 2>/dev/null | grep -qF "scripts/health_snapshot.sh"; then
    echo "Cron da co, bo qua."
  else
    ( crontab -l 2>/dev/null; echo "$cron_line" ) | crontab -
  fi
  crontab -l
  check "crontab co dong health_snapshot" 'health_snapshot' 'crontab -l'
  check "Dich vu cron active" '^active$' 'systemctl is-active cron'
  [ "$FAILS" -eq 0 ] && journal "H1 - cron health_snapshot bat" "*/30"
  finish H
}

# ---------------------------------------------------------------- status
stage_status() {
  need_docker; need_repo
  export INDEXER_PASSWORD; INDEXER_PASSWORD="$(env_val INDEXER_PASSWORD)"
  step "Tieu chi chap nhan / kiem tra hang ngay"
  check "4 service stack running" '^4$' "cd '$SN' && docker compose ps --status running --services | wc -l"
  for h in $ENDPOINTS; do
    check "Container $h running" '^running$' "docker inspect -f '{{.State.Status}}' $h"
    check "Agent $h Active" "Name: $h, .*Active" "docker exec $MGR /var/ossec/bin/agent_control -l"
  done
  # Trong cua so FP khong duoc co vps-host; sau buoc K thi WARN nay la binh thuong.
  if docker exec "$MGR" /var/ossec/bin/agent_control -l 2>/dev/null | grep -q 'Name: vps-host,'; then
    c_warn "Agent vps-host dang enroll - chi hop le neu da chot moc ket thuc cua so FP (buoc K)"
  else
    c_ok "Khong co agent vps-host (cua so FP sach)"
  fi
  local pa; pa="$(port_audit)"
  check "Port quan tri chi o 127.0.0.1; 1514/1515 mo" '^ok$' 'echo "$pa"'
  check "Indexer green/yellow" '"status" : "(green|yellow)"' 'idx_get "_cluster/health?pretty"'
  check "Mat khau mac dinh admin bi tu choi (sau D)" '^401$' "idx_code admin SecretPassword ''"
  check "app-logger chay tren erp01" '^[1-9]' "docker exec erp01 sh -c 'grep -l \"app-logge[r]\" /proc/[0-9]*/cmdline 2>/dev/null | wc -l'"
  check "recall-day0.txt ton tai" '^ok$' "ls data/results/recall-day0*.txt >/dev/null 2>&1 && echo ok"
  check "crontab co health_snapshot" 'health_snapshot' 'crontab -l'
  check "Nhat ky co moc bat dau FP" 'Bat dau cua so FP' 'cat data/results/deploy-log.md'
  step "health.log (3 dong cuoi)"
  tail -3 data/results/health.log 2>/dev/null || echo "(chua co)"
  step "deploy-log.md"
  cat data/results/deploy-log.md 2>/dev/null || echo "(chua co)"
  finish status
}

# ---------------------------------------------------------------- main
usage() { sed -n '2,20p' "$0"; exit 1; }
[ $# -ge 1 ] || usage
STAGE="$1"; shift
[ "$(id -u)" -eq 0 ] && c_warn "Dang chay bang root. Runbook gia dinh user thuong co sudo (crontab va nhom docker gan voi user)."
mkdir -p "$LOG_DIR"
LOGFILE="$LOG_DIR/${STAGE}-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOGFILE") 2>&1
echo "vps-deploy.sh $STAGE $* | $(now_iso) | host=$(hostname) | user=$USER"

case "$STAGE" in
  pre)    stage_pre ;;
  A)      stage_A ;;
  B)      stage_B ;;
  C)      stage_C ;;
  D)      stage_D "$@" ;;
  E)      stage_E ;;
  G)      stage_G ;;
  H)      stage_H ;;
  status) stage_status ;;
  *)      usage ;;
esac
