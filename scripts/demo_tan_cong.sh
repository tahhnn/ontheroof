#!/usr/bin/env bash
# Demo tan cong tu dong, ghi lai bang chung cho bao cao/bao ve. Chay voi quyen root (can docker).
#
#   bash scripts/demo_tan_cong.sh [--sau-fp FILE] [--kho]
#
#   --sau-fp FILE  doi toi khi FILE co dong "fp-window-2 xong" (toi da 2 gio) roi moi tan cong,
#                  de khong lam ban cua so do FP. Het gio ma chua xong -> HUY demo.
#   --kho          chi kiem tra dieu kien + in ke hoach, khong tan cong.
#
# Ba phan, theo thu tu:
#   A. Recall qua agent erp01: eval_detection.py --recall --via-agent erp01 (7 kich ban)
#   B. Tan cong SSH that: attacker -> fs01 (recon, do mat khau, dang nhap, sudo, sua config)
#   C. Active response: do mat khau ERP voi IP that cua attacker -> erp01 chan bang iptables
# Cuoi cung: thong ke alert lop 1-2, finding lop 3, don dau vet tren fs01/erp01.
set -u
cd "$(dirname "$0")/.." || exit 1

SAU_FP=""; KHO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --sau-fp) SAU_FP="$2"; shift 2 ;;
    --kho) KHO=1; shift ;;
    *) echo "tham so la: $1" >&2; exit 2 ;;
  esac
done

NGAY=$(TZ=Asia/Ho_Chi_Minh date +%F)
OUT=data/results/demo-$NGAY.txt
vn() { TZ=Asia/Ho_Chi_Minh date -Iseconds; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "[$(TZ=Asia/Ho_Chi_Minh date +%T)] $*" | tee -a "$OUT"; }

export INDEXER_URL=https://127.0.0.1:9200
export INDEXER_USERNAME=$(grep '^INDEXER_USERNAME=' docker/single-node/.env | cut -d= -f2-)
export INDEXER_PASSWORD=$(grep '^INDEXER_PASSWORD=' docker/single-node/.env | cut -d= -f2-)
q() {  # q INDEX JSON  -> JSON
  curl -sk -u "$INDEXER_USERNAME:$INDEXER_PASSWORD" -H 'Content-Type: application/json' "$INDEXER_URL/$1/_search" -d "$2"
}

[ $KHO = 1 ] && OUT=/dev/null
echo "# Demo tan cong tu dong - bat dau $(vn)" > "$OUT"

# ---------- 0. doi do FP xong ----------
if [ -n "$SAU_FP" ]; then
  log "Doi do FP xong ($SAU_FP)..."
  for _ in $(seq 1 240); do
    grep -q 'fp-window-2 xong' "$SAU_FP" 2>/dev/null && break
    sleep 30
  done
  if ! grep -q 'fp-window-2 xong' "$SAU_FP" 2>/dev/null; then
    log "HUY: sau 2 gio do FP van chua xong - khong tan cong de khoi lam ban cua so do."
    exit 1
  fi
  log "Do FP da xong: $(tail -1 "$SAU_FP")"
fi

# ---------- 1. kiem tra dieu kien ----------
loi=0
ok() { if eval "$2" >/dev/null 2>&1; then log "  OK   $1"; else log "  LOI  $1"; loi=1; fi; }
log "Kiem tra dieu kien"
ok "4 agent Active" "[ \$(docker exec siem-raw-wazuh.manager-1 /var/ossec/bin/agent_control -l | grep -c Active) -ge 4 ]"
ok "correlator dang chay" "docker ps --format '{{.Names}}' | grep -q correlator"
ok "attacker dang chay" "docker exec attacker true"
for h in erp01 fs01 pc01; do
  ok "$h gio VN" "[ \"\$(docker exec $h date +%z)\" = +0700 ]"
  ok "$h co iptables" "docker exec $h iptables -V"
done
ok "Indexer tra loi" "q wazuh-alerts-* '{\"size\":0}' | grep -q hits"
if [ $loi = 1 ]; then log "HUY: dieu kien chua dat."; exit 1; fi
if [ $KHO = 1 ]; then echo "Che do --kho: dieu kien dat, se chay A (recall 7 kich ban), B (SSH that -> fs01), C (AR erp01)."; exit 0; fi

# Image endpoint duoc build lai thi host key SSH doi -> xoa known_hosts cu cua attacker
docker exec attacker sh -c 'for h in erp01 fs01 pc01; do ssh-keygen -R $h >/dev/null 2>&1; done'
BAT_DAU=$(utc); BAT_DAU_VN=$(vn)

# ---------- A. Recall qua agent ----------
log "A. Recall qua agent erp01 (7 kich ban)"
a0=$(vn)
python3 scripts/eval_detection.py --recall --via-agent erp01 >> "$OUT" 2>&1
echo "$a0 $(vn) demo tu dong: recall qua agent erp01 (--via-agent)" >> data/results/attack-log.txt

# ---------- B. Tan cong SSH that ----------
log "B. Tan cong SSH that attacker -> fs01"
b0=$(vn); B0=$(utc)
docker exec attacker /opt/attack/full-attack.sh fs01 ketoan1 'Ketoan@123' 2>&1 | grep -E '=====|VAO_DUOC|uid=' >> "$OUT"
docker exec attacker /opt/attack/privesc.sh fs01 2>&1 | grep -E '=====|uid=0' >> "$OUT"
echo "$b0 $(vn) demo tu dong: tan cong SSH that tu attacker vao fs01 (full-attack.sh + privesc.sh)" >> data/results/attack-log.txt
log "  Doi correlator quet (150s)..."; sleep 150
q 'siem-correlated-*' "{\"size\":20,\"sort\":[{\"@timestamp\":\"asc\"}],\"query\":{\"range\":{\"@timestamp\":{\"gte\":\"$B0\"}}},\"_source\":[\"@timestamp\",\"correlation_rule\",\"entity\",\"severity\"]}" \
  | python3 -c "
import sys,json
h=json.load(sys.stdin)['hits']['hits']
print('  Finding lop 3 sau phan B:', len(h))
for x in h: s=x['_source']; print('   ', s['@timestamp'][:19], s['correlation_rule'], '['+str(s.get('entity'))+']', s.get('severity'))
" >> "$OUT" 2>&1

# ---------- C. Active response ----------
log "C. Active response: do mat khau ERP tu IP that cua attacker (172.19.0.9) qua erp01"
c0=$(vn)
python3 scripts/simulate_attack.py --scenario bruteforce --srcip 172.19.0.9 --via-agent erp01 >/dev/null 2>&1
sleep 30
log "  iptables erp01: $(docker exec erp01 iptables -S INPUT | grep DROP | tr '\n' ' ')"
docker exec attacker sh -c 'for h in erp01 fs01; do timeout 3 bash -c "echo > /dev/tcp/$h/22" 2>/dev/null && echo "  attacker -> $h:22 mo" || echo "  attacker -> $h:22 KHONG toi duoc"; done' >> "$OUT"
echo "$c0 $(vn) demo tu dong: active response bruteforce ERP srcip 172.19.0.9 qua erp01 (tu go sau 600s)" >> data/results/attack-log.txt

# ---------- Thong ke ----------
KET_THUC=$(utc)
echo "" >> "$OUT"
echo "# Alert lop 1-2 trong cua so demo $BAT_DAU_VN -> $(vn), theo agent va rule" >> "$OUT"
q 'wazuh-alerts-*' "{\"size\":0,\"query\":{\"range\":{\"timestamp\":{\"gte\":\"$BAT_DAU\",\"lte\":\"$KET_THUC\"}}},\"aggs\":{\"a\":{\"terms\":{\"field\":\"agent.name\"},\"aggs\":{\"r\":{\"terms\":{\"field\":\"rule.id\",\"size\":40}}}},\"m\":{\"terms\":{\"field\":\"rule.mitre.id\",\"size\":30}}}}" \
  | python3 -c "
import sys,json
d=json.load(sys.stdin)['aggregations']
for b in d['a']['buckets']: print(' ',b['key'],b['doc_count'],[(c['key'],c['doc_count']) for c in b['r']['buckets']])
print('  MITRE:', [(b['key'],b['doc_count']) for b in d['m']['buckets']])
" >> "$OUT" 2>&1
echo "# Finding lop 3 trong cua so demo" >> "$OUT"
q 'siem-correlated-*' "{\"size\":0,\"query\":{\"range\":{\"@timestamp\":{\"gte\":\"$BAT_DAU\",\"lte\":\"$KET_THUC\"}}},\"aggs\":{\"r\":{\"terms\":{\"field\":\"correlation_rule\",\"size\":20},\"aggs\":{\"e\":{\"terms\":{\"field\":\"entity\",\"size\":10}}}}}}" \
  | python3 -c "
import sys,json
for b in json.load(sys.stdin)['aggregations']['r']['buckets']: print(' ',b['key'],b['doc_count'],[e['key'] for e in b['e']['buckets']])
" >> "$OUT" 2>&1

# ---------- Don dau vet ----------
log "Don dau vet"
docker exec fs01 sh -c "rm -f /etc/erpapp/cron.evil; sed -i '/^backdoor_admin=attacker/d' /etc/erpapp/config.conf"
docker exec erp01 sh -c "sed -i '/# demo priv-config/d' /etc/erpapp/config.conf"
docker exec attacker sh -c 'for h in erp01 fs01 pc01; do ssh-keygen -R $h >/dev/null 2>&1; done'
echo "$(vn) $(vn) demo tu dong: don dau vet (cron.evil, backdoor_admin tren fs01; dong demo priv-config tren erp01)" >> data/results/attack-log.txt
log "Xong. IP 172.19.0.9 tu duoc go chan tren erp01 sau 600 giay."
echo "# Ket thuc $(vn)" >> "$OUT"
