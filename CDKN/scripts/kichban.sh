#!/bin/bash
# Chạy 3 kịch bản thực nghiệm (chạy từ thư mục demomap).
#   bash scripts/kichban.sh        chạy cả 3
#   bash scripts/kichban.sh 2      chỉ kịch bản 2
#   bash scripts/kichban.sh 1 3    kịch bản 1 và 3
ONLINE=${ONLINE-"--online-ct --online-dns --online-ports --online-docs"}
ONLINE_CHUNG=${ONLINE_CHUNG-"--online-ct --online-dns"}   # map chung: bỏ tài liệu cho đỡ nặng
VIEWER=${VIEWER-firefox}
CONGTY="pinterest shopify spotify"
BANG=ketqua/tong_hop.csv

[ -x ./easm ] && [ -x ./tien_ich ] || { echo "Chưa build đủ, hãy chạy: make"; exit 1; }
mkdir -p ketqua
[ -f $BANG ] || echo "thoi_diem,muc_tieu,giay,node,canh,subdomain,ip,tai_lieu,tu_MEDIUM_tro_len,co_WARN" > $BANG

# chay <tên> <file đầu vào> [cờ online...]
chay() {
  local name=$1 input=$2; shift 2
  [ -f "$input" ] || { echo "Thiếu file $input, bỏ qua"; return; }
  # kichban_T1 giữ snapshot của kichban_ruiro để so sánh thay đổi
  [ "$name" = kichban_T1 ] || rm -f snapshot_curr.json snapshot_prev.json
  echo; echo "===== $name ($input) ====="
  local start=$(date +%s) log=ketqua/log.txt
  ./easm --input "$input" "$@" 2>&1 | tee $log
  [ "${PIPESTATUS[0]}" = 0 ] || { echo "Chạy lỗi: $name"; return; }
  local secs=$(( $(date +%s) - start )) out=ketqua/$name
  # giữ lại kết quả lần trước, phòng khi lần này nguồn online bị lỗi
  [ -d $out ] && { rm -rf ${out}_truoc; mv $out ${out}_truoc; }
  mkdir -p $out
  cp easm_report.html easm_knowledge_graph.json easm_knowledge_graph.cypher snapshot_curr.json snapshot_diff.json $log $out/
  ./tien_ich dong "$(date '+%d/%m %H:%M')" "$name" "$secs" >> $BANG
  if [ -n "$VIEWER" ] && command -v "$VIEWER" >/dev/null 2>&1; then
    "$VIEWER" "$out/easm_report.html" >/dev/null 2>&1 &
  fi
  if [ -t 0 ] && [ -z "${NO_PAUSE:-}" ]; then
    read -r -p "Xem xong map $name ($out) thì nhấn Enter để chạy tiếp... "
  fi
}

kichban1() {
  echo; echo "########## KỊCH BẢN 1: DỮ LIỆU MẪU ##########"
  chay sample        data/sample_osint_passive.json
  chay kichban_ruiro data/kichban_ruiro.json
  chay kichban_T1    data/kichban_T1.json        # bảng Snapshot Diff so với kichban_ruiro
}

kichban2() {
  echo; echo "########## KỊCH BẢN 2: ACUNETIX ##########"
  chay vulnweb data/target_vulnweb.json $ONLINE
}

kichban3() {
  echo; echo "########## KỊCH BẢN 3: DỮ LIỆU THỰC TẾ ##########"
  for c in $CONGTY; do chay $c data/target_$c.json $ONLINE; done
  local files=()
  for c in $CONGTY; do files+=("data/target_$c.json"); done
  ./tien_ich gop data/target_chung.json "${files[@]}" || return
  chay chung_3_cong_ty data/target_chung.json $ONLINE_CHUNG
}

for k in ${@:-1 2 3}; do
  case $k in
    1|2|3) kichban$k ;;
    *) echo "Không có kịch bản $k (chọn 1, 2 hoặc 3)" ;;
  esac
done
echo; echo "Bảng số liệu: $BANG"
