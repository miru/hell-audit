#!/usr/bin/env bash
# ModSecurity の設定のひな形 (role hell_defense_modsecurity) を一時フォルダに書き出し、ふつうの利用者の nginx を
# 127.0.0.1 に立てて、要求の制限 (limits.conf) と応答の溜め込みを確かめる。サーバーの nginx と /etc は変えない。
#   tools/test-modsecurity.sh <CRS のアーカイブ>
# 要るもの: nginx、libnginx-mod-http-modsecurity (Debian 系)、ansible-core、python3
set -euo pipefail
crs="$(realpath "$1")"
role="$(cd "$(dirname "$0")/../ansible/roles" && pwd)"
work="$(mktemp -d)"
trap '[[ -s "$work/nginx.pid" ]] && kill "$(cat "$work/nginx.pid")"; rm -rf "$work"' EXIT

mkdir "$work/crs" "$work/html"
tar xzf "$crs" -C "$work/crs" --strip-components=1
echo ok >"$work/html/index.html"
truncate -s 64M "$work/html/big.bin"

render() { # $1: 変数 (JSON)
  cat >"$work/render.yml" <<EOF2
- hosts: localhost
  connection: local
  gather_facts: false
  vars_files:
    - $role/hell_defense_base/vars/Debian.yml
    - $role/hell_defense_modsecurity/defaults/main.yml
    - $role/hell_defense_modsecurity/vars/main.yml
  tasks:
    - ansible.builtin.template: {src: "$role/hell_defense_modsecurity/templates/{{ item }}.j2", dest: "$work/{{ item }}"}
      loop: [main.conf, crs-setup.conf, before.conf, limits.conf, emergency.conf, critical.conf]
EOF2
  python3 - "$work" "$1" >"$work/vars.json" <<'EOF2'
import glob, json, sys
work, extra = sys.argv[1:]
rules = sorted(glob.glob(work + "/crs/rules/REQUEST-*.conf"))
print(json.dumps({"helldef_modsecurity_crs_request": rules, "helldef_modsecurity_crs_response": [], **json.loads(extra)}))
EOF2
  ansible-playbook -i localhost, "$work/render.yml" -e "@$work/vars.json" >"$work/render.log" 2>&1 ||
    { cat "$work/render.log" >&2; exit 1; }
  sed -i "s#/etc/hell-defense/modsecurity/#$work/#; s#/var/log/modsecurity/#$work/#" "$work/main.conf"
}
cat >"$work/nginx.conf" <<EOF2
load_module modules/ngx_http_modsecurity_module.so;
worker_processes 1;
pid $work/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path $work/b; proxy_temp_path $work/p; fastcgi_temp_path $work/f; uwsgi_temp_path $work/u; scgi_temp_path $work/s;
  modsecurity on;
  modsecurity_rules_file $work/main.conf;
  server { listen 127.0.0.1:18081; root $work/html; }
}
EOF2
cat >"$work/check.py" <<'EOF2'
import http.client, sys
work, want_file = sys.argv[1:]
MULTI = ("multipart/form-data; boundary=X", b'--X\r\nContent-Disposition: form-data; name="a"\r\n\r\nok\r\n--X--\r\n')
JSON = ("application/json", b'{"a": 1}')
FORM = ("application/x-www-form-urlencoded", b"a=1")
CASES = {
    "form": ("/", FORM, 0), "multipart": ("/", MULTI, 0), "MULTIPART": ("/", (MULTI[0].replace("multipart", "MultiPart"), MULTI[1]), 0),
    "json": ("/", JSON, 0), "ld+json": ("/", ("application/ld+json", JSON[1]), 0), "JSON": ("/", ("Application/JSON", JSON[1]), 0),
    "json /app/": ("/app/x", JSON, 0), "json /app/../": ("/app/../x", JSON, 0), "json /watch/": ("/watch/x", JSON, 0),
    "multipart /watch/": ("/watch/x", MULTI, 0), "multipart /off/": ("/off/x", MULTI, 0), "json /off/": ("/off/x", JSON, 0),
    "attack /off/": ("/off/?a=<script>alert(1)</script>".replace("<", "%3C").replace(">", "%3E"), None, 0),
    "attack": ("/?a=%3Cscript%3Ealert(1)%3C/script%3E", None, 0),
    "attack /watch/": ("/watch/?a=%3Cscript%3Ealert(1)%3C/script%3E", None, 0),
    "attack json /app/": ("/app/x?a=%3Cscript%3Ealert(1)%3C/script%3E", JSON, 0),
    "cookies 6 /off/": ("/off/x", None, 6),
    "attack json /watch/ok/": ("/watch/ok/?a=%3Cscript%3Ealert(1)%3C/script%3E", JSON, 0),
    "cookies 5": ("/", None, 5), "cookies 6": ("/", None, 6), "cookies 6 /watch/": ("/watch/x", None, 6),
}
bad = 0
for line in open(want_file):
    name, _, want = line.strip().rpartition(" ")
    path, body, cookies = CASES[name]
    c = http.client.HTTPConnection("127.0.0.1", 18081, timeout=20)
    h = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
    if body: h["Content-Type"] = body[0]
    if cookies: h["Cookie"] = "; ".join(f"c{i}=1" for i in range(cookies))
    try:
        c.request("POST" if body else "GET", path, body[1] if body else None, h)
        got = str(c.getresponse().status)
    except (http.client.RemoteDisconnected, ConnectionResetError):
        got = "cut"
    # WAF を通った要求は、静的なファイルだけのサーバーなので、/ への POST は 405、無いパスは 404
    ok = got == want
    bad += not ok
    print(f"{'ok ' if ok else 'NG '} {name}: {got}" + ("" if ok else f" (期待: {want})"))
sys.exit(bad > 0)
EOF2
run() { # $1: 名前、$2: 変数、標準入力: 「要求の名前 期待する応答」
  cat >"$work/want"
  render "$2"
  echo "== $1"
  nginx -c "$work/nginx.conf" -e "$work/error.log"
  sleep 1
  python3 "$work/check.py" "$work" "$work/want"
  # 応答は、検査しないなら溜めない (64 MB の応答で、メモリーの最大が 32 MB より増えない)
  local pid before after
  pid="$(pgrep -P "$(cat "$work/nginx.pid")")"
  before="$(awk '/VmHWM/ {print $2}' "/proc/$pid/status")"
  python3 -c 'import urllib.request as u; assert len(u.urlopen("http://127.0.0.1:18081/big.bin").read()) == 64 << 20'
  after="$(awk '/VmHWM/ {print $2}' "/proc/$pid/status")"
  ((after - before < 32768)) || { echo "NG  応答を溜めている: $(((after - before) / 1024)) MB" >&2; exit 1; }
  echo "ok  応答を溜めない ($(((after - before) / 1024)) MB)"
  kill "$(cat "$work/nginx.pid")"
  while [[ -e "$work/nginx.pid" ]]; do sleep 0.1; done
}

# 除外: /watch/ は見るだけ (遮断のサーバーで一部だけ検知にする形)、/off/ は検査しない
skip='"helldef_modsecurity_exclusions": ["SecRule REQUEST_FILENAME \"@beginsWith /watch/\" \"id:1000110,phase:1,pass,t:none,nolog,ctl:ruleEngine=DetectionOnly\"", "SecRule REQUEST_FILENAME \"@beginsWith /off/\" \"id:1000111,phase:1,pass,t:none,nolog,ctl:ruleEngine=Off\""]'
run "既定 (制限なし)" "{\"helldef_modsecurity_engine\": \"On\", $skip}" <<'EOF2'
form 405
multipart 405
json 405
ld+json 405
cookies 6 200
attack 406
attack /watch/ 404
attack /off/ 404
EOF2
run "制限あり" "{\"helldef_modsecurity_engine\": \"On\", $skip, \"helldef_modsecurity_max_cookies\": 5, \"helldef_modsecurity_deny_multipart\": true, \"helldef_modsecurity_deny_json\": true, \"helldef_modsecurity_json_paths\": [\"/app/\", \"/watch/ok/\"]}" <<'EOF2'
form 405
multipart 415
MULTIPART 415
json 415
ld+json 415
JSON 415
json /app/ 404
json /app/../ 415
json /watch/ 415
multipart /watch/ 415
multipart /off/ 404
json /off/ 404
attack 406
attack /watch/ 404
attack /off/ 404
attack json /app/ 406
attack json /watch/ok/ 404
cookies 5 200
cookies 6 400
cookies 6 /watch/ 400
cookies 6 /off/ 404
EOF2
echo "ModSecurity の制限の確かめ: 合格"
