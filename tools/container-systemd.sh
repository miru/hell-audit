# 読み込んで使う。systemd を動かしたコンテナを始め、起きるまで待つ。
#   start_systemd <docker run に足す引数...> <イメージ> <入れるもの...>   コンテナの id を出す
start_systemd() {
  local args=() id state
  while [[ "$1" == -* ]]; do args+=("$1" "$2"); shift 2; done
  local image="$1"
  shift
  id="$(docker run -d --privileged "${args[@]}" "$image" sh -ec '
    if command -v apt-get >/dev/null; then
      apt-get update
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv "$@"
      exec /sbin/init
    fi
    dnf -y install epel-release
    dnf -y install systemd "$@"
    exec /sbin/init
  ' sh "$@")"
  # コンテナでは動かない unit があるので degraded でよい
  for _ in $(seq 120); do
    state="$(docker exec "$id" systemctl is-system-running 2>/dev/null || true)"
    if [[ "$state" == running || "$state" == degraded ]]; then
      echo "$id"
      return
    fi
    [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]] || break
    sleep 3
  done
  docker logs "$id" 2>&1 | tail -n 40 >&2
  docker rm -f "$id" >/dev/null
  return 1
}
