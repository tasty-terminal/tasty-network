#!/usr/bin/env bash
# P2P 예제 두 프로세스 검사(docs/design/testing.md "크레이트 단독", 동작 수준 기준 D1).
# rendezvous 서버 실행 파일(tasty-rendezvous)과 예제 p2p_peer를 빌드하고, 루프백에 서버 하나와
# 예제 두 개(--listen, --dial)를 띄워 펀칭·연결·echo를 확인한 뒤 셋 모두 끝났는지 본다.
# 실행 파일 경로는 cargo build --message-format=json 출력의 executable 값에서 얻는다
# (OS마다 다른 경로를 짐작하지 않는다).
#
# 사용: bash scripts/check-p2p-example-pair.sh [--self-test]
# 종료 코드: 통과 0, 실패 1, 판정 불가(도구 없음·빌드 실패·실행 파일 경로 없음) 2.

set -euo pipefail
# cd가 CDPATH로 폴더를 찾으면 다른 폴더로 갈 수 있고 그 경로를 stdout에 찍는다($(cd … && pwd)의 값은
# 두 줄이 된다). 이 스크립트의 cd는 모두 주어진 경로 그대로 간다.
unset CDPATH

cd "$(dirname "$0")/.."

# 예제 한 번의 상한(초). 예제 --timeout으로 넘긴다.
PEER_TIMEOUT=60
# 예제는 --timeout 뒤 5초 안에 스스로 끝난다(예제의 WATCHDOG_GRACE). 그 뒤에도 남으면 이
# 검사가 실패로 끝낸다. 예제 두 개를 기다리는 상한(초).
PEER_WAIT_LIMIT=$((PEER_TIMEOUT + 15))
# 서버가 시작 줄을 쓸 때까지 기다리는 상한(초)과 서버 정지를 기다리는 상한(초).
SERVER_START_LIMIT=30
SERVER_STOP_LIMIT=15
# 위 두 대기의 확인 간격(초).
POLL=0.2
# 정리가 남은 자식에 TERM을 보낸 뒤 끝나기를 기다리는 상한(초). 넘으면 KILL한다.
CHILD_STOP_LIMIT=10

# 정리: 띄운 자식의 PID는 PIDS에, 만든 임시 폴더는 CLEANUP_PATHS에 곧바로 넣고 EXIT trap(cleanup)이 자식을
# 끝내고 거둔 뒤 폴더를 지운다. INT·TERM·HUP·PIPE trap은 bash가 전경 자식(cargo build·keygen·id)이 끝난 뒤에
# 처리하므로, 그 자식이 폴더에 다 쓴 뒤 128+n으로 끝난다. 자식을 띄우거나 폴더를 만들어 목록에 넣는 동안
# (등록 구간) 온 신호는 기록만 하고 구간을 닫을 때 끝낸다. 진입할 때 이미 무시 중인 신호는 bash가 다시
# 잡지 못한다.
# PIPE는 출력을 받는 쪽이 먼저 사라진 뒤(연결 끊김 등) bash가 자식이 신호로 끝났다는 줄을 쓰다가 받는다.
# 잡지 않으면 bash가 EXIT trap을 돌지 않고 끝난다.
PIDS=()
CLEANUP_PATHS=()
REG_OPEN=0
REG_SIG=0
on_signal() {
    if [ "$REG_OPEN" -eq 1 ]; then
        REG_SIG=$1
        return 0
    fi
    exit $((128 + $1))
}
reg_open() { REG_OPEN=1; }
reg_close() {
    REG_OPEN=0
    if [ "$REG_SIG" -ne 0 ]; then exit $((128 + REG_SIG)); fi
}
# mktemp 인자로 폴더 하나를 만들어 정리 목록에 넣고 MADE에 둔다. 만들지 못하면 1. 명령 치환의 서브셸은 세
# 신호를 무시로 바꾼 뒤 mktemp를 부르므로, 신호가 프로세스 그룹 전체에 와도 mktemp는 만든 경로를 끝까지 낸다.
make_temp() {
    local rc=0
    reg_open
    MADE=$(trap '' INT TERM HUP; mktemp "$@") || rc=$?
    if [ "$rc" -eq 0 ] && [ -n "$MADE" ]; then CLEANUP_PATHS+=("$MADE"); else rc=1; fi
    reg_close
    return "$rc"
}
# 이 셸의 자식 $1이 아직 끝나지 않았다(bash가 끝났다고 보지 않은 job이다). bash는 끝난 자식을 명시적 wait 전에도
# 스스로 거두고, 거둔 자식의 PID는 다른 프로세스가 다시 받을 수 있다. 그래서 신호는 kill -0이 아니라 이 판정을
# 지난 PID에만 보낸다: bash가 거두지 않은 자식은 살아 있든 좀비든 PID를 쥐고 있다.
job_live() {
    local p
    for p in $(jobs -rp); do
        [ "$p" = "$1" ] && return 0
    done
    return 1
}
# wait로 거둔 자식 $1을 PIDS에서 뺀다.
forget_pid() {
    local p
    local -a kept
    kept=()
    for p in ${PIDS[@]+"${PIDS[@]}"}; do
        [ "$p" = "$1" ] || kept+=("$p")
    done
    PIDS=(${kept[@]+"${kept[@]}"})
}
cleanup() {
    local p
    local -a live
    # 출력을 받는 쪽이 사라졌어도 정리 줄을 쓰다 멈추지 않게 PIPE를 무시한다(쓰기 실패는 넘긴다).
    trap '' PIPE
    live=()
    # bash 3.2(macOS)는 set -u에서 빈 배열의 "${PIDS[@]}"를 설정 안 된 변수로 본다.
    for p in ${PIDS[@]+"${PIDS[@]}"}; do
        if job_live "$p"; then live+=("$p"); fi
    done
    if [ ${#live[@]} -gt 0 ]; then
        echo "[p2p-example-pair] 정리: 남은 자식(pid ${live[*]})에 TERM을 보낸다" >&2 || true
        kill "${live[@]}" 2>/dev/null || true
        if ! wait_ended "$CHILD_STOP_LIMIT" "${live[@]}"; then
            for p in "${live[@]}"; do
                if job_live "$p"; then
                    echo "[p2p-example-pair] 정리: 자식(pid $p)이 ${CHILD_STOP_LIMIT}초 안에 끝나지 않아 KILL한다" >&2 || true
                    kill -KILL "$p" 2>/dev/null || true
                fi
            done
        fi
        for p in "${live[@]}"; do
            wait "$p" 2>/dev/null || true
        done
    fi
    PIDS=()
    for p in ${CLEANUP_PATHS[@]+"${CLEANUP_PATHS[@]}"}; do
        rm -rf -- "${p:?}" || true
    done
}

# 인자로 받은 이름 가운데 json을 읽는 실제 python 인터프리터를 고른다. PATH에 있다는 것만 보지
# 않고 실행해 본다. Windows의 실행 별칭 스텁(WindowsApps의 python3.exe)은 PATH에 있어도
# 아무것도 출력하지 않고 끝나므로 고르지 않는다.
pick_python() {
    local c
    for c in "$@"; do
        command -v "$c" >/dev/null 2>&1 || continue
        if [ "$("$c" -c 'import json; print(json.dumps("ok"))' 2>/dev/null | tr -d '\r')" = '"ok"' ]; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

# 이 셸의 자식 $2...가 모두 끝나기를 $1초까지 기다린다. 다 끝나면 0, 상한을 넘으면 1. 끝났는지는
# job_live로 본다(거둔 자식의 PID를 다른 프로세스가 받아도 살아 있다고 보지 않는다).
wait_ended() {
    local limit=$1 p alive deadline
    shift
    deadline=$((SECONDS + limit))
    while :; do
        alive=0
        for p in "$@"; do
            if job_live "$p"; then alive=1; fi
        done
        [ "$alive" -eq 1 ] || return 0
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep "$POLL"
    done
}

# cargo build --message-format=json 출력에서 대상 이름 $1, 종류 $2의 executable 경로를 꺼낸다.
# Windows 경로의 역슬래시는 Git Bash가 받는 슬래시로 바꾼다.
executable() {
    "$PY" -c '
import json, sys
name, kind = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    t = m.get("target") or {}
    if m.get("reason") == "compiler-artifact" and t.get("name") == name and kind in t.get("kind", []) and m.get("executable"):
        print(m["executable"].replace("\\", "/"))
' "$1" "$2"
}

# executable의 출력에서 줄 끝 \r을 지운다(Windows python의 print는 \r\n으로 끝난다).
executable_path() {
    executable "$@" | tr -d '\r'
}

# 자체 시험: 상한을 넘은 대기는 실패하고, 끝난 프로세스의 대기는 끝나며, 출력 없는 python
# 스텁은 고르지 않고, 줄 끝이 \r\n인 python 출력에서도 실행 파일 경로에 \r이 남지 않는다.
self_test() {
    local dir slow quick got n=0 PY
    make_temp -d
    dir=$MADE
    reg_open
    sleep 30 &
    slow=$!
    PIDS+=("$slow")
    reg_close
    if wait_ended 1 "$slow"; then
        if job_live "$slow"; then kill "$slow" 2>/dev/null || true; fi
        echo "[p2p-example-pair] 자체 시험 실패: 끝나지 않는 프로세스를 끝났다고 보았다." >&2
        exit 1
    fi
    if job_live "$slow"; then kill "$slow" 2>/dev/null || true; fi
    wait "$slow" 2>/dev/null || true
    forget_pid "$slow"
    n=$((n + 1))
    reg_open
    true &
    quick=$!
    PIDS+=("$quick")
    reg_close
    wait_ended 10 "$quick" || {
        echo "[p2p-example-pair] 자체 시험 실패: 끝난 프로세스를 기다리다 상한을 넘었다." >&2
        exit 1
    }
    wait "$quick" 2>/dev/null || true
    forget_pid "$quick"
    n=$((n + 1))
    printf '#!/bin/sh\nexit 0\n' > "$dir/python3"
    chmod +x "$dir/python3"
    if PATH="$dir:$PATH" pick_python python3 >/dev/null; then
        echo "[p2p-example-pair] 자체 시험 실패: 아무것도 출력하지 않는 python3 스텁을 골랐다." >&2
        exit 1
    fi
    n=$((n + 1))
    # Windows의 python은 print 줄 끝에 \r\n을 쓴다.
    printf '#!/bin/sh\ncat >/dev/null\nprintf "%%s\\r\\n" "C:/target/debug/tasty-rendezvous.exe"\n' > "$dir/crlf-python"
    chmod +x "$dir/crlf-python"
    PY="$dir/crlf-python"
    got=$(echo '{}' | executable_path tasty-rendezvous bin)
    if [ "$got" != "C:/target/debug/tasty-rendezvous.exe" ]; then
        echo "[p2p-example-pair] 자체 시험 실패: 줄 끝이 CRLF인 출력에서 얻은 경로가 다르다: $(printf '%q' "$got")" >&2
        exit 1
    fi
    n=$((n + 1))
    rm -rf "${dir:?}"
    echo "[p2p-example-pair] 자체 시험 통과 — 사례 ${n}개" >&2
}

trap cleanup EXIT
trap 'on_signal 1' HUP
trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 13' PIPE

if [ "${1:-}" = "--self-test" ]; then
    self_test
    exit 0
fi

PY=$(pick_python python3 python) || {
    echo "[p2p-example-pair] 판정 불가: json을 읽는 python3(또는 python)가 PATH에 없다(실행 별칭 스텁만 있는 경우 포함)." >&2
    exit 2
}

make_temp -d
TMP=$MADE

fail() {
    echo "[p2p-example-pair] 실패: $*" >&2
    local f
    for f in "$TMP"/*.log; do
        [ -f "$f" ] || continue
        echo "--- $(basename "$f")" >&2
        cat "$f" >&2
    done
    exit 1
}

build() {
    local out
    echo "+ cargo build --locked $* --message-format=json" >&2
    out=$(cargo build --locked "$@" --message-format=json) || {
        echo "[p2p-example-pair] 판정 불가: cargo build $*가 실패했다." >&2
        exit 2
    }
    printf '%s\n' "$out"
}

SERVER=$(build -p tasty-net-rendezvous --bin tasty-rendezvous | executable_path tasty-rendezvous bin)
PEER=$(build -p tasty-net-p2p --example p2p_peer | executable_path p2p_peer example)
if [ -z "$SERVER" ] || [ ! -x "$SERVER" ]; then
    echo "[p2p-example-pair] 판정 불가: tasty-rendezvous 실행 파일 경로를 얻지 못했다." >&2
    exit 2
fi
if [ -z "$PEER" ] || [ ! -x "$PEER" ]; then
    echo "[p2p-example-pair] 판정 불가: p2p_peer 실행 파일 경로를 얻지 못했다." >&2
    exit 2
fi

# 서버 키와 설정. 포트는 0으로 두고 서버가 쓰는 시작 줄에서 실제 주소를 읽는다.
"$SERVER" keygen --dir "$TMP/server-key" > "$TMP/keygen.log" 2>&1 || fail "서버 keygen"
SERVER_KEY=$(sed -n 's/^public key: //p' "$TMP/keygen.log" | tr -d '\r')
[ -n "$SERVER_KEY" ] || fail "keygen 출력에 공개 키가 없다"
cat > "$TMP/server.toml" <<'EOF'
key_dir = "server-key"

[listen]
primary = "127.0.0.1:0"
alternate_port = 0
EOF

reg_open
"$SERVER" --config "$TMP/server.toml" > /dev/null 2> "$TMP/server.log" &
SERVER_PID=$!
PIDS+=("$SERVER_PID")
reg_close
ADDR=""
deadline=$((SECONDS + SERVER_START_LIMIT))
while [ -z "$ADDR" ] && [ "$SECONDS" -lt "$deadline" ]; do
    job_live "$SERVER_PID" || fail "서버가 시작하다 끝났다"
    ADDR=$(sed -n 's/.*rendezvous server started.* primary=\([^ ]*\).*/\1/p; s/.* primary=\([^ ]*\).*rendezvous server started.*/\1/p' "$TMP/server.log" | head -n 1 | tr -d '\r')
    [ -n "$ADDR" ] || sleep "$POLL"
done
[ -n "$ADDR" ] || fail "서버 시작 줄이 ${SERVER_START_LIMIT}초 안에 나오지 않았다"
echo "[p2p-example-pair] 서버 $ADDR" >&2

LISTENER_ID=$("$PEER" id --key-dir "$TMP/listener" | tr -d '\r') || fail "listener 키"
DIALER_ID=$("$PEER" id --key-dir "$TMP/dialer" | tr -d '\r') || fail "dialer 키"
COMMON=(--server "$ADDR" --server-key "$SERVER_KEY" --timeout "$PEER_TIMEOUT")

reg_open
"$PEER" --listen --key-dir "$TMP/listener" --peer "$DIALER_ID" "${COMMON[@]}" \
    > "$TMP/listener.out" 2> "$TMP/listener.log" &
LISTENER_PID=$!
PIDS+=("$LISTENER_PID")
reg_close
reg_open
"$PEER" --dial "$LISTENER_ID" --key-dir "$TMP/dialer" "${COMMON[@]}" \
    > "$TMP/dialer.out" 2> "$TMP/dialer.log" &
DIALER_PID=$!
PIDS+=("$DIALER_PID")
reg_close

wait_ended "$PEER_WAIT_LIMIT" "$DIALER_PID" "$LISTENER_PID" \
    || fail "예제가 ${PEER_WAIT_LIMIT}초 안에 끝나지 않았다"
dial_rc=0
wait "$DIALER_PID" || dial_rc=$?
forget_pid "$DIALER_PID"
listen_rc=0
wait "$LISTENER_PID" || listen_rc=$?
forget_pid "$LISTENER_PID"
cat "$TMP/dialer.out" "$TMP/listener.out" >&2
[ "$dial_rc" -eq 0 ] || fail "dialer 종료 코드 $dial_rc"
[ "$listen_rc" -eq 0 ] || fail "listener 종료 코드 $listen_rc"
grep -q '^echo ok ' "$TMP/dialer.out" || fail "dialer가 echo를 확인하지 못했다"
grep -q '^echoed ' "$TMP/listener.out" || fail "listener가 echo하지 못했다"

# 서버는 Ctrl-C(SIGINT)로 멈춘다. Windows의 Git Bash는 네이티브 프로세스에 SIGINT를 전하지
# 못하므로 그곳에서는 종료만 확인한다. 서버가 예제를 기다리는 사이 먼저 끝나 bash가 거뒀으면 그 PID에 신호를
# 보내지 않고 아래 wait로 종료 코드를 받는다.
if job_live "$SERVER_PID"; then
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*) kill "$SERVER_PID" 2>/dev/null || true ;;
        *) kill -INT "$SERVER_PID" 2>/dev/null || true ;;
    esac
else
    echo "[p2p-example-pair] 서버가 먼저 끝났다. 신호를 보내지 않고 종료 코드를 받는다." >&2
fi
deadline=$((SECONDS + SERVER_STOP_LIMIT))
while job_live "$SERVER_PID" && [ "$SECONDS" -lt "$deadline" ]; do
    sleep "$POLL"
done
job_live "$SERVER_PID" && fail "서버가 ${SERVER_STOP_LIMIT}초 안에 멈추지 않았다"
server_rc=0
wait "$SERVER_PID" || server_rc=$?
forget_pid "$SERVER_PID"
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) ;;
    *) [ "$server_rc" -eq 0 ] || fail "서버 종료 코드 $server_rc" ;;
esac
PIDS=()
echo "[p2p-example-pair] 통과: 서버 하나와 예제 두 개가 펀칭·연결·echo 뒤 모두 끝났다." >&2
