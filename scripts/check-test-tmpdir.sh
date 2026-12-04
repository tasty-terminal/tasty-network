#!/usr/bin/env bash
# 시험 임시 폴더 검사(docs/design/testing.md "공통 규칙"). 명령(cargo 시험) 하나를 실행마다 새로 만든 짧은
# 전용 폴더를 TMPDIR로 준 환경에서 돌리고, 명령이 끝난 뒤 그 폴더에 남은 항목이 있으면 이름을 찍고 실패한다.
# Windows(Git Bash)에서는 같은 폴더를 Windows 경로로 바꿔 TMP·TEMP에도 준다. 환경은 그 명령에만 준다.
# 전용 폴더는 판정 뒤 지우고, 지우지 못하면 실패다. 중단(INT·TERM·HUP, 출력이 끊긴 뒤의 PIPE)되면 명령이
# 끝난 뒤 지우고 끝난다.
#
# 사용: bash scripts/check-test-tmpdir.sh <명령…>      전용 폴더에서 명령을 돌리고 남은 항목을 본다
#       bash scripts/check-test-tmpdir.sh --self-test  판정·실행 경로를 가짜 명령으로 시험한다
#
# 종료 코드(앞의 것이 먼저): 명령이 실패했으면 그 코드(남은 항목·판정 불가·지우기 실패는 따로 찍는다).
# 명령이 통과했으면 남은 항목이 있거나 전용 폴더를 지우지 못했을 때 1, 판정 불가(폴더가 없거나 폴더가
# 아니거나 읽지 못함) 2, 그 밖에는 0.
#
# 환경 변수:
#   CHECK_TEST_TMPDIR_BASE   전용 폴더를 만들 자리. 기본 /tmp. 자체 시험이 자기 폴더로 바꾼다
#   CHECK_TEST_TMPDIR_PROBE  1이면 자체 시험이 rustc로 작은 probe를 컴파일해, Rust 표준 라이브러리의
#                            std::env::temp_dir()가 전용 폴더를 가리키고 거기 남긴 파일을 이 검사가
#                            찾는지 본다(빌드라서 켤 때만 돈다. scripts/check.sh의 cargo 시험 단계가 켠다)
#
# 짧은 폴더를 쓰는 이유: 시험이 임시 폴더 안에 Unix 소켓을 만들고 소켓 경로에는 길이 한도가 있다.
# 만든 경로를 더 긴 경로로 바꾸지(canonicalize 등) 않는다.
# 한계: TMPDIR을 무시하고 /tmp를 직접 쓰는 코드, 명령이 끝난 뒤 시험의 자식이 쓰는 파일, SIGKILL로 끝난
# 실행, Windows SYSTEM 계정(TMP·TEMP 규칙이 적용되지 않는다)은 보지 못한다.

set -euo pipefail
unset CDPATH

TAG="[test-tmpdir]"
SELF="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
BASE="${CHECK_TEST_TMPDIR_BASE:-/tmp}"

# 정리: 만든 경로는 곧바로 CLEANUP_PATHS에 넣고 EXIT trap이 지운다. 지우기 전에 그 아래 폴더의 권한만
# 되돌린다(자체 시험이나 시험이 읽기·쓰기 금지로 남긴 폴더도 지운다). 폴더마다 안으로 들어가기 전에 바꾸므로
# 권한 000 폴더 아래도 지운다. 일반 파일은 바꾸지 않는다(하드 링크면 바깥 원본과 권한을 함께 쓴다).
# INT·TERM·HUP·PIPE trap은 bash가 전경 자식(명령)이 끝난 뒤에 처리하므로 명령이 전용 폴더에 다 쓴 뒤
# 128+n으로 끝난다. 경로를 만들어 목록에 넣는 동안(등록 구간) 온 신호는 기록만 하고 구간을 닫을 때
# 끝낸다. 진입할 때 이미 무시 중인 신호는 bash가 다시 잡지 못하므로 그 신호로는 끝나지 않는다(정상·실패
# 종료 경로에서 지운다).
# PIPE는 출력을 받는 쪽이 먼저 사라진 뒤(연결 끊김 등) bash가 자식이 신호로 끝났다는 줄을 쓰다가 받는다.
# 잡지 않으면 bash가 EXIT trap을 돌지 않고 끝난다.
CLEANUP_PATHS=()
BG_PID=""
REG_OPEN=0
REG_SIG=0
cleanup() {
    local p
    # 자체 시험이 띄운 백그라운드 실행은 짧게 끝난다. 그 실행의 정리가 끝나기를 기다린 뒤 지운다.
    if [[ -n "$BG_PID" ]]; then wait "$BG_PID" 2>/dev/null || :; fi
    for p in ${CLEANUP_PATHS[@]+"${CLEANUP_PATHS[@]}"}; do
        if [[ -d "${p:?}" && ! -L "$p" ]]; then
            find "$p" -type d -exec chmod u+rwx -- {} \; 2>/dev/null || :
        fi
        rm -rf -- "${p:?}" || :
    done
}
on_signal() {
    if [[ $REG_OPEN -eq 1 ]]; then
        REG_SIG=$1
        return 0
    fi
    exit $((128 + $1))
}
reg_close() {
    REG_OPEN=0
    if [[ $REG_SIG -ne 0 ]]; then exit $((128 + REG_SIG)); fi
}
# mktemp 인자로 경로 하나를 만들어 정리 목록에 넣고 MADE에 둔다. 만들지 못하면 1.
# 명령 치환의 서브셸은 세 신호를 무시로 바꾼 뒤 mktemp를 부른다. 그래서 신호가 프로세스 그룹 전체에 와도
# mktemp는 만든 경로를 끝까지 내고, 부모는 그 경로를 목록에 넣은 뒤 기록된 신호로 끝난다.
make_temp() {
    local rc=0
    REG_OPEN=1
    MADE=$(trap '' INT TERM HUP; mktemp "$@") || rc=$?
    if [[ $rc -eq 0 && -n "$MADE" ]]; then CLEANUP_PATHS+=("$MADE"); else rc=1; fi
    reg_close
    return "$rc"
}
trap cleanup EXIT
trap 'on_signal 1' HUP
trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 13' PIPE

# 판정: 폴더 $1의 맨 위 항목(숨은 이름 포함)을 본다. 비었으면 0, 항목이 있으면 그 이름을 stderr에 찍고 1,
# 폴더가 없거나 폴더가 아니거나(일반 파일·심볼릭 링크) 읽지 못하면 2. 맨 위만 보면 충분하다(아래에
# 무엇이 남았으면 맨 위 항목이 있다). 비었는지는 ls -A 출력이 0바이트인지로 본다. 명령 치환이 끝 개행을
# 자르지 않게 표지 글자 하나를 붙여 받으므로 이름이 개행뿐인 항목도 빈 폴더와 구분된다.
leftover() {
    local d=$1 out rc=0
    if [[ ! -d "$d" || -L "$d" ]]; then
        echo "${TAG} 판정 불가: ${d}가 폴더가 아니다(없음·심볼릭 링크·다른 종류)" >&2
        return 2
    fi
    out=$(ls -A -- "$d" && printf x) || rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "${TAG} 판정 불가: ${d}를 읽지 못했다(ls 종료 코드 ${rc})" >&2
        return 2
    fi
    out=${out%x}
    [[ -n "$out" ]] || return 0
    echo "${TAG} 남은 항목(${d}):" >&2
    printf '%s' "$out" >&2
    return 1
}

# 명령 $@를 전용 폴더에서 돌리고 위 종료 코드 규칙대로 끝난다.
run_in_dir() {
    local dir rc=0 v=0 rm_failed=0 w
    local -a envs
    if ! make_temp -d "$BASE/tn-test.XXXXXX"; then
        echo "${TAG} 판정 불가: ${BASE} 아래에 전용 폴더를 만들지 못했다" >&2
        return 2
    fi
    dir=$MADE
    envs=("TMPDIR=$dir")
    case "$(uname -s)" in
        MINGW* | MSYS* | CYGWIN*)
            w=$(cygpath -w "$dir")
            envs+=("TMP=$w" "TEMP=$w")
            ;;
    esac
    echo "${TAG} 전용 임시 폴더 ${dir}에서 돌린다: $*" >&2
    env "${envs[@]}" "$@" || rc=$?
    leftover "$dir" || v=$?
    rm -rf -- "${dir:?}" || rm_failed=1
    if [[ -e "$dir" || -L "$dir" ]]; then rm_failed=1; fi
    [[ $rm_failed -eq 0 ]] || echo "${TAG} 실패: 전용 폴더 ${dir}를 지우지 못했다" >&2
    if [[ $rc -ne 0 ]]; then
        echo "${TAG} 명령이 종료 코드 ${rc}로 실패했다(위 판정 줄을 함께 본다. 종료 코드는 명령의 것이다)" >&2
        return "$rc"
    fi
    if [[ $v -eq 1 ]]; then
        echo "${TAG} 실패: 명령이 임시 폴더에 항목을 남겼다(위 이름). 시험이 만든 임시 항목은 시험 안에서 지운다" >&2
        return 1
    fi
    [[ $rm_failed -eq 0 ]] || return 1
    [[ $v -eq 0 ]] || return 2
    echo "${TAG} 통과: 명령 뒤 전용 폴더에 남은 항목 없음" >&2
}

# 자체 시험의 Rust probe. 첫 인자는 기준 폴더(전용 폴더를 만드는 자리)다. temp_dir()의 부모가 그 폴더이고
# 이름이 tn-test.로 시작할 때만 그 아래에 tn-probe-leak 파일을 만든다. 아니면 아무것도 쓰지 않고 3으로
# 끝난다(경로 전달이 어긋나도 다른 임시 폴더에 고정 이름 파일을 남기지 않는다).
PROBE_RS='use std::{env, fs, process::exit};
fn main() {
    let want = env::args().nth(1).expect("base");
    let t = env::temp_dir();
    let named = t.file_name().and_then(|n| n.to_str()).map_or(false, |n| n.starts_with("tn-test."));
    let parent = t.parent().map(fs::canonicalize);
    let base = fs::canonicalize(&want);
    match (&parent, &base) {
        (Some(Ok(p)), Ok(b)) if named && p == b => {
            if let Err(e) = fs::write(t.join("tn-probe-leak"), b"probe") {
                eprintln!("probe: write failed: {e}");
                exit(4);
            }
        }
        _ => {
            eprintln!("probe: temp_dir {t:?} (parent {parent:?}) is not under the base {base:?}");
            exit(3);
        }
    }
}'

self_test() {
    local tmp n=0 skipped=0 failed=0 got out name want
    if ! make_temp -d "${TMPDIR:-/tmp}/test-tmpdir-test.XXXXXX"; then
        echo "${TAG} 자체 시험 판정 불가: 임시 폴더를 만들지 못했다" >&2
        return 2
    fi
    tmp=$MADE
    local is_windows=0 is_root=0
    case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) is_windows=1 ;; esac
    [[ "$(id -u 2>/dev/null || echo 1)" == 0 ]] && is_root=1
    pass() { n=$((n + 1)); echo "${TAG} 자체 시험 통과: $1" >&2; }
    fail() { n=$((n + 1)); failed=1; echo "${TAG} 자체 시험 실패: $1 ($2)" >&2; }
    skip() { skipped=$((skipped + 1)); echo "${TAG} 자체 시험 건너뜀: $1 ($2)" >&2; }

    # 판정 함수 사례: 준비한 자리를 leftover로 본다.
    # 이름|기대 종료 코드|준비(empty·file·hidden·subdir·brokenlink·missing·unreadable·plainfile·dirlink·newline)
    local cases=(
        "빈 폴더|0|empty"
        "파일 하나|1|file"
        "숨은 이름(.tmpXXXXXX)|1|hidden"
        "하위 폴더|1|subdir"
        "깨진 심볼릭 링크|1|brokenlink"
        "폴더가 없다|2|missing"
        "읽을 수 없는 폴더|2|unreadable"
        "폴더 자리가 일반 파일이다|2|plainfile"
        "폴더 자리가 폴더를 가리키는 심볼릭 링크다|2|dirlink"
        "이름이 개행 하나뿐인 항목|1|newline"
    )
    local c setup d i=0
    for c in "${cases[@]}"; do
        IFS='|' read -r name want setup <<<"$c"
        i=$((i + 1))
        d="$tmp/v$i"
        case "$setup" in
            missing) ;;
            plainfile) : >"$d" ;;
            dirlink)
                mkdir "$d.real"
                if ! ln -s "$d.real" "$d" 2>/dev/null || [[ ! -L "$d" ]]; then
                    skip "$name" "심볼릭 링크를 만들지 못한다"
                    continue
                fi
                ;;
            *) mkdir "$d" ;;
        esac
        case "$setup" in
            file) : >"$d/leak" ;;
            hidden) : >"$d/.tmpAbC123" ;;
            subdir) mkdir "$d/sub" ;;
            brokenlink)
                if ! ln -s "$d/none" "$d/link" 2>/dev/null || [[ ! -L "$d/link" ]]; then
                    skip "$name" "심볼릭 링크를 만들지 못한다"
                    continue
                fi
                ;;
            newline)
                if ! : >"$d/"$'\n' 2>/dev/null; then
                    skip "$name" "개행 이름을 만들지 못한다"
                    continue
                fi
                ;;
            unreadable)
                chmod 000 "$d"
                if ls -A -- "$d" >/dev/null 2>&1; then
                    chmod 700 "$d"
                    skip "$name" "읽기 금지가 듣지 않는다(root 또는 Windows)"
                    continue
                fi
                ;;
        esac
        got=0
        out=$(leftover "$d" 2>&1) || got=$?
        [[ "$setup" == unreadable ]] && chmod 700 "$d"
        if [[ "$got" != "$want" ]]; then
            fail "$name" "기대 ${want}, 결과 ${got}"
        elif [[ "$setup" == file && "$out" != *leak* ]]; then
            fail "$name" "남은 이름 leak을 찍지 않았다"
        else
            pass "$name"
        fi
    done

    # 실행 경로 사례: 기준 폴더를 자체 시험의 빈 폴더로 두고 이 스크립트를 따로 돌린다. 명령은 bash -c 한
    # 줄이고 $TMPDIR(전용 폴더)에 쓴다. 매 실행 뒤 기준 폴더가 비어야 한다(검사 자신이 남기지 않는다).
    # 명령은 모두 guard로 시작한다. ${TMPDIR}이 기준 폴더 바로 아래의 전용 폴더가 아니면(도우미가 넘기지 못해
    # 바깥 임시 폴더를 받았으면) 쓰거나 지우거나 권한을 바꾸지 않고 99로 끝나 사례가 실패한다.
    local base="$tmp/base" qbase guard
    mkdir "$base"
    printf -v qbase '%q' "$base"
    guard="case \"\${TMPDIR:-}\" in ${qbase}/tn-test.*/*) exit 99 ;; ${qbase}/tn-test.?*) ;; *) exit 99 ;; esac; "
    # 이름|기대 종료 코드|명령|출력에 있어야 할 글(없으면 빈칸)|출력에 없어야 할 글
    local runs=(
        "명령 통과·남은 항목 없음|0|touch \"\$TMPDIR/x\"; rm -f \"\$TMPDIR/x\"||"
        "명령 통과·파일 하나 남김|1|: >\"\$TMPDIR/left-one\"|left-one|"
        "명령 실패(101)·남은 항목 있음|101|: >\"\$TMPDIR/left-two\"; exit 101|left-two|"
        "명령 실패(101)·남은 항목 없음|101|exit 101||남은 항목("
        "명령이 전용 폴더를 지운다|2|rm -rf \"\${TMPDIR:?}\"|판정 불가|"
        "명령이 전용 폴더를 같은 이름의 일반 파일로 바꾼다|2|rm -rf \"\${TMPDIR:?}\"; echo x >\"\$TMPDIR\"|판정 불가|남은 항목("
        "명령이 전용 폴더 자리를 심볼릭 링크로 바꾼다|2|rm -rf \"\${TMPDIR:?}\"; ln -s / \"\$TMPDIR\"|판정 불가|"
    )
    local r cmd has hasnt
    for r in "${runs[@]}"; do
        IFS='|' read -r name want cmd has hasnt <<<"$r"
        if [[ "$name" == *"심볼릭 링크"* && $is_windows -eq 1 ]]; then
            skip "$name" "Windows에서는 ln -s가 링크를 만들지 못한다"
            continue
        fi
        got=0
        out=$(CHECK_TEST_TMPDIR_BASE="$base" bash "$SELF" bash -c "$guard$cmd" 2>&1) || got=$?
        if [[ "$got" != "$want" ]]; then
            fail "$name" "기대 ${want}, 결과 ${got}: $(tail -n 3 <<<"$out" | tr '\n' ' ')"
        elif [[ -n "$has" && "$out" != *"$has"* ]]; then
            fail "$name" "출력에 '${has}'가 없다"
        elif [[ -n "$hasnt" && "$out" == *"$hasnt"* ]]; then
            fail "$name" "출력에 '${hasnt}'가 있다"
        elif [[ -n "$(ls -A -- "$base")" ]]; then
            fail "$name" "기준 폴더에 남았다: $(ls -A -- "$base" | tr '\n' ' ')"
        else
            pass "$name"
        fi
        rm -rf -- "${base:?}"/* "${base:?}"/.[!.]* 2>/dev/null || :
    done

    # 지우기 실패: 쓰기 금지 하위 폴더 안의 파일(남은 항목도 있다), 또는 쓰기 금지가 된 기준 폴더 안의 빈 전용
    # 폴더(남은 항목 없이 지우기만 실패한다)는 지우지 못한다. 명령 통과면 1, 실패면 그 코드이고 모두 지우기
    # 실패를 찍는다. 사례 뒤 권한을 풀고 지운다.
    local rmc how r
    for rmc in "0|1|sub" "101|101|sub" "0|1|base"; do
        IFS='|' read -r cmd want how <<<"$rmc"
        if [[ "$how" == sub ]]; then
            name="전용 폴더 지우기 실패(남은 항목 있음)·명령 종료 코드 $cmd"
            r="mkdir \"\$TMPDIR/ro\" && : >\"\$TMPDIR/ro/f\" && chmod 555 \"\$TMPDIR/ro\"; exit $cmd"
        else
            name="빈 전용 폴더 지우기 실패·명령 종료 코드 $cmd"
            r="chmod 555 \"\$(dirname \"\$TMPDIR\")\"; exit $cmd"
        fi
        if [[ $is_root -eq 1 || $is_windows -eq 1 ]]; then
            skip "$name" "쓰기 금지가 듣지 않는다(root 또는 Windows)"
            continue
        fi
        got=0
        out=$(CHECK_TEST_TMPDIR_BASE="$base" bash "$SELF" bash -c "$guard$r" 2>&1) || got=$?
        chmod -R u+w "$base" 2>/dev/null || :
        if [[ "$got" != "$want" ]]; then
            fail "$name" "기대 ${want}, 결과 ${got}"
        elif [[ "$out" != *"지우지 못했다"* ]]; then
            fail "$name" "지우기 실패를 찍지 않았다"
        elif [[ "$how" == base && "$out" == *"남은 항목("* ]]; then
            fail "$name" "빈 폴더인데 남은 항목을 찍었다"
        else
            pass "$name"
        fi
        rm -rf -- "${base:?}"/* 2>/dev/null || :
    done

    # 명령이 도는 동안 이 스크립트 하나에만 TERM: 명령이 끝난 뒤 전용 폴더를 지우고 143으로 끝난다.
    # root가 아니면 명령이 권한 000 폴더(안에 파일)와, 바깥의 읽기 전용 파일을 가리키는 하드 링크도 남긴다.
    # 정리는 그 폴더를 지우고 바깥 원본의 권한은 바꾸지 않아야 한다.
    name="명령이 도는 동안 TERM을 받으면 명령이 끝난 뒤 지우고 143으로 끝난다"
    if [[ $is_windows -eq 1 ]]; then
        skip "$name" "Git Bash는 네이티브 프로세스에 신호를 그대로 전하지 못한다"
    else
        local started="$tmp/started" finished="$tmp/finished" orig="$tmp/ro-orig" k=0 ro=""
        if [[ $is_root -eq 0 ]]; then
            : >"$orig"
            chmod 444 "$orig"
            ro="ln \"$orig\" \"\$TMPDIR/hardlink\" && mkdir \"\$TMPDIR/d000\" && : >\"\$TMPDIR/d000/f\" && chmod 000 \"\$TMPDIR/d000\" || exit 98; "
            name="$name(권한 000 폴더를 지우고 하드 링크의 원본 권한은 그대로)"
        fi
        CHECK_TEST_TMPDIR_BASE="$base" bash "$SELF" bash -c \
            "$guard$ro: >\"\$TMPDIR/inner\"; : >\"$started\"; sleep 1; : >\"\$TMPDIR/inner2\"; : >\"$finished\"" \
            >/dev/null 2>&1 &
        BG_PID=$!
        while [[ ! -e "$started" && $k -lt 100 ]]; do
            sleep 0.1
            k=$((k + 1))
        done
        kill -TERM "$BG_PID" 2>/dev/null || :
        got=0
        wait "$BG_PID" || got=$?
        BG_PID=""
        if [[ ! -e "$started" ]]; then
            fail "$name" "명령이 10초 안에 시작하지 않았다"
        elif [[ "$got" != 143 ]]; then
            fail "$name" "기대 143, 결과 ${got}"
        elif [[ ! -e "$finished" ]]; then
            fail "$name" "명령이 끝나기 전에 끝났다"
        elif [[ -n "$(ls -A -- "$base")" ]]; then
            fail "$name" "기준 폴더에 남았다: $(ls -A -- "$base" | tr '\n' ' ')"
        elif [[ -n "$ro" && -w "$orig" ]]; then
            fail "$name" "정리가 하드 링크로 바깥 원본에 쓰기 권한을 더했다"
        else
            pass "$name"
        fi
    fi

    # 출력을 받는 쪽이 먼저 사라진 뒤 이 스크립트와 명령이 함께 TERM을 받는다(연결이 끊긴 원격 실행을 멈출 때와
    # 같다). bash가 명령이 신호로 끝났다는 줄을 쓰다 PIPE를 받아도 전용 폴더를 지우고 141(PIPE) 또는 143(TERM)으로
    # 끝난다. 읽는 쪽(cat)은 명령이 직접 끝내므로 그 사이에 이 스크립트가 쓰는 줄은 없다.
    name="출력을 받는 쪽이 사라진 뒤 함께 TERM을 받아도 지우고 141 또는 143으로 끝난다"
    if [[ $is_windows -eq 1 ]]; then
        skip "$name" "Git Bash는 네이티브 프로세스에 신호를 그대로 전하지 못한다"
    else
        local fifo="$tmp/out.fifo" rpid
        mkfifo "$fifo"
        cat <"$fifo" >/dev/null &
        rpid=$!
        got=0
        CHECK_TEST_TMPDIR_BASE="$base" bash "$SELF" bash -c \
            "${guard}kill -KILL $rpid; sleep 0.3; : >\"\$TMPDIR/inner\"; kill -TERM \$PPID \$\$" >"$fifo" 2>&1 || got=$?
        wait "$rpid" 2>/dev/null || :
        if [[ "$got" != 141 && "$got" != 143 ]]; then
            fail "$name" "기대 141 또는 143, 결과 ${got}"
        elif [[ -n "$(ls -A -- "$base")" ]]; then
            fail "$name" "기준 폴더에 남았다: $(ls -A -- "$base" | tr '\n' ' ')"
        else
            pass "$name"
        fi
        rm -f -- "$fifo"
    fi

    # Rust probe: 셸이 넘긴 경로를 Rust 표준 라이브러리의 temp_dir()가 실제로 쓰는지와 남긴 파일을 이 검사가
    # 찾는지 함께 본다. 다른 기준 폴더를 준 probe는 아무것도 쓰지 않고 3으로 끝나야 한다.
    name="Rust probe"
    if [[ "${CHECK_TEST_TMPDIR_PROBE:-}" != 1 ]]; then
        skip "$name" "CHECK_TEST_TMPDIR_PROBE=1일 때만 컴파일한다"
    else
        local exe="" pb="$tmp/probe-base" pother="$tmp/probe-other" arg_ok arg_other
        [[ $is_windows -eq 1 ]] && exe=.exe
        mkdir "$pb" "$pother"
        printf '%s\n' "$PROBE_RS" >"$tmp/probe.rs"
        if ! rustc --edition 2021 -o "$tmp/probe$exe" "$tmp/probe.rs" >"$tmp/rustc.log" 2>&1; then
            cat "$tmp/rustc.log" >&2
            echo "${TAG} 자체 시험 판정 불가: probe를 컴파일하지 못했다" >&2
            return 2
        fi
        arg_ok=$pb
        arg_other=$pother
        if [[ $is_windows -eq 1 ]]; then
            arg_ok=$(cygpath -w "$pb")
            arg_other=$(cygpath -w "$pother")
        fi
        got=0
        out=$(CHECK_TEST_TMPDIR_BASE="$pb" bash "$SELF" "$tmp/probe$exe" "$arg_ok" 2>&1) || got=$?
        if [[ "$got" == 3 ]]; then
            fail "$name: 전용 폴더에 남긴 파일" "경로 전달 어긋남(probe 3): $(grep 'probe:' <<<"$out" | head -n 1)"
        elif [[ "$got" != 1 || "$out" != *tn-probe-leak* ]]; then
            fail "$name: 전용 폴더에 남긴 파일" "기대 1과 tn-probe-leak, 결과 ${got}: $(tail -n 3 <<<"$out" | tr '\n' ' ')"
        elif [[ -n "$(ls -A -- "$pb")" ]]; then
            fail "$name: 전용 폴더에 남긴 파일" "기준 폴더에 남았다"
        else
            pass "$name: 전용 폴더에 남긴 파일을 찾는다(1과 tn-probe-leak)"
        fi
        got=0
        out=$(CHECK_TEST_TMPDIR_BASE="$pb" bash "$SELF" "$tmp/probe$exe" "$arg_other" 2>&1) || got=$?
        if [[ "$got" != 3 ]]; then
            fail "$name: 다른 기준 폴더" "기대 3(아무것도 쓰지 않음), 결과 ${got}"
        elif [[ -n "$(ls -A -- "$pb")" || -n "$(ls -A -- "$pother")" ]]; then
            fail "$name: 다른 기준 폴더" "기준 폴더에 무언가 남았다"
        else
            pass "$name: 다른 기준 폴더를 받으면 쓰지 않고 3으로 끝난다"
        fi
    fi

    if ! rm -rf -- "${tmp:?}" || [[ -e "$tmp" ]]; then
        echo "${TAG} 자체 시험 실패: 자체 시험 폴더 ${tmp}를 지우지 못했다" >&2
        failed=1
    fi
    if [[ $failed -ne 0 ]]; then
        echo "${TAG} 자체 시험 실패 — 사례 ${n}개, 건너뜀 ${skipped}개" >&2
        return 1
    fi
    echo "${TAG} 자체 시험 통과 — 사례 ${n}개, 건너뜀 ${skipped}개" >&2
}

if [[ "${1:-}" == --self-test ]]; then
    [[ $# -eq 1 ]] || { echo "${TAG} 사용: check-test-tmpdir.sh --self-test | <명령…>" >&2; exit 2; }
    rc=0
    self_test || rc=$?
    exit "$rc"
fi
[[ $# -gt 0 ]] || { echo "${TAG} 사용: check-test-tmpdir.sh --self-test | <명령…>" >&2; exit 2; }
rc=0
run_in_dir "$@" || rc=$?
exit "$rc"
