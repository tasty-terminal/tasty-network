#!/usr/bin/env bash
# 바인딩 생성 검사와 rlib 링크 시험(docs/design/mobile.md "경계", "rlib 링크 계약").
# 시험용 cdylib(crates/tasty-net-ffi/link-test)은 자기 UniFFI export 하나와 tasty-net-ffi를 rlib으로 함께
# 싣는다. 그 라이브러리 하나를 입력으로 고정판 생성기를 라이브러리 모드로 돌려 Kotlin·Swift를 임시 폴더에
# 만들고 아래를 본다. 생성물은 버리고 커밋하지 않는다.
#   - 두 네임스페이스(tasty_net, tasty_link_test)의 Kotlin 파일과 Swift 파일이 모두 생긴다
#   - tasty_net의 Kotlin 패키지는 crates/tasty-net-ffi/uniffi.toml의 값(uniffi/tasty_net 폴더)이다
#   - 두 Kotlin 파일이 모두 입력 라이브러리 이름(tasty_net_ffi_link_test)을 싣는다(cdylib_name 없음)
#   - tasty_net의 Kotlin 파일이 앱이 구현하는 SSH 콜백 SshPrompt와 LocalNetworkCheck를 선언한다(콜백마다
#     선언 줄 하나)
#   - tasty_net의 Kotlin 레코드 P2pSetup이 toString()을 Rust Debug를 부르는 것으로 재정의한다. 없으면 data
#     class의 toString()이 서버 접근 자격의 원문을 보인다
#   - 라이브러리의 동적 심벌 표에 두 크레이트의 export가 정의되어 있다. nm으로 정의된 동적 심벌만 읽고
#     (Linux nm -D --defined-only, macOS nm -gU), 이름이 접두(uniffi_tasty_net_ffi_fn_,
#     uniffi_tasty_net_ffi_link_test_fn_)와 소문자·숫자·밑줄로만 된 함수 심벌(T)을 센다. 이름 일부만 맞는 줄과
#     미정의 참조(U)는 세지 않는다. 정해 둔 심벌(TastyNet의 두 생성자, 앱 수명 이벤트·SSH 입구·세션 목록·설정 조회
#     메서드, SFTP 쓰기, SshKey 생성자, 시험 cdylib의 함수)이 꼭 있어야 한다. nm이 없거나 이 OS의 심벌 표를
#     읽을 줄 모르면 실패한다(건너뛰지 않는다)
#   - 생성 코드가 실제로 컴파일된다. 기본 모드는 두 Kotlin 파일을 고정 판 kotlinc로 JNA jar 하나만 classpath에
#     두고 컴파일한다(실행하지 않는다). 컴파일러와 jar는 scripts/install-kotlinc.sh가 놓은 폴더
#     (FFI_KOTLIN_HOME, 없으면 그 스크립트의 --dest)에서 찾고, 없거나 java가 없으면 건너뛰지 않고 실패한다.
#     --swift 모드는 Kotlin 대신 두 Swift 파일을 네임스페이스마다 생성 헤더·modulemap과 함께
#     swiftc -typecheck한다. macOS 전용이고 다른 OS에서는 판정 불가(2)로 끝난다. 변형·필드 이름이 대상 언어의
#     내장 이름(Kotlin의 List·Map·Result 등)과 부딪치면 여기서 실패한다
#
# 사용: bash scripts/check-ffi-bindgen.sh               빌드·생성·판정·Kotlin 컴파일
#       bash scripts/check-ffi-bindgen.sh --swift       빌드·생성·판정·Swift 타입 검사(macOS 전용)
#       bash scripts/check-ffi-bindgen.sh --self-test   판정 함수를 가짜 생성 폴더로 시험한다
# 종료 코드: 통과 0, 실패 1(nm·kotlinc·java 없음 포함), 판정 불가(python3 없음, macOS 밖의 --swift) 2.

set -euo pipefail
# cd가 CDPATH로 폴더를 찾으면 다른 폴더로 갈 수 있고 그 경로를 stdout에 찍는다. 이 스크립트의 cd는 주어진
# 경로 그대로 간다.
unset CDPATH

cd "$(dirname "$0")/.."

TAG="[ffi-bindgen]"
LIB_NAME=tasty_net_ffi_link_test
NET_KT=uniffi/tasty_net/tasty_net.kt
# 앱이 구현하는 콜백 가운데 tasty_net Kotlin 파일에 선언 줄이 꼭 있어야 하는 것.
CALLBACKS=(SshPrompt LocalNetworkCheck)
APP_KT=uniffi/tasty_link_test/tasty_link_test.kt
# P2pSetup의 Rust Debug를 내는 export. 생성 Kotlin의 toString()이 부른다.
SETUP_DEBUG=uniffi_tasty_net_ffi_fn_method_p2psetup_uniffi_trait_debug

run() {
    echo "+ $*" >&2
    "$@"
}

# 임시 경로 정리. 만든 경로는 곧바로 CLEANUP_PATHS에 넣고 EXIT trap이 지운다(정상·실패·중단 모두).
# INT·TERM·HUP·PIPE trap은 bash가 전경 자식(생성기·kotlinc·swiftc)이 끝난 뒤에 처리하므로, 자식이 생성 폴더에 다
# 쓴 뒤 128+n으로 끝난다. 경로를 만들어 목록에 넣는 동안(등록 구간) 온 신호는 기록만 하고 구간을 닫을 때
# 끝낸다. 진입할 때 이미 무시 중인 신호는 bash가 다시 잡지 못한다.
# PIPE는 출력을 받는 쪽이 먼저 사라진 뒤(연결 끊김 등) bash가 자식이 신호로 끝났다는 줄을 쓰다가 받는다.
# 잡지 않으면 bash가 EXIT trap을 돌지 않고 끝난다.
CLEANUP_PATHS=()
REG_OPEN=0
REG_SIG=0
cleanup() {
    local p
    for p in ${CLEANUP_PATHS[@]+"${CLEANUP_PATHS[@]}"}; do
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
# mktemp 인자로 경로 하나를 만들어 정리 목록에 넣고 MADE에 둔다. 만들지 못하면 1. 명령 치환의 서브셸은 세
# 신호를 무시로 바꾼 뒤 mktemp를 부르므로, 신호가 프로세스 그룹 전체에 와도 mktemp는 만든 경로를 끝까지 낸다.
make_temp() {
    local rc=0
    REG_OPEN=1
    MADE=$(trap '' INT TERM HUP; mktemp "$@") || rc=$?
    if [[ $rc -eq 0 && -n "$MADE" ]]; then CLEANUP_PATHS+=("$MADE"); else rc=1; fi
    reg_close
    return "$rc"
}

# Kotlin 파일 $1의 P2pSetup 선언 안에 SETUP_DEBUG를 부르는 toString() 재정의가 있는가. 선언은 data class 줄부터
# companion object 줄까지다(생성 코드는 메서드를 닫는 괄호도 줄 맨 앞에 두므로 괄호로는 끝을 가리지 못한다).
setup_shows_rust_debug() {
    awk -v call="UniffiLib.${SETUP_DEBUG}(" '
        /^data class P2pSetup \($/ { inside = 1; next }
        inside && /^ *companion object/ { exit }
        inside && / fun / { shown = ($0 ~ /^ *override fun toString\(\): String \{$/) }
        inside && shown && index($0, call) { found = 1; exit }
        END { exit !found }
    ' "$1"
}

# 생성 폴더 $1 판정. 통과 0, 실패 1. 실패마다 한 줄을 stderr에 찍는다.
verdict() {
    local out=$1 failed=0 f
    for f in "$NET_KT" "$APP_KT" tasty_net.swift tasty_link_test.swift; do
        if [[ ! -s "$out/$f" ]]; then
            echo "${TAG} 실패: 생성물 없음: ${f}" >&2
            failed=1
        fi
    done
    for f in "$NET_KT" "$APP_KT"; do
        [[ -s "$out/$f" ]] || continue
        if ! grep -q "\"${LIB_NAME}\"" "$out/$f"; then
            echo "${TAG} 실패: ${f}가 입력 라이브러리 이름 ${LIB_NAME}을 싣지 않는다" >&2
            failed=1
        fi
    done
    if [[ -s "$out/$NET_KT" ]] && ! grep -q '^package uniffi\.tasty_net$' "$out/$NET_KT"; then
        echo "${TAG} 실패: ${NET_KT}의 package 줄이 uniffi.tasty_net이 아니다" >&2
        failed=1
    fi
    local callback
    for callback in "${CALLBACKS[@]}"; do
        if [[ -s "$out/$NET_KT" ]] && ! grep -q "^public interface ${callback} {\$" "$out/$NET_KT"; then
            echo "${TAG} 실패: ${NET_KT}에 ${callback} 콜백 선언(public interface ${callback} {)이 없다" >&2
            failed=1
        fi
    done
    if [[ -s "$out/$NET_KT" ]] && ! setup_shows_rust_debug "$out/$NET_KT"; then
        echo "${TAG} 실패: ${NET_KT}의 P2pSetup에 Rust Debug를 부르는 toString() 재정의가 없다" >&2
        failed=1
    fi
    return "$failed"
}

NET_PREFIX=uniffi_tasty_net_ffi_fn_
APP_PREFIX=uniffi_tasty_net_ffi_link_test_fn_
# 꼭 있어야 하는 export: tasty_net_ffi는 TastyNet의 두 생성자와 앱 수명 이벤트 메서드, SSH 입구 메서드,
# SFTP 쓰기 메서드, 세션 목록과 설정 조회 메서드, 메모리 키 SshKey의 두 생성자, 시험 cdylib은 함수 하나.
NET_REQUIRED=(
    "${NET_PREFIX}constructor_tastynet_new"
    "${NET_PREFIX}constructor_tastynet_new_with_ssh"
    "${NET_PREFIX}method_tastynet_app_event"
    "${NET_PREFIX}method_tastynet_open_ssh_attach"
    "${NET_PREFIX}method_tastynet_ssh_exec"
    "${NET_PREFIX}method_tastynet_sftp"
    "${NET_PREFIX}method_sftpsession_write"
    "${NET_PREFIX}method_sftpsession_open_upload"
    "${NET_PREFIX}method_sftpwriter_finish"
    "${NET_PREFIX}method_tastynet_ssh_sessions"
    "${NET_PREFIX}method_tastynet_ssh_inspect"
    "${NET_PREFIX}constructor_sshkey_new"
    "${NET_PREFIX}constructor_sshkey_new_encrypted"
)
APP_REQUIRED=${APP_PREFIX}func_link_test_device_id_len

# 정의된 동적 심벌 목록(nm 출력) 파일 $1에서 접두 $2의 함수 export 이름을 한 줄씩 찍는다. $3은 심벌 이름
# 앞에 붙는 글자(Mach-O는 _, ELF는 빈 값)다. 줄은 "주소 형 이름" 세 칸이어야 하고 형은 T(정의된 전역 함수)다.
exports_of() {
    local file=$1 prefix=$2 lead=$3
    awk -v want="^${lead}${prefix}[a-z0-9_]+\$" -v lead="$lead" '
        NF == 3 && $2 == "T" && $3 ~ want { print substr($3, length(lead) + 1) }
    ' "$file"
}

# nm 출력 파일 $1의 판정. 통과 0, 실패 1. 실패 줄과 센 수를 stderr에 찍는다.
symbols_verdict() {
    local file=$1 lead=$2 net app failed=0 want
    net=$(exports_of "$file" "$NET_PREFIX" "$lead")
    app=$(exports_of "$file" "$APP_PREFIX" "$lead")
    echo "${TAG} 정의된 export: tasty_net_ffi $(grep -c . <<<"$net" || true)개," \
        "tasty_net_ffi_link_test $(grep -c . <<<"$app" || true)개" >&2
    for want in "${NET_REQUIRED[@]}"; do
        if ! grep -qx "$want" <<<"$net"; then
            echo "${TAG} 실패: 정의된 export에 ${want}가 없다" >&2
            failed=1
        fi
    done
    if ! grep -qx "$APP_REQUIRED" <<<"$app"; then
        echo "${TAG} 실패: 정의된 export에 ${APP_REQUIRED}가 없다" >&2
        failed=1
    fi
    return "$failed"
}

# 라이브러리 $1의 정의된 동적 심벌 판정. 통과 0, 실패 1.
symbols() {
    local lib=$1 list lead rc=0
    if ! command -v nm >/dev/null 2>&1; then
        echo "${TAG} 실패: nm이 PATH에 없다(binutils가 필요하다)" >&2
        return 1
    fi
    # 이 함수는 if ! 안에서 불려 errexit가 꺼지므로 만들기·지우기 실패를 직접 받는다. 지우지 못한 파일은 정리
    # 목록에 남아 EXIT trap이 다시 지운다.
    if ! make_temp "${TMPDIR:-/tmp}/ffi-bindgen-nm.XXXXXX"; then
        echo "${TAG} 실패: 심벌 표를 읽을 임시 파일을 만들지 못했다" >&2
        return 1
    fi
    list=$MADE
    case "$(uname -s)" in
        Darwin) lead=_; nm -gU "$lib" >"$list" 2>/dev/null || rc=1 ;;
        Linux) lead=""; nm -D --defined-only "$lib" >"$list" 2>/dev/null || rc=1 ;;
        *)
            echo "${TAG} 실패: 이 OS($(uname -s))의 동적 심벌 표는 읽지 않는다" >&2
            rm -f "${list:?}" || echo "${TAG} 실패: 임시 파일 ${list}을 지우지 못했다" >&2
            return 1
            ;;
    esac
    if [[ $rc -ne 0 ]]; then
        echo "${TAG} 실패: nm이 ${lib}를 읽지 못했다" >&2
    elif ! symbols_verdict "$list" "$lead"; then
        rc=1
    fi
    if ! rm -f "${list:?}"; then
        echo "${TAG} 실패: 임시 파일 ${list}을 지우지 못했다" >&2
        rc=1
    fi
    return "$rc"
}

self_test() {
    local tmp failed=0 name want got
    if ! make_temp -d "${TMPDIR:-/tmp}/ffi-bindgen-test.XXXXXX"; then
        echo "${TAG} 자체 시험 실패: 임시 폴더를 만들지 못했다" >&2
        return 1
    fi
    tmp=$MADE
    # 이름|기대(0 통과, 1 실패)|만들 파일(;로 나눈다, 파일:내용)
    local good_net="package uniffi.tasty_net
public interface SshPrompt {
public interface LocalNetworkCheck {
return \"${LIB_NAME}\""
    local setup_head="data class P2pSetup (
    var \`serverCredential\`: kotlin.String? = null
){"
    local rust_debug="    override fun toString(): String {
        return FfiConverterString.lift(
    UniffiLib.${SETUP_DEBUG}(FfiConverterTypeP2pSetup.lower(this),
        _status)
}
    )
    }"
    local plain_debug="    override fun toString(): String {
        return \"\"
    }"
    local setup_end="    companion object
}"
    local cases=(
        "모두 있다|0|net;app;swift;swift2"
        "SshPrompt 선언이 없다|1|netnoprompt;app;swift;swift2"
        "LocalNetworkCheck 선언이 없다|1|netnocheck;app;swift;swift2"
        "SshPrompt가 다른 선언 안의 이름뿐|1|netnested;app;swift;swift2"
        "앱 Kotlin이 없다|1|net;swift;swift2"
        "Swift가 없다|1|net;app"
        "다른 라이브러리 이름|1|netother;app;swift;swift2"
        "다른 패키지|1|netpkg;app;swift;swift2"
        "P2pSetup 선언이 없다|1|net-nosetup;app;swift;swift2"
        "P2pSetup에 toString이 없다|1|net-nodebug;app;swift;swift2"
        "P2pSetup의 toString이 Rust를 부르지 않는다|1|net-plain;app;swift;swift2"
        "Rust를 부르는 toString이 다른 선언에 있다|1|net-other;app;swift;swift2"
        "P2pSetup의 다른 메서드가 Rust Debug를 부른다|1|net-method;app;swift;swift2"
    )
    local c files part dir
    for c in "${cases[@]}"; do
        IFS='|' read -r name want files <<<"$c"
        dir="$tmp/case"
        rm -rf "${dir:?}"
        mkdir -p "$dir/uniffi/tasty_net" "$dir/uniffi/tasty_link_test"
        IFS=';' read -r -a parts <<<"$files"
        for part in "${parts[@]}"; do
            case "$part" in
                net | net-*) printf '%s\n' "$good_net" >"$dir/$NET_KT" ;;
                netnoprompt)
                    printf 'package uniffi.tasty_net\npublic interface LocalNetworkCheck {\nreturn "%s"\n' \
                        "$LIB_NAME" >"$dir/$NET_KT"
                    ;;
                netnocheck)
                    printf 'package uniffi.tasty_net\npublic interface SshPrompt {\nreturn "%s"\n' \
                        "$LIB_NAME" >"$dir/$NET_KT"
                    ;;
                netnested)
                    printf 'package uniffi.tasty_net\nclass SshPromptImpl : SshPrompt {\n%s\nreturn "%s"\n' \
                        'public interface LocalNetworkCheck {' "$LIB_NAME" >"$dir/$NET_KT"
                    ;;
                netother)
                    printf 'package uniffi.tasty_net\npublic interface SshPrompt {\n%s\nreturn "uniffi_tasty_net"\n' \
                        'public interface LocalNetworkCheck {' >"$dir/$NET_KT"
                    ;;
                netpkg)
                    printf 'package com.example\npublic interface SshPrompt {\n%s\nreturn "%s"\n' \
                        'public interface LocalNetworkCheck {' "$LIB_NAME" >"$dir/$NET_KT"
                    ;;
                app) printf 'package uniffi.tasty_link_test\nreturn "%s"\n' "$LIB_NAME" >"$dir/$APP_KT" ;;
                swift) echo "// swift" >"$dir/tasty_net.swift" ;;
                swift2) echo "// swift" >"$dir/tasty_link_test.swift" ;;
            esac
            # tasty_net Kotlin의 P2pSetup 선언. 그 선언을 보는 경우(net-*)가 아니면 맞는 것을 붙인다.
            case "$part" in
                net-nosetup) ;;
                net-nodebug) printf '%s\n' "$setup_head" "$setup_end" >>"$dir/$NET_KT" ;;
                net-plain) printf '%s\n' "$setup_head" "$plain_debug" "$setup_end" >>"$dir/$NET_KT" ;;
                net-other)
                    printf '%s\n' "$setup_head" "$setup_end" "data class Other (" "){" "$rust_debug" \
                        "$setup_end" >>"$dir/$NET_KT"
                    ;;
                net-method)
                    printf '%s\n' "$setup_head" "$plain_debug" "${rust_debug/override fun toString/fun other}" \
                        "$setup_end" >>"$dir/$NET_KT"
                    ;;
                net*) printf '%s\n' "$setup_head" "$rust_debug" "$setup_end" >>"$dir/$NET_KT" ;;
            esac
        done
        got=0
        verdict "$dir" 2>/dev/null || got=1
        if [[ "$got" == "$want" ]]; then
            echo "${TAG} 자체 시험 통과: ${name}" >&2
        else
            echo "${TAG} 자체 시험 실패: ${name} (기대 ${want}, 결과 ${got})" >&2
            failed=1
        fi
    done
    # 심벌 판정: 이름|기대|lead|nm 줄(;로 나눈다)
    local net_ok="" net_mach="" net_no_ssh="" sym
    for sym in "${NET_REQUIRED[@]}"; do
        net_ok+="0000000000001000 T ${sym};"
        net_mach+="0000000000001000 T _${sym};"
        [[ "$sym" == *new_with_ssh ]] || net_no_ssh+="0000000000001000 T ${sym};"
    done
    local app_ok="0000000000002000 T ${APP_REQUIRED}"
    local sym_cases=(
        "정해 둔 export가 모두 정의되어 있다|0||${net_ok}${app_ok}"
        "Mach-O 이름 앞 밑줄|0|_|${net_mach}0000000000002000 T _${APP_REQUIRED}"
        "SSH 생성자가 없다|1||${net_no_ssh}${app_ok}"
        "시험 cdylib export가 미정의 참조뿐|1||${net_ok}                 U ${APP_REQUIRED}"
        "이름 일부만 맞는다|1||${net_ok}0000000000002000 T x${APP_REQUIRED}"
        "뒤에 다른 글자가 붙는다|1||${net_ok}0000000000002000 T ${APP_REQUIRED}.cold"
        "지역 심벌(t)|1||${net_ok}0000000000002000 t ${APP_REQUIRED}"
        "정해 둔 심벌 없이 다른 export만|1||0000000000001000 T ${NET_PREFIX}func_other;${app_ok}"
    )
    local lead lines
    for c in "${sym_cases[@]}"; do
        IFS='|' read -r name want lead lines <<<"$c"
        tr ';' '\n' <<<"$lines" >"$tmp/nm.txt"
        got=0
        symbols_verdict "$tmp/nm.txt" "$lead" 2>/dev/null || got=1
        if [[ "$got" == "$want" ]]; then
            echo "${TAG} 자체 시험 통과: 심벌: ${name}" >&2
        else
            echo "${TAG} 자체 시험 실패: 심벌: ${name} (기대 ${want}, 결과 ${got})" >&2
            failed=1
        fi
    done
    rm -rf "${tmp:?}"
    return "$failed"
}

# 생성 폴더 $1의 두 Kotlin 파일을 컴파일한다. 통과 0, 실패 1.
kotlin_compile() {
    local out=$1 home kotlinc
    home=${FFI_KOTLIN_HOME:-$(bash scripts/install-kotlinc.sh --dest)}
    kotlinc="$home/kotlinc/bin/kotlinc"
    if [[ ! -x "$kotlinc" || ! -f "$home/jna.jar" ]]; then
        echo "${TAG} 실패: ${home}에 kotlinc나 jna.jar가 없다(bash scripts/install-kotlinc.sh로 놓는다," \
            "다른 자리면 FFI_KOTLIN_HOME)" >&2
        return 1
    fi
    if [[ -z "${JAVA_HOME:-}" ]] && ! command -v java >/dev/null 2>&1; then
        echo "${TAG} 실패: java가 PATH에 없고 JAVA_HOME도 없다(kotlinc가 JVM에서 돈다)" >&2
        return 1
    fi
    # -nowarn: 생성 코드의 경고는 판정에 쓰지 않는다. 오류는 그대로 찍힌다.
    if ! run "$kotlinc" -nowarn -cp "$home/jna.jar" -d "$out/kotlin-classes" "$out/$NET_KT" "$out/$APP_KT"; then
        echo "${TAG} 실패: 생성 Kotlin이 컴파일되지 않는다" >&2
        return 1
    fi
    echo "${TAG} 생성 Kotlin 두 파일이 컴파일됐다" >&2
}

# 생성 폴더 $1의 두 Swift 파일을 네임스페이스마다 타입 검사한다. 통과 0, 실패 1.
swift_typecheck() {
    local out=$1 ns failed=0
    for ns in tasty_net tasty_link_test; do
        if ! run xcrun swiftc -typecheck -module-name "$ns" -I "$out" \
            -Xcc "-fmodule-map-file=$out/${ns}FFI.modulemap" "$out/$ns.swift"; then
            echo "${TAG} 실패: 생성 Swift ${ns}.swift가 타입 검사를 통과하지 못한다" >&2
            failed=1
        fi
    done
    [[ $failed -eq 0 ]] && echo "${TAG} 생성 Swift 두 파일이 타입 검사를 통과했다" >&2
    return "$failed"
}

trap cleanup EXIT
trap 'on_signal 1' HUP
trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 13' PIPE

if [[ "${1:-}" == --self-test ]]; then
    self_test
    exit $?
fi
LANG_CHECK=kotlin
if [[ "${1:-}" == --swift ]]; then
    shift
    LANG_CHECK=swift
    if [[ "$(uname -s)" != Darwin ]]; then
        echo "${TAG} 판정 불가: --swift는 macOS 전용이다(지금 $(uname -s)). CI는 macOS 잡에서 돌린다." >&2
        exit 2
    fi
fi
[[ $# -eq 0 ]] || { echo "${TAG} 모르는 인자: $*" >&2; exit 2; }

PY=""
for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
done
[[ -n "$PY" ]] || { echo "${TAG} 판정 불가: python3가 PATH에 없다." >&2; exit 2; }

target_dir=$(cargo metadata --locked --format-version 1 --no-deps |
    "$PY" -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
case "$(uname -s)" in
    Darwin) lib="$target_dir/debug/lib${LIB_NAME}.dylib"; exe="" ;;
    MINGW* | MSYS* | CYGWIN*) lib="$target_dir/debug/${LIB_NAME}.dll"; exe=.exe ;;
    *) lib="$target_dir/debug/lib${LIB_NAME}.so"; exe="" ;;
esac

run cargo build --locked -p tasty-net-ffi-link-test --lib --bin uniffi-bindgen
make_temp -d "${TMPDIR:-/tmp}/ffi-bindgen.XXXXXX"
out=$MADE
rc=0
# --no-format: 생성기가 ktlint 같은 다른 프로그램을 부르지 않게 한다.
# 생성기는 라이브러리 모드에서 크레이트의 uniffi.toml을 찾으려고 안에서 cargo metadata를 --locked 없이 부른다.
# 바로 앞의 cargo build --locked가 의존 해석을 Cargo.lock 그대로 맞춰 두므로 그 호출이 Cargo.lock을 바꾸지 않는다.
run "$target_dir/debug/uniffi-bindgen$exe" generate --language kotlin --language swift \
    --no-format --out-dir "$out" "$lib" || rc=1
if [[ $rc -eq 0 ]]; then
    verdict "$out" || rc=1
fi
if [[ $rc -eq 0 ]]; then
    case "$LANG_CHECK" in
        kotlin) kotlin_compile "$out" || rc=1 ;;
        swift) swift_typecheck "$out" || rc=1 ;;
    esac
fi
if ! symbols "$lib"; then
    echo "${TAG} 실패: 라이브러리의 동적 심벌 표에 두 크레이트의 export가 다 있지 않다" >&2
    rc=1
fi
if [[ $rc -eq 0 ]]; then
    echo "${TAG} 통과: ${LIB_NAME} 하나에서 tasty_net·tasty_link_test의 Kotlin·Swift가 생겼고" \
        "생성 코드($([[ $LANG_CHECK == kotlin ]] && echo Kotlin || echo Swift))가 컴파일된다" >&2
fi
rm -rf "${out:?}"
exit "$rc"
