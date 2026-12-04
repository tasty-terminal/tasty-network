#!/usr/bin/env bash
# 생성 Kotlin 컴파일 검사(scripts/check-ffi-bindgen.sh)가 쓰는 고정 판의 Kotlin 컴파일러와 JNA jar를 받아
# PREFIX 아래 한 폴더에 둔다. 이미 같은 판이 있으면 받지 않는다. 마지막 줄(stdout)에 그 폴더를 찍는다.
# 진행 줄은 stderr로 간다. 컴파일러를 돌리려면 java(JDK나 JRE)가 PATH나 JAVA_HOME에 있어야 한다.
#
# 사용: PREFIX=<폴더> bash scripts/install-kotlinc.sh   (기본 PREFIX: $HOME/.local/share/kotlinc)
#       bash scripts/install-kotlinc.sh --dest           설치하지 않고 설치될 폴더만 찍는다
#       bash scripts/install-kotlinc.sh --self-test      가짜 내려받기로 설치 판정만 본다
#
# 폴더 구성: <폴더>/kotlinc/bin/kotlinc(컴파일러), <폴더>/jna.jar.
# 그 폴더가 이미 있는데 이 구성이 아니면 건드리지 않고 2로 끝난다.
#
# 판과 대조값의 근거는 docs/dev-guide/ci.md "바인딩 생성 검사"에 있다.
set -euo pipefail

KOTLIN_VERSION="2.4.21"
# GitHub 릴리스 JetBrains/kotlin v2.4.21의 kotlin-compiler-2.4.21.zip.sha256(자산 digest와 같다).
KOTLIN_SHA256="7cc140e76daf416a0424a5557f99afd7ca89ebd463ea1101261e3e01c33e75cd"
KOTLIN_URL="https://github.com/JetBrains/kotlin/releases/download/v$KOTLIN_VERSION/kotlin-compiler-$KOTLIN_VERSION.zip"
JNA_VERSION="5.19.1"
# Maven Central net.java.dev.jna:jna:5.19.1 jar. SHA-1은 저장소의 .sha1이고, SHA-256은 같은 jar를 받아
# 잰 값이다(2026-12-01). 저장소에 .sha256이 없어 SHA-1만으로 대조하지 않으려고 함께 고정한다.
JNA_SHA1="ca303052cd617c1af2e2c8d344c98a706fb63143"
JNA_SHA256="4fb141dd8ef6b0585ffceea4bc49602fbc6312fa977e2c488794ea3e6aafecae"
JNA_URL="https://repo1.maven.org/maven2/net/java/dev/jna/jna/$JNA_VERSION/jna-$JNA_VERSION.jar"

NAME="kotlin-$KOTLIN_VERSION-jna-$JNA_VERSION"
KOTLINC_REL="kotlinc/bin/kotlinc"

say() { echo "[install-kotlinc] $*" >&2; }

# 자체 시험이 바꿔 끼운다.
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

sum256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
sum1() {
    if command -v sha1sum >/dev/null 2>&1; then sha1sum "$1" | cut -d' ' -f1; else shasum -a 1 "$1" | cut -d' ' -f1; fi
}

# 폴더 하나의 판정: 컴파일러 실행 파일과 jar가 있으면 0. 컴파일러 판은 build.txt(배포 zip에 든다)로 본다.
dest_ok() {
    local dir=$1 got
    if [ ! -f "$dir/$KOTLINC_REL" ] || [ ! -x "$dir/$KOTLINC_REL" ]; then
        say "${dir}에 실행 파일 ${KOTLINC_REL}이 없다."
        return 1
    fi
    got=$(tr -d '\r\n' <"$dir/kotlinc/build.txt" 2>/dev/null || true)
    if [ "${got%%-*}" != "$KOTLIN_VERSION" ]; then
        say "${dir}의 컴파일러 판이 '${got:-build.txt 없음}'이다(기대 $KOTLIN_VERSION)."
        return 1
    fi
    if [ ! -f "$dir/jna.jar" ] || [ "$(sum256 "$dir/jna.jar")" != "$JNA_SHA256" ]; then
        say "${dir}의 jna.jar가 없거나 고정 판이 아니다."
        return 1
    fi
}

# 끝날 때 지울 것: 설치의 임시 폴더(INSTALL_TMP)와 자체 시험의 폴더(SELF_TEST_TMP). install_main을 서브셸에서
# 부르는 자체 시험은 그 서브셸 안에서 SELF_TEST_TMP를 비운다(서브셸의 EXIT trap이 자체 시험 폴더를 지우지 않게).
INSTALL_TMP=""
SELF_TEST_TMP=""
cleanup() {
    if [ -n "$INSTALL_TMP" ]; then rm -rf -- "${INSTALL_TMP:?}"; fi
    if [ -n "$SELF_TEST_TMP" ]; then rm -rf -- "${SELF_TEST_TMP:?}"; fi
}

# 자체 시험의 신호 처리. 자체 시험은 시작할 때 EXIT trap(cleanup)과 INT·TERM·HUP·PIPE trap을 건다. bash는 trap이 걸린
# 신호를 전경 자식(python·install_main 서브셸)이 끝난 뒤에 처리하므로, 자식이 자체 시험 폴더에 다 쓴 뒤
# 128+n으로 끝나고 EXIT trap이 그 폴더를 지운다. 폴더를 만들어 SELF_TEST_TMP에 넣는 동안(등록 구간) 온 신호는
# 기록만 하고 구간을 닫을 때 끝낸다. 진입할 때 이미 무시 중인 신호는 bash가 다시 잡지 못한다.
# PIPE는 출력을 받는 쪽이 먼저 사라진 뒤(연결 끊김 등) bash가 자식이 신호로 끝났다는 줄을 쓰다가 받는다.
# 잡지 않으면 bash가 EXIT trap을 돌지 않고 끝난다.
REG_OPEN=0
REG_SIG=0
on_signal() {
    if [ "$REG_OPEN" -eq 1 ]; then
        REG_SIG=$1
        return 0
    fi
    exit $((128 + $1))
}
reg_close() {
    REG_OPEN=0
    if [ "$REG_SIG" -ne 0 ]; then exit $((128 + REG_SIG)); fi
}

install_main() {
    local prefix="${PREFIX:-$HOME/.local/share/kotlinc}" dest tmp got
    dest="$prefix/$NAME"

    if [ -e "$dest" ] || [ -L "$dest" ]; then
        if [ -d "$dest" ] && dest_ok "$dest"; then
            say "이미 있다: $dest"
            echo "$dest"
            return 0
        fi
        say "${dest}가 이미 있지만 고정 판의 구성이 아니다. 그 자리는 그대로 두고 멈춘다. 다른 PREFIX를 준다."
        return 2
    fi

    # 자체 시험은 이 함수를 errexit가 꺼지는 자리에서 부르므로 명령마다 종료 코드를 본다.
    mkdir -p "$prefix" || return 2
    tmp=$(mktemp -d "$prefix/.install-kotlinc.XXXXXX") || return 2
    INSTALL_TMP=$tmp
    trap cleanup EXIT

    say "받는다: $KOTLIN_URL"
    fetch "$KOTLIN_URL" "$tmp/kotlinc.zip" || { say "내려받기 실패."; return 2; }
    got=$(sum256 "$tmp/kotlinc.zip")
    [ "$got" = "$KOTLIN_SHA256" ] || { say "컴파일러 SHA-256이 다르다: $got (기대 $KOTLIN_SHA256)"; return 2; }
    say "받는다: $JNA_URL"
    fetch "$JNA_URL" "$tmp/jna.jar" || { say "내려받기 실패."; return 2; }
    got=$(sum256 "$tmp/jna.jar")
    [ "$got" = "$JNA_SHA256" ] || { say "JNA SHA-256이 다르다: $got (기대 $JNA_SHA256)"; return 2; }
    got=$(sum1 "$tmp/jna.jar")
    [ "$got" = "$JNA_SHA1" ] || { say "JNA SHA-1이 다르다: $got (기대 $JNA_SHA1)"; return 2; }
    say "SHA 대조 통과"

    mkdir "$tmp/x" || return 2
    if command -v unzip >/dev/null 2>&1; then
        unzip -q "$tmp/kotlinc.zip" -d "$tmp/x" || { say "압축 풀기 실패."; return 2; }
    elif command -v bsdtar >/dev/null 2>&1; then
        bsdtar -xf "$tmp/kotlinc.zip" -C "$tmp/x" || { say "압축 풀기 실패."; return 2; }
    else
        say "unzip도 bsdtar도 없다."
        return 2
    fi
    mv -- "$tmp/jna.jar" "$tmp/x/jna.jar" || return 2
    dest_ok "$tmp/x" || { say "푼 컴파일러가 고정 판의 구성이 아니다."; return 2; }

    # 같은 파일 시스템 안의 이름 바꾸기 한 번으로 목적지를 만든다. 그 사이 목적지가 생겼으면(같은 PREFIX의
    # 동시 설치) mv가 그 안으로 옮기므로, 옮긴 뒤 목적지가 그 구성인지 다시 본다.
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        say "받는 사이 ${dest}가 생겼다. 그 자리는 그대로 두고 멈춘다."
        return 2
    fi
    mv -- "$tmp/x" "$dest" || { say "${dest}로 옮기지 못했다."; return 2; }
    dest_ok "$dest" || { say "옮긴 뒤 ${dest}가 고정 판의 구성이 아니다."; return 2; }
    say "설치했다: $dest"
    echo "$dest"
}

# 자체 시험: 가짜 컴파일러 zip과 jar를 만들어 받기를 그 복사로 바꾸고, PREFIX의 상태마다 종료 코드와 찍은
# 폴더를 본다.
self_test() {
    local work failed=0 c name want setup out got pfx left dest
    command -v python3 >/dev/null 2>&1 || { say "자체 시험에는 python3가 필요하다."; return 2; }
    command -v unzip >/dev/null 2>&1 || command -v bsdtar >/dev/null 2>&1 \
        || { say "자체 시험에는 unzip이나 bsdtar가 필요하다."; return 2; }
    trap cleanup EXIT
    trap 'on_signal 1' HUP
    trap 'on_signal 2' INT
    trap 'on_signal 15' TERM
    trap 'on_signal 13' PIPE
    # 명령 치환의 서브셸은 세 신호를 무시로 바꾼 뒤 mktemp를 부르므로, 신호가 프로세스 그룹 전체에 와도 mktemp는
    # 만든 경로를 끝까지 내고 그 경로는 SELF_TEST_TMP에 들어간 뒤 지워진다.
    REG_OPEN=1
    work=$(trap '' INT TERM HUP; mktemp -d "${TMPDIR:-/tmp}/install-kotlinc-test.XXXXXX") || work=""
    SELF_TEST_TMP=$work
    reg_close
    [ -n "$work" ] || { say "자체 시험 판정 불가: 임시 폴더를 만들지 못했다."; return 2; }
    # zip 종류: good(고정 판), oldver(다른 판), nokotlinc(실행 파일 없음)
    python3 -I - "$work" "$KOTLIN_VERSION" "$KOTLINC_REL" <<'PY'
import sys, zipfile
work, ver, rel = sys.argv[1:4]
for kind in ("good", "oldver", "nokotlinc"):
    with zipfile.ZipFile(f"{work}/{kind}.zip", "w") as z:
        z.writestr("kotlinc/build.txt", ("2.3.0" if kind == "oldver" else ver) + "-release-1\n")
        if kind != "nokotlinc":
            info = zipfile.ZipInfo(f"kotlinc/{rel.split('/', 1)[1]}")
            info.external_attr = (0o100755 << 16)
            z.writestr(info, "#!/bin/sh\n")
with open(f"{work}/jna.jar", "wb") as f:
    f.write(b"jar")
with open(f"{work}/otherjna.jar", "wb") as f:
    f.write(b"other")
PY
    # 이름#기대 종료 코드#준비(fresh·again·emptydir·broken·race)#zip#jar#고정값 변형
    # 고정값 변형: none(받을 파일의 합 그대로), badzip(KOTLIN_SHA256만 다름), badsha256(JNA_SHA256만 다름),
    # badsha1(JNA_SHA1만 다름). badzip·badsha1은 zip SHA-256 대조·jar SHA-1 대조를 하나 지우면 실패한다.
    # badsha256은 jar SHA-256 대조와 dest_ok의 jar SHA-256 조건을 함께 지워야 실패한다(둘이 같은 값을 본다).
    local cases=(
        "빈 PREFIX에 설치한다#0#fresh#good#jna#none"
        "같은 판이 이미 있다#0#again#good#jna#none"
        "목적지가 빈 폴더다#2#emptydir#good#jna#none"
        "목적지에 jar가 없다#2#broken#good#jna#none"
        "컴파일러가 다른 판이다#2#fresh#oldver#jna#none"
        "컴파일러 실행 파일이 없다#2#fresh#nokotlinc#jna#none"
        "jar의 해시가 다르다#2#fresh#good#otherjna#none"
        "받는 사이 목적지가 생긴다#2#race#good#jna#none"
        "컴파일러 zip의 해시가 다르다#2#fresh#good#jna#badzip"
        "jar의 SHA-256만 다르다#2#fresh#good#jna#badsha256"
        "jar의 SHA-1만 다르다#2#fresh#good#jna#badsha1"
    )
    local zipkind jar hashmod
    for c in "${cases[@]}"; do
        IFS='#' read -r name want setup zipkind jar hashmod <<<"$c"
        rm -rf "${work:?}/p"
        pfx="$work/p"
        mkdir -p "$pfx"
        dest="$pfx/$NAME"
        case "$setup" in
            again)
                mkdir -p "$dest/kotlinc/bin"
                printf '#!/bin/sh\n' >"$dest/$KOTLINC_REL"
                chmod +x "$dest/$KOTLINC_REL"
                printf '%s-release-1\n' "$KOTLIN_VERSION" >"$dest/kotlinc/build.txt"
                cp "$work/jna.jar" "$dest/jna.jar"
                ;;
            emptydir) mkdir "$dest" ;;
            broken)
                mkdir -p "$dest/kotlinc/bin"
                printf '#!/bin/sh\n' >"$dest/$KOTLINC_REL"
                chmod +x "$dest/$KOTLINC_REL"
                printf '%s-release-1\n' "$KOTLIN_VERSION" >"$dest/kotlinc/build.txt"
                ;;
        esac
        got=0
        out=$(
            SELF_TEST_TMP=""
            fetch() {
                # 패턴 앞 괄호: macOS bash 3.2는 $( ) 안 case의 닫는 괄호를 치환의 끝으로 읽는다.
                case "$1" in
                    (*.zip) cp "$work/$zipkind.zip" "$2" ;;
                    (*) cp "$work/$jar.jar" "$2" ;;
                esac
                if [ "$setup" = race ] && [ "${1##*.}" = jar ]; then mkdir "$dest"; fi
            }
            KOTLIN_SHA256=$(sum256 "$work/$zipkind.zip")
            JNA_SHA256=$(sum256 "$work/jna.jar")
            JNA_SHA1=$(sum1 "$work/jna.jar")
            if [ "$hashmod" = badzip ]; then KOTLIN_SHA256=$(sum256 "$work/oldver.zip"); fi
            if [ "$hashmod" = badsha256 ]; then JNA_SHA256=$(sum256 "$work/otherjna.jar"); fi
            if [ "$hashmod" = badsha1 ]; then JNA_SHA1=$(sum1 "$work/otherjna.jar"); fi
            PREFIX="$pfx" install_main 2>/dev/null
        ) || got=$?
        if [ "$got" = 0 ] && { [ "$out" != "$dest" ] || [ ! -x "$dest/$KOTLINC_REL" ] || [ ! -f "$dest/jna.jar" ]; }; then
            got="0(찍은 폴더 '$out'이 고정 판의 구성이 아님)"
        fi
        if [ "$setup" = race ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
            got="$got(먼저 생긴 목적지에 무언가 옮겨짐)"
        fi
        left=$(find "$pfx" -maxdepth 1 -name '.install-kotlinc.*' | wc -l)
        [ "$left" -eq 0 ] || got="$got(임시 폴더 ${left}개가 남음)"
        if [ "$got" = "$want" ]; then
            say "자체 시험 통과: $name"
        else
            say "자체 시험 실패: $name (기대 $want, 결과 $got)"
            failed=1
        fi
    done
    rm -rf "${work:?}"
    return "$failed"
}

case "${1:-}" in
    --self-test)
        [ $# -eq 1 ] || { say "사용: bash scripts/install-kotlinc.sh [--dest | --self-test]"; exit 2; }
        self_test
        exit $?
        ;;
    --dest)
        [ $# -eq 1 ] || { say "사용: bash scripts/install-kotlinc.sh [--dest | --self-test]"; exit 2; }
        echo "${PREFIX:-$HOME/.local/share/kotlinc}/$NAME"
        exit 0
        ;;
esac
[ $# -eq 0 ] || { say "사용: PREFIX=<폴더> bash scripts/install-kotlinc.sh [--dest | --self-test]"; exit 2; }
install_main
