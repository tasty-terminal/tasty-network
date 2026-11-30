#!/usr/bin/env bash
# .githooks/pre-commit·pre-push의 로컬·원격 갈래를 시험한다(docs/dev-guide/git-hooks.md#원격-검사).
# 임시 저장소에 이 트리의 훅과 scripts/lib를 복사하고, scripts/check.sh·check-shell-assets.sh와 원격 검사 명령은
# 부른 인자를 적는 가짜로 바꾼다. cargo를 부르지 않는다. 통과 0, 실패 1.
set -u -o pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
# 훅 안에서 불려도 바깥 저장소를 건드리지 않게 git이 넘긴 저장소 변수를 지운다.
for v in $(git rev-parse --local-env-vars); do unset "$v"; done
T=$(mktemp -d "${TMPDIR:-/tmp}/test-githooks.XXXXXX") || exit 1
trap 'rm -rf "${T:?}"' EXIT
: > "$T/gitconfig"
export GIT_CONFIG_GLOBAL="$T/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

FAILED=0
PASSED=0
ok() { PASSED=$((PASSED + 1)); echo "시험 통과: $*" >&2; }
bad() { FAILED=1; echo "시험 실패: $*" >&2; }
# 기대값과 결과가 같은지 본다.
expect() {
    local name=$1 want=$2 got=$3
    if [ "$got" = "$want" ]; then ok "$name"; else bad "$name (기대 [$want], 결과 [$got])"; fi
}

# 파일에 글귀가 있는지 본다(폴더면 그 아래 전부).
expect_grep() {
    local name=$1 pattern=$2 where=$3
    if grep -rqF -- "$pattern" "$where"; then ok "$name"; else bad "$name (글귀 [$pattern] 없음: $where)"; fi
}

R="$T/repo"
LOCAL_CALLS="$T/local-calls"
REMOTE_CALLS="$T/remote-calls"
REMOTE_RC="$T/remote-rc"

# 저장소를 새로 만든다. 첫 커밋 하나가 있다. 인자 empty면 커밋 없이(HEAD 없음) 훅을 켠다.
new_repo() {
    rm -rf "${R:?}" "$T/bare.git"
    mkdir -p "$R/scripts/lib" "$R/.githooks"
    cp "$SRC/.githooks/pre-commit" "$SRC/.githooks/pre-push" "$R/.githooks/"
    cp "$SRC/scripts/lib/remote-check.sh" "$SRC/scripts/lib/merge-policy.sh" "$R/scripts/lib/"
    cat > "$R/scripts/check.sh" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "$LOCAL_CALLS"
EOF
    printf '#!/usr/bin/env bash\nexit 0\n' > "$R/scripts/check-shell-assets.sh"
    chmod +x "$R/.githooks/"* "$R/scripts/"*.sh
    git init -q -b work "$R"
    if [ "${1:-}" != empty ]; then
        git -C "$R" add -A
        git -C "$R" commit -q -m init
    fi
    git -C "$R" config core.hooksPath .githooks
    : > "$LOCAL_CALLS"; : > "$REMOTE_CALLS"
}

# 가짜 원격 검사 명령: 인자와 GIT_INDEX_FILE 유무를 적고 ${REMOTE_RC}의 값으로 끝난다.
FAKE="$T/fake-remote"
cat > "$FAKE" <<EOF
#!/usr/bin/env bash
echo "\$* index=\${GIT_INDEX_FILE-unset}" >> "$REMOTE_CALLS"
exit "\$(cat "$REMOTE_RC")"
EOF
chmod +x "$FAKE"
# 실행 권한이 없는 같은 명령(부르면 종료 코드 126).
NOEXEC="$T/fake-remote-noexec"
cp "$FAKE" "$NOEXEC"
chmod -x "$NOEXEC"
# 경로로 풀지 못하는 값(없는 계정의 ~). git config --path가 실패한다.
BADPATH="~no-such-user-test-githooks/remote-check"
set_remote() { git -C "$R" config tasty-net.remoteCheck "$1"; echo "$2" > "$REMOTE_RC"; }

# 커밋 대상에 .rs를 넣고 커밋을 시도한다. 커밋 결과(0이면 커밋됨)를 돌려준다.
try_commit_rs() {
    echo "fn a() {}" > "$R/a.rs"
    git -C "$R" add a.rs
    git -C "$R" commit -q -m rs >/dev/null 2>"$T/err"
}

# --- pre-commit ---
new_repo
try_commit_rs; rc=$?
expect "pre-commit 설정 없음: 커밋된다" 0 "$rc"
expect "pre-commit 설정 없음: 로컬 fmt" "fmt" "$(cat "$LOCAL_CALLS")"
expect "pre-commit 설정 없음: 원격을 부르지 않는다" "" "$(cat "$REMOTE_CALLS")"

new_repo
set_remote "$FAKE" 0
echo "fn staged() {}" > "$R/b.rs"
git -C "$R" add b.rs
echo "fn worktree_only() {}" > "$R/b.rs"
head_before=$(git -C "$R" rev-parse HEAD)
staged_tree=$(git -C "$R" write-tree)
git -C "$R" commit -q -m rs >/dev/null 2>"$T/err"; rc=$?
expect "pre-commit 원격 rc 0: 커밋된다" 0 "$rc"
expect "pre-commit 원격: 로컬 fmt를 부르지 않는다" "" "$(cat "$LOCAL_CALLS")"
read -r sha stage index < "$REMOTE_CALLS"
expect "pre-commit 원격: 원격 호출 한 번, 단계 fmt" "1 fmt" "$(wc -l < "$REMOTE_CALLS" | tr -d ' ') $stage"
expect "pre-commit 원격: GIT_INDEX_FILE을 넘기지 않는다" "index=unset" "$index"
expect "pre-commit 원격: 임시 커밋의 트리는 커밋 대상 트리" "$staged_tree" "$(git -C "$R" rev-parse "$sha^{tree}")"
expect "pre-commit 원격: 임시 커밋의 부모는 HEAD" "$head_before" "$(git -C "$R" rev-parse "$sha^")"
expect "pre-commit 원격: 임시 커밋의 내용은 작업 트리가 아니라 커밋 대상" "fn staged() {}" "$(git -C "$R" show "$sha:b.rs")"
expect "pre-commit 원격: 임시 커밋을 가리키는 ref가 없다" "" \
    "$(git -C "$R" for-each-ref --format='%(objectname)' | grep -x "$sha")"

for want in "1 실패" "2 판정 불가" "255 판정 불가"; do
    r=${want%% *}
    new_repo
    set_remote "$FAKE" "$r"
    head_before=$(git -C "$R" rev-parse HEAD)
    try_commit_rs; rc=$?
    expect "pre-commit 원격 rc $r: 커밋을 막는다" "1 $head_before" "$rc $(git -C "$R" rev-parse HEAD)"
    case "$want" in
        *실패) expect_grep "pre-commit 원격 rc $r: 형식 실패 안내" '(원격) 코드 형식' "$T/err" ;;
        *) expect_grep "pre-commit 원격 rc $r: 판정 불가 안내" '판정하지 못했습니다' "$T/err" ;;
    esac
done

new_repo
set_remote "$T/no-such-command" 0
try_commit_rs; rc=$?
expect "pre-commit 원격 명령 없음: 커밋을 막는다" 1 "$rc"

new_repo
set_remote "$NOEXEC" 0
try_commit_rs; rc=$?
expect "pre-commit 실행 권한 없는 명령: 커밋을 막는다" 1 "$rc"
expect_grep "pre-commit 실행 권한 없는 명령: 종료 코드 126 판정 불가" '종료 코드 126' "$T/err"

for bad in "$BADPATH" ""; do
    new_repo
    set_remote "$bad" 0
    try_commit_rs; rc=$?
    expect "pre-commit 풀지 못하는 설정('$bad'): 로컬로 넘어가지 않고 막는다" "1||" \
        "$rc|$(cat "$REMOTE_CALLS")|$(cat "$LOCAL_CALLS")"
    expect_grep "pre-commit 풀지 못하는 설정('$bad'): 판정 불가 안내" '설정을 풀지 못해' "$T/err"
done

# 첫 커밋(HEAD 없음): 부모 없는 임시 커밋을 넘긴다.
new_repo empty
set_remote "$FAKE" 0
try_commit_rs; rc=$?
read -r sha _ < "$REMOTE_CALLS"
expect "pre-commit 첫 커밋: 커밋된다" 0 "$rc"
expect "pre-commit 첫 커밋: 임시 커밋에 부모가 없다" "$sha" "$(git -C "$R" rev-list --parents -n 1 "$sha")"
expect "pre-commit 첫 커밋: 임시 커밋의 내용은 커밋 대상" "fn a() {}" "$(git -C "$R" show "$sha:a.rs")"

# git commit <경로>·-a: git이 기본 인덱스와 다른 GIT_INDEX_FILE을 넘긴다. 임시 커밋은 그 인덱스의 트리다.
new_repo
echo "fn a() {}" > "$R/a.rs"
git -C "$R" add a.rs
git -C "$R" commit -q -m a >/dev/null 2>&1
set_remote "$FAKE" 0
: > "$REMOTE_CALLS"
echo "fn a_worktree() {}" > "$R/a.rs"
echo "fn c_staged() {}" > "$R/c.rs"
git -C "$R" add c.rs
git -C "$R" commit -q -m path a.rs >/dev/null 2>"$T/err"; rc=$?
read -r sha _ < "$REMOTE_CALLS"
expect "pre-commit git commit <경로>: 커밋된다" 0 "$rc"
expect "pre-commit git commit <경로>: 임시 커밋에 그 경로의 작업 트리 내용" "fn a_worktree() {}" "$(git -C "$R" show "$sha:a.rs")"
expect "pre-commit git commit <경로>: 기본 인덱스에만 올린 파일은 없다" "" "$(git -C "$R" ls-tree --name-only "$sha" c.rs)"
expect "pre-commit git commit <경로>: 임시 커밋 트리 = 실제 커밋 트리" "$(git -C "$R" rev-parse "HEAD^{tree}")" "$(git -C "$R" rev-parse "$sha^{tree}")"
: > "$REMOTE_CALLS"
echo "fn a_all() {}" > "$R/a.rs"
git -C "$R" commit -q -a -m all >/dev/null 2>"$T/err"; rc=$?
read -r sha _ < "$REMOTE_CALLS"
expect "pre-commit git commit -a: 커밋된다" 0 "$rc"
expect "pre-commit git commit -a: 임시 커밋에 작업 트리 수정이 들어간다" "fn a_all() {}" "$(git -C "$R" show "$sha:a.rs")"
expect "pre-commit git commit -a: 임시 커밋 트리 = 실제 커밋 트리" "$(git -C "$R" rev-parse "HEAD^{tree}")" "$(git -C "$R" rev-parse "$sha^{tree}")"

new_repo
set_remote "$FAKE" 0
echo doc > "$R/doc.md"
git -C "$R" add doc.md
git -C "$R" commit -q -m doc >/dev/null 2>"$T/err"; rc=$?
expect "pre-commit .rs 없음: 원격도 로컬 fmt도 부르지 않는다" "0||" "$rc|$(cat "$REMOTE_CALLS")|$(cat "$LOCAL_CALLS")"

# --- pre-push ---
LOCAL_ALL="fmt shell no-tasty-deps p2p-isolation no-hidden-constants lint check no-process-spawn"
LOCAL_ONLY="shell no-hidden-constants no-process-spawn"
REMOTE_STAGES="fmt no-tasty-deps p2p-isolation lint check"
calls() { tr '\n' ' ' < "$1" | sed 's/ $//'; }
# pre-push를 git처럼 원격 이름·주소 인자와 stdin ref 줄로 부른다.
push_hook() { (cd "$R" && printf '%s' "$1" | bash .githooks/pre-push origin /dev/null >"$T/out" 2>"$T/err"); }

new_repo
c1=$(git -C "$R" rev-parse HEAD)
push_hook "refs/heads/work $c1 refs/heads/work 0000000000000000000000000000000000000000
"; rc=$?
expect "pre-push 설정 없음: 통과" 0 "$rc"
expect "pre-push 설정 없음: 모든 단계를 로컬에서" "$LOCAL_ALL" "$(calls "$LOCAL_CALLS")"
expect "pre-push 설정 없음: 원격을 부르지 않는다" "" "$(cat "$REMOTE_CALLS")"

new_repo
git -C "$R" commit -q --allow-empty -m two >/dev/null 2>&1
c1=$(git -C "$R" rev-parse HEAD~1); c2=$(git -C "$R" rev-parse HEAD)
z=0000000000000000000000000000000000000000
set_remote "$FAKE" 0
push_hook "refs/heads/work $c2 refs/heads/work $c1
refs/heads/old $z refs/heads/old $c1
refs/tags/t1 $c1 refs/tags/t1 $z
refs/tags/t2 $c2 refs/tags/t2 $z
"; rc=$?
expect "pre-push 원격 rc 0 여러 줄: 통과" 0 "$rc"
expect "pre-push 원격: sha마다 한 번(같은 sha는 한 번, 지우는 줄은 빼고), 순서대로" \
    "$c2 $REMOTE_STAGES index=unset|$c1 $REMOTE_STAGES index=unset" "$(tr '\n' '|' < "$REMOTE_CALLS" | sed 's/|$//')"
expect "pre-push 원격: cargo 없는 단계만 로컬에서" "$LOCAL_ONLY" "$(calls "$LOCAL_CALLS")"

for r in 1 2 124; do
    new_repo
    c1=$(git -C "$R" rev-parse HEAD)
    set_remote "$FAKE" "$r"
    push_hook "refs/heads/work $c1 refs/heads/work $z
"; rc=$?
    expect "pre-push 원격 rc $r: push를 막는다" 1 "$rc"
    expect "pre-push 원격 rc $r: 로컬 단계는 그래도 돈다" "$LOCAL_ONLY" "$(calls "$LOCAL_CALLS")"
    if [ "$r" != 1 ]; then
        expect_grep "pre-push 원격 rc $r: 판정 불가 기록" '판정 불가' "$R/.git/hook-logs"
    fi
done

for cmd in "$T/no-such-command" "$NOEXEC"; do
    new_repo
    c1=$(git -C "$R" rev-parse HEAD)
    set_remote "$cmd" 0
    push_hook "refs/heads/work $c1 refs/heads/work $z
"; rc=$?
    expect "pre-push 원격 명령을 실행하지 못함(${cmd##*/}): push를 막는다" 1 "$rc"
    expect_grep "pre-push 원격 명령을 실행하지 못함(${cmd##*/}): 판정 불가 기록" '판정 불가' "$R/.git/hook-logs"
done

for bad in "$BADPATH" ""; do
    new_repo
    c1=$(git -C "$R" rev-parse HEAD)
    set_remote "$bad" 0
    push_hook "refs/heads/work $c1 refs/heads/work $z
"; rc=$?
    expect "pre-push 풀지 못하는 설정('$bad'): 로컬로 넘어가지 않고 막는다" "1||" \
        "$rc|$(cat "$REMOTE_CALLS")|$(cat "$LOCAL_CALLS")"
    expect_grep "pre-push 풀지 못하는 설정('$bad'): 판정 불가 안내" '설정을 풀지 못해' "$T/err"
done

new_repo
c1=$(git -C "$R" rev-parse HEAD)
set_remote "$FAKE" 0
push_hook "refs/heads/old $z refs/heads/old $c1
"; rc=$?
expect "pre-push 원격 지우는 push만: 원격을 부르지 않고 통과" "0|" "$rc|$(cat "$REMOTE_CALLS")"

new_repo
c1=$(git -C "$R" rev-parse HEAD)
set_remote "$FAKE" 0
# 인자 없이 직접 실행: stdin을 읽지 않는다. stdin은 닫히지 않는 파이프(sleep 60이 쓰는 쪽을 쥔다)라
# 읽으면 끝나지 않는다. 훅이 20초 안에 끝나지 않으면 실패다. 그때는 훅과 그 자손, 파이프의 sleep을 끝내고 회수한다.
# setsid가 있으면 훅을 새 프로세스 그룹에서 돌려 그룹 전체에 TERM, 5초 안에 안 끝나면 KILL한다(TERM을 무시하는
# 손자도 남지 않는다). 없으면 훅 pid에서 자손을 따라가 신호를 보낸다.
# 프로세스와 그 자손에 신호를 보낸다(자손 먼저).
kill_tree() {
    local p=$1 sig=$2 c
    for c in $(pgrep -P "$p" 2>/dev/null); do kill_tree "$c" "$sig"; done
    kill "-$sig" "$p" 2>/dev/null
}
USE_SETSID=0
command -v setsid >/dev/null 2>&1 && USE_SETSID=1
rm -f "$T/direct-rc" "$T/sleep.pid" "$T/hook.pid"
(
    cd "$R" || exit 1
    # 백그라운드 명령의 stdin은 따로 주지 않으면 /dev/null이 되므로 파이프를 fd 3으로 넘긴다.
    { sleep 60 & echo $! > "$T/sleep.pid"; wait; } |
        { exec 3<&0
          if [ "$USE_SETSID" = 1 ]; then
              # 새 세션의 첫 프로세스가 pid를 적고 훅으로 바뀐다. 그 pid가 프로세스 그룹 번호다.
              # shellcheck disable=SC2016  # 안쪽 bash가 펼친다
              setsid -w bash -c 'echo $$ > "$1"; exec bash .githooks/pre-push' _ "$T/hook.pid" <&3 3<&- >"$T/out" 2>"$T/err" &
          else
              bash .githooks/pre-push <&3 3<&- >"$T/out" 2>"$T/err" &
              echo $! > "$T/hook.pid"
          fi
          wait "$!"; echo $? > "$T/direct-rc"; }
) &
bg=$!
i=0
while [ ! -s "$T/direct-rc" ] && [ "$i" -lt 200 ]; do sleep 0.1; i=$((i + 1)); done
if [ -s "$T/direct-rc" ]; then
    rc=$(cat "$T/direct-rc")
else
    rc=timeout
    hp=$(cat "$T/hook.pid" 2>/dev/null)
    if [ -n "$hp" ] && [ "$USE_SETSID" = 1 ]; then
        kill -TERM -- "-$hp" 2>/dev/null
        i=0
        while kill -0 -- "-$hp" 2>/dev/null && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
        kill -KILL -- "-$hp" 2>/dev/null
    elif [ -n "$hp" ]; then
        kill_tree "$hp" TERM
    fi
fi
[ -s "$T/sleep.pid" ] && kill "$(cat "$T/sleep.pid")" 2>/dev/null
# 회수도 상한 안에서 한다. 5초 안에 끝나지 않으면 남은 것을 KILL한다.
i=0
while kill -0 "$bg" 2>/dev/null && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
kill -0 "$bg" 2>/dev/null && kill_tree "$bg" KILL
wait "$bg" 2>/dev/null
expect "pre-push 직접 실행: stdin을 기다리지 않고 HEAD를 넘긴다" "0|$c1 $REMOTE_STAGES index=unset" "$rc|$(cat "$REMOTE_CALLS")"

new_repo
git init -q --bare "$T/bare.git"
git -C "$R" remote add origin "$T/bare.git"
set_remote "$FAKE" 0
c1=$(git -C "$R" rev-parse HEAD)
git -C "$R" push -q origin work >/dev/null 2>"$T/err"; rc=$?
expect "pre-push 실제 git push: 보낸 sha를 넘긴다" "0|$c1 $REMOTE_STAGES index=unset" "$rc|$(cat "$REMOTE_CALLS")"
set_remote "$FAKE" 1
git -C "$R" commit -q --allow-empty -m two >/dev/null 2>&1
git -C "$R" push -q origin work >/dev/null 2>"$T/err"; rc=$?
expect "pre-push 실제 git push 원격 rc 1: push가 막힌다" "1|$c1" "$((rc != 0))|$(git -C "$T/bare.git" rev-parse work)"

echo "githooks 시험: 통과 ${PASSED}개, 실패 여부 $FAILED" >&2
exit "$FAILED"
