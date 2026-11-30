# git 훅의 cargo 단계를 원격 검사 명령에 넘긴다. pre-commit 과 pre-push 가 같이 쓴다.
# 설정과 판정: docs/dev-guide/git-hooks.md#원격-검사
# shellcheck shell=bash

# git 설정 tasty-net.remoteCheck 의 명령 경로를 찍는다. 키가 없으면 빈 값을 찍고 0 이다.
# 키가 있는데 읽거나 경로로 풀지 못하면(빈 값 포함) 판정 불가로 2 를 돌려준다. 그때 로컬 실행으로 넘어가지 않는다.
remote_check_command() {
    local raw cmd_path rc=0
    raw=$(git config --get tasty-net.remoteCheck) || rc=$?
    if [ "$rc" -eq 1 ]; then return 0; fi
    if [ "$rc" -ne 0 ]; then
        echo "판정 불가: 설정 tasty-net.remoteCheck를 읽지 못했습니다(git config 종료 코드 $rc)." >&2
        return 2
    fi
    rc=0
    cmd_path=$(git config --path --get tasty-net.remoteCheck) || rc=$?
    if [ "$rc" -ne 0 ] || [ -z "$cmd_path" ]; then
        echo "판정 불가: 설정 tasty-net.remoteCheck의 값('$raw')을 명령 경로로 풀지 못했습니다(종료 코드 $rc)." >&2
        return 2
    fi
    printf '%s\n' "$cmd_path"
}

# 원격 검사 명령을 "<명령> <sha> <단계…>"로 한 번 부르고 그 종료 코드로 판정한다.
# 0 통과, 1 실패, 2 판정 불가(명령의 종료 코드가 0·1 밖: 연결 실패, 실행 못 함 등). 판정 불가는 통과가 아니다.
# git 이 훅에 넘기는 저장소 변수(GIT_DIR·GIT_INDEX_FILE 등)는 지우고 넘긴다.
remote_check_run() {
    local cmd=$1 rc=0
    shift
    (
        for v in $(git rev-parse --local-env-vars); do unset "$v"; done
        exec "$cmd" "$@"
    ) || rc=$?
    case "$rc" in
        0) return 0 ;;
        1) return 1 ;;
    esac
    echo "판정 불가: 원격 검사 명령($cmd)이 종료 코드 ${rc}로 끝났습니다(0 통과·1 실패 밖). 통과로 보지 않습니다." >&2
    return 2
}

# 인덱스(커밋 대상)의 트리로 ref 없는 임시 커밋 객체를 만들고 그 sha 를 찍는다. 부모는 HEAD 다(첫 커밋이면 없다).
# pre-commit 안에서 부르면 git 이 넘긴 GIT_INDEX_FILE 의 인덱스를 쓴다.
remote_check_staged_commit() {
    local tree
    local -a parent=()
    tree=$(git write-tree) || return 1
    if git rev-parse -q --verify HEAD >/dev/null; then parent=(-p HEAD); fi
    git commit-tree "$tree" ${parent[@]+"${parent[@]}"} -m "pre-commit: staged tree for the remote check" </dev/null
}
