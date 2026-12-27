# Git 훅

훅은 `.githooks/`에 있다. 새 clone에서 `bash scripts/dev-setup.sh`를 한 번 실행하면 `core.hooksPath`가 `.githooks`로 정해진다. 이 설정은 clone의 공용 설정이라 그 clone의 모든 worktree가 함께 쓰고, 각 worktree는 자기 checkout의 `.githooks`를 돌린다. 훅이 켜져 있지 않으면 `scripts/check.sh`가 경고한다.

훅에는 끄는 스위치가 없다. `--no-verify`나 `core.hooksPath` 변경으로 훅을 건너뛰지 않는다. 훅이 막으면 원인을 고친다.

## pre-commit

빠른 검사만 한다. 검사 목록의 정본은 `.githooks/pre-commit`의 `CHECKS` 배열이다.

| 검사 | 하는 일 | 정본 |
|---|---|---|
| M.1 | 진행 중인 merge를 커밋하면 아래 merge 커밋 판정으로 허용 여부를 본다 | `scripts/lib/merge-policy.sh` |
| A.2 | 커밋 대상에 `.rs`가 있으면 `scripts/check.sh fmt`. [원격 검사](#원격-검사)를 설정했으면 원격에서 돈다 | `scripts/check.sh` |
| A.3 | 커밋 대상 중 셸 자산(`.sh`, 셸 shebang 파일)을 shellcheck로 검사하고, macOS bash 3.2가 잘못 읽는 `$이름` 바로 뒤 ASCII 밖 글자가 없는지 본다. shellcheck가 없어 판정하지 못해도 커밋을 막는다 | `scripts/check-shell-assets.sh` |

## pre-merge-commit

`git merge`가 merge 커밋을 만들기 직전에 merge 커밋 판정을 한다. fast-forward merge에는 돌지 않는다. 충돌을 풀고 `git commit`으로 만드는 merge 커밋은 pre-commit의 M.1이 같은 판정으로 본다.

## merge 커밋 판정

허용하는 방향은 tasty [브랜치 전략](https://github.com/tasty-terminal/tasty/blob/develop/docs/dev-guide/branching.md)의 "merge 커밋을 허용하는 경우"다. 판정 조건의 정본은 `scripts/lib/merge-policy.sh`의 `merge_commit_allowed`다(tasty와 같은 파일). CI는 merge 커밋을 보지 않는다.

## pre-push

push 전에 아래 단계를 `scripts/check.sh`로 돌린다. 앞 단계가 실패해도 뒤 단계를 모두 돌린다. 단계 목록의 정본은 `.githooks/pre-push`다. [원격 검사](#원격-검사)를 설정했으면 cargo를 쓰는 단계(B.1·B.3·B.4·B.6·B.7)는 원격에서 돌고, 나머지(B.2·B.5·B.8)는 늘 로컬에서 돈다.

| 단계 | 명령 |
|---|---|
| B.1 | `scripts/check.sh fmt` |
| B.2 | `scripts/check.sh shell` |
| B.3 | `scripts/check.sh no-tasty-deps` (Python 3이 PATH에 있어야 한다: `python3` 또는 `python`) |
| B.4 | `scripts/check.sh p2p-isolation` (Python 3이 PATH에 있어야 한다) |
| B.5 | `scripts/check.sh no-hidden-constants` (Python 3이 PATH에 있어야 한다) |
| B.6 | `scripts/check.sh lint` |
| B.7 | `scripts/check.sh check` |
| B.8 | `scripts/check.sh no-process-spawn` (Python 3이 PATH에 있어야 한다) |

- 시험(`cargo test`)은 돌리지 않는다. 실제 `ssh`·포트를 쓰는 시험이 있어 환경에 따라 실패할 수 있다. [CI](ci.md)는 버전 태그 push와 수동 실행에서만 세 OS로 시험을 돌린다. 개발 중에는 `bash scripts/check.sh test`로 직접 돌린다.
- release 프로필로 빌드하는 단계가 없어 태그 push에서도 단계가 같다.
- 검사 명령에는 git이 훅에 넘기는 저장소 변수(`git rev-parse --local-env-vars`)를 지우고 넘긴다.

### 로그

단계별 출력은 `$(git rev-parse --git-path hook-logs)/pre-push.<임의>/` 아래 `<단계>.log`에 남는다. 실패한 단계는 마지막 60줄과 로그 경로를 화면에 보여 준다. `summary.log`에 단계별 결과와 걸린 시간이 있다.

## 원격 검사

cargo를 쓰는 훅 단계를 다른 머신에서 돌릴 수 있다. git 설정에 원격 검사 명령의 경로를 적는다.

```sh
git config tasty-net.remoteCheck /path/to/remote-check
```

- 설정은 clone의 git 설정이라 레포에 들어가지 않는다. `core.hooksPath`처럼 그 clone의 모든 worktree가 함께 쓰고, 전역 설정(`git config --global`)에 적어도 읽힌다.
- 키가 없으면 모든 단계가 로컬에서 돈다. 키가 있는데 값을 읽거나 경로로 풀지 못하면(빈 값 포함) 로컬로 넘어가지 않고 판정 불가로 막는다.
- 훅은 명령을 `<명령> <sha> <단계…>`로 한 번 부른다. 단계는 `scripts/check.sh`의 단계 이름이다. 명령은 그 커밋에서 단계마다 `scripts/check.sh <단계>`를 돌리면 된다. 커밋이 아직 push되지 않았을 수 있으므로 명령이 커밋을 원격 머신으로 옮겨야 한다.
- pre-commit A.2는 커밋 대상(인덱스)의 트리로 ref 없는 임시 커밋 객체를 만들어(부모는 HEAD, 첫 커밋이라 HEAD가 없으면 부모가 없다) 그 sha와 `fmt`를 넘긴다. 커밋마다 원격 호출이 한 번 는다(커밋 대상에 `.rs`가 있을 때만).
- pre-push는 git이 stdin으로 주는 ref 줄의 local sha마다 한 번 부른다. 같은 sha는 한 번만, 지우는 push는 넘기지 않는다. 인자 없이 직접 실행하면 stdin을 읽지 않고 HEAD를 넘긴다.
- 판정은 명령의 종료 코드로 한다. 0은 통과, 1은 실패다. 그 밖의 코드(연결 실패, 실행 못 함 등)는 판정 불가로 보고 커밋·push를 막는다.
- 명령이 그 sha에서 단계를 실제로 돌리고 결과를 종료 코드로 돌려줄 책임은 설정한 사람에게 있다. 검사 없이 0을 돌려주면 그 단계는 검사되지 않는다. 브랜치 push에서는 CI가 돌지 않아 훅이 유일한 자동 검사이고, 그 커밋을 CI가 검사하는 것은 버전 태그 push나 수동 실행 때다.
- 판정과 인자 처리의 정본은 `scripts/lib/remote-check.sh`, 갈래별 동작은 `scripts/test-githooks.sh`(`scripts/check.sh shell`이 돌린다)다. 훅 시험은 로컬 pre-push의 B.2(`scripts/check.sh shell`)와 CI의 Linux 잡(`repo-checks`, 버전 태그 push와 수동 실행)에서 돈다.

## 알려진 한계

tasty 훅과 같은 동작이다.

- pre-commit의 A.2(원격 검사를 설정하지 않았을 때)·A.3은 커밋 대상 파일 이름을 인덱스에서 가져오지만 검사는 작업 트리의 파일 내용으로 한다. 파일 일부만 스테이징하면 커밋될 내용이 아니라 작업 트리의 내용이 검사된다. 그래서 인덱스에 남은 오류를 놓치거나, 작업 트리에만 있는 오류로 커밋이 막힐 수 있다. 부분 스테이징을 했으면 커밋한 뒤 `bash scripts/check.sh fmt`·`bash scripts/check.sh shell`로 다시 본다.
- A.3은 커밋 대상 경로 목록을 공백으로 나눠 넘긴다. 공백이 든 경로의 셸 파일은 제대로 검사되지 않는다. 셸 파일 이름에 공백을 쓰지 않는다.
- 원격 검사를 설정하지 않은 pre-push와, 설정했을 때의 로컬 단계(B.2·B.5·B.8)는 git이 넘기는 push 대상 ref가 아니라 지금 checkout된 작업 트리를 검사한다. 체크아웃하지 않은 다른 브랜치를 push하거나, 커밋하지 않은 수정이 작업 트리에 있으면 실제로 보내는 커밋과 다른 내용이 검사된다. push할 브랜치를 checkout하고 작업 트리가 깨끗한 상태에서 push한다. 브랜치 push에서는 CI가 돌지 않으므로 여기서 놓친 것은 버전 태그 push나 수동 실행 때에야 CI에서 드러난다.

