# "제대로 동작하는 수준" 기준

사용자 결정(2026-11-27): tasty 본체에서 네트워크 코드를 걷어내는 일은 이 라이브러리가 제대로 동작하는 수준일 때 시작한다. 이 문서가 그 수준의 판정 기준이다. 기준이 모두 충족되면 판정 기록을 넘기고, tasty 전환은 그 뒤에 정한다.

각 항목은 시험이나 CI 잡 이름을 가리킨다. 무엇을 확인하는지는 한 줄 요약만 적고, 정확한 조건은 시험 파일이 정본이다. 시험 이름을 바꾸면 같은 커밋에서 이 표를 고친다.

## 기준

| # | 항목 | 판정 대상 | 확인하는 것(요약) | 증거 형태 |
|---|---|---|---|---|
| D1 | 세 OS CI | `.github/workflows/ci.yml`의 실행 하나: fmt 잡, clippy·test 잡 × `ubuntu-latest`·`macos-latest`·`windows-latest`. clippy·test 잡은 검사 단계 `p2p-example-pair`도 부른다 | workspace 전체 fmt·clippy(`-D warnings`)·test 통과, P2P 예제 두 프로세스가 서버를 거쳐 붙어 echo함([CI와 시험 환경](testing.md#크레이트-단독)) | CI 실행 ID, 잡별 결론, 단계 결론 |
| D2 | SSH 정방향 attach | `crates/tasty-net-demo/tests/ssh_attach.rs`의 `connect_and_echo`, `reconnect_after_tunnel_kill`, `reconnect_after_server_restart`, `wrong_token_is_rejected_without_retry` (세 OS) | 별도 OS 프로세스 두 개가 실제 `ssh` 터널로 연결·끊기·재연결하고, 틀린 토큰은 재시도 없이 끝남 | D1 실행의 잡 로그에서 시험마다 `test <이름> ... ok` 줄과 `sshd=` 줄 |
| D3 | SSH 역할 반전 attach | `crates/tasty-net-demo/tests/ssh_reverse_attach.rs`의 `reversed_holder_echo`, `reconnect_after_tunnel_kill`, `refused_proposal_stops_without_retry`, `self_attach_is_rejected` (세 OS) | SSH를 띄운 쪽이 아닌 쪽이 holder가 되고, 터널이 끊기면 SSH를 띄운 쪽이 복구함 | D2와 같음 |
| D4 | P2P(quinn) 연결 | (a) `tasty-net-p2p`의 `tests/punch.rs`·`tests/lifecycle.rs`·`tests/two_process.rs`와 `tasty-net-rendezvous`의 `tests/server.rs`([CI와 시험 환경](testing.md#시험-목록-요약-정확한-조건은-시험-파일이-정본)) (세 OS). (b) `tasty-net-transport`의 `tests/p2p_adapter.rs` (세 OS). (c) `crates/tasty-net-demo/tests/p2p_attach.rs`의 `p2p_attach_echo`, `unpaired_peer_is_refused`, `bulk_transfer_matches_bytes` (세 OS) | (a) 프로세스 안 서버와 모의 NAT에서 NAT 조합별 펀칭·실패 사유(서버에 닿는 UDP 막힘과 닿지 않는 막힘을 따로), 정책(꺼짐, 다른 서버로 나간 패킷 0, 페어링 거절, 자기 연결, 펀칭 세션 밖 QUIC 거절), 취소·기한 경로, 재연결·TLS 단계 정지·서버 한계값 불일치·keepalive·주소 바뀜의 비대칭·상태 기계, 서버의 중계 없음·프레임 경계·광고 주소, 두 프로세스 연결. (b) 어댑터 위 채널 계약. (c) 별도 OS 프로세스 두 개의 transport 위 P2P 링크 | D1 실행의 잡 로그에서 시험마다 `ok` 줄 |
| D5 | rendezvous 서버 동작 | (a) `.github/workflows/rendezvous.yml`의 `rendezvous-check` 잡. (b) 원격 빌드 환경에서 `rendezvous/container-check.sh` 실행: 이 레포가 빌드한 서버 이미지를 띄우고 같은 망의 두 기기(또는 같은 머신의 두 프로세스)가 `p2p_peer` 예제로 붙음 | (a) 예시 설정으로 서버가 뜨고 주·보조 포트가 STUN에 응답하며 설정값 조회가 동작함. (b) 실제 서버 프로세스로 소개받아 직접 연결되고 서버가 기기 사이 패킷을 받지 않음 | (a) CI 실행 ID. (b) 스크립트 종료 코드, `rendezvous-check result=ok` 줄, 예제의 연결 정보 출력(경로·주소쌍·서버), 실행 sha. 다른 망 확인은 D5에 넣지 않는다(P1) |
| D6 | 원격 빌드 환경 전체 시험 | 같은 sha에서 `cargo test --workspace --locked` | CI와 다른 환경에서도 전체 시험 통과 | 종료 코드. 로그는 레포 밖 작업 보고에 둔다([CI와 시험 환경](testing.md): 그 환경의 위치는 이 레포에 적지 않는다) |
| D7 | tasty 의존 없음 | CI 단계 `no-tasty-deps`(`scripts/check-no-tasty-deps.sh`) | `cargo metadata`에서 tasty 레포를 가리키는 git 의존과, `manifest_path`가 이 workspace 루트 밖인 path 의존이 모두 0개(이 workspace 안의 path 의존은 제외) | D1 실행의 단계 결론 |
| D8 | P2P 크레이트 격리·단독 실행 | CI 단계 `p2p-isolation`(`scripts/check.sh p2p-isolation`)과 `cargo test -p tasty-net-p2p --locked`·`cargo test -p tasty-net-rendezvous --locked` 단독 실행 (세 OS) | 두 크레이트의 workspace 안 의존이 identity(와 p2p → rendezvous)뿐이고, 각 크레이트가 단독으로 시험을 통과함([크레이트 구성](crates.md#p2p-크레이트-격리)) | D1 실행의 단계 결론과 단독 실행 잡 로그 |
| D9 | 연결 목록 | [CI와 시험 환경](testing.md#연결-목록-시험)의 `connection_table_reports_ssh_forward`, `connection_table_reports_ssh_role_reversed`, `connection_table_reports_p2p`, `both_ends_produce_matching_local_links`, `mixed_holders_on_one_tunnel`(demo), `both_ends_report_one_edge`, `parallel_attaches_to_one_workspace_stay_apart`, `ends_with_different_exposure_merge_into_one`(topology), `history_is_capped`, `closed_entries_are_capped`, `event_queue_reports_lag`, `ids_are_stable_and_never_reused`, `redialer_follows_settings` (세 OS) | 연결 목록이 세 경로 각각에서 기기·경로·방향·주소 구간·서버·상태·전이 원인을 맞게 보고하고, 재연결은 새 ID가 옛 ID를 가리키며, 한 링크는 양 끝이 같은 `link_id`로 보고해 엣지 하나임([전송 추상화](transport.md#연결-목록)) | D1 실행의 잡 로그에서 시험마다 `ok` 줄 |
| D10 | 설정값 노출 | `settings_list_matches_query`(p2p, rendezvous, transport, identity, topology, ssh), `defaults_match_design_tables`(같은 범위), `dependency_defaults_match_source`·`dependency_setters_are_covered`·`dependency_settings_are_applied`·`connection_reports_applied_settings`(p2p), `ssh_connection_reports_applied_sources`·`an_accepted_entry_shows_where_each_value_came_from`(transport), `applied_options_show_which_value_wins`(ssh), CI 단계 `no-hidden-constants`와 그 검사 자체의 시험(`scripts/check.sh no-hidden-constants`) | 설정 항목 전체와 조회 결과가 같고 출처가 맞으며, 코드 기본값의 단일 원천이 설계 표와 같고, 고정판의 공개 setter가 모두 표에 있고, 의존성 설정과 고정값이 실제로 들어가며, 연결별 출처(`server` 포함)가 맞고, 허용 목록 밖의 숨은 리터럴이 없음([CI와 시험 환경](testing.md#설정값-시험)). 대상은 P2P·rendezvous·transport·frame·identity·topology·ssh 크레이트이고(frame은 와이어 형식 값만 남는다), 그 밖의 크레이트는 규칙을 맞출 때 더한다 | D1 실행의 잡 로그와 단계 결론 |
| D11 | 모바일 target 빌드 검사 | D1과 같은 CI 실행의 `mobile-android`(ubuntu-latest + NDK)·`mobile-ios`(macos-latest) 잡에서 검사 단계 `mobile-check`와 정적 검사 단계 `no-process-spawn`(`mobile-android` 잡). 잡 구성은 [CI](../dev-guide/ci.md#모바일-cross-check) | `aarch64-linux-android`·`x86_64-linux-android`·`aarch64-apple-ios`·`aarch64-apple-ios-sim`에서 [모바일](mobile.md#모바일-cross-check) 표의 크레이트·feature 조합 가운데 판정 sha에서 "목록에 드는 때"를 채운 행 전체의 `cargo check --locked`가 성공하고, 모바일에서 컴파일되는 자리에 다른 프로그램 실행 코드가 없음. `tasty-net-ffi`가 있으면 Kotlin·Swift 생성 성공 | D1과 같은 CI 실행의 실행 ID, 잡별·단계별 결론 |

D11은 director 2931로 넣었다. 잡이 생기기 전에는 D11이 미실행이므로 미충족이다(아래 판정 규칙 3).

기준에 넣지 않은 것과 이유:

- 토폴로지: 지금 tasty에 없는 새 기능이고 전송 API에 영향을 주지 않는다. 단위 시험은 D1에 포함되어 돈다.
- 다른 망 사이의 펀칭 실험: [P2P](p2p.md#동작-수준-기준과의-관계)에 근거를 적었다. 아래 P1로 둔다.
- 내장 SSH 백엔드 attach 시험: tasty 전환은 데스크톱 동작을 시스템 ssh 백엔드로 옮기는 일이라 내장 백엔드와 무관하게 시작할 수 있다(director 2931). 아래 "모바일 공개 전 기준" E1로 둔다.

## 판정 규칙

1. 모든 증거는 한 커밋 sha(이하 S)에서 나온다. S는 `develop`의 커밋이다. 서로 다른 sha의 결과를 모으지 않는다.
2. 시험의 실행 상태(통과·실패·미실행)와 기준 판정(충족·미충족)을 따로 적는다.
3. 미실행은 통과가 아니다. 미실행인 항목은 미충족이다. SSH 시험(D2·D3)이 어느 OS에서든 OpenSSH sshd 대신 시험 전용 SSH 서버로 돈 경우([CI와 시험 환경](testing.md) "SSH 통합 시험의 sshd")는 그 시험의 결과를 그대로 쓴다(통과면 통과). 클라이언트는 그때도 시스템 `ssh`다. 로그의 `sshd=` 줄로 어느 쪽인지 남긴다. 두 서버가 모두 안 된 경우(`sshd=none`)는 미실행이 아니라 실패다.
4. 시험 소스에 이름이 있는지만으로 판정하지 않는다. 잡 로그에 그 시험의 `ok` 줄이 있어야 한다.
5. 판정 기록에 S, 각 항목의 증거 값, 실행 상태, 판정을 적는다. 미충족이면 남은 일을 적는다.

## 판정 기록

판정 작업이 아래 표를 채운다.

S = `3caf273a7151cbd480944f20a752014186ff2f4f`(develop). CI 실행은 `CI` 46313901135(두 번째 시도, 9잡 모두 success)와 `rendezvous` 46313901221이다. 잡 ID는 두 번째 시도의 것이다: fmt 141512462047, clippy·test ubuntu-latest 141512419677·macos-latest 141512454550·windows-latest 141512420752, 정적 검사 141512458893, mobile-android 141512421281, mobile-ios 141512466433, rendezvous-check 141506260982. "ok 줄"은 잡 로그의 `test <이름> ... ok` 줄 수이고, 세 값은 ubuntu·macOS·Windows 순서다. 따로 적지 않으면 `test` 단계(`scripts/check.sh test`)의 수다.

| # | 증거 값 | sha | 실행 상태 | 판정 |
|---|---|---|---|---|
| D1 | CI 46313901135: fmt 잡과 clippy·test 세 잡 success. 세 잡의 clippy·test·`p2p example pair` 단계 success(예제 쌍 줄 "통과: 서버 하나와 예제 두 개가 펀칭·연결·echo 뒤 모두 끝났다"). 잡 로그 전체의 ok 줄 2651·2647·2419, FAILED 0 | `3caf273a` | 통과 | 충족 |
| D2 | 네 시험의 ok 줄이 세 OS 모두 1·1·1. `reconnect_after_tunnel_kill`은 D3 파일에도 같은 이름이 있어 2·2·2(정의 2개). `sshd=` 줄은 세 OS 모두 `sshd=openssh`만(ssh_attach 30줄, 두 test 단계 합) | `3caf273a` | 통과 | 충족 |
| D3 | `reversed_holder_echo`·`refused_proposal_stops_without_retry`·`self_attach_is_rejected` 1·1·1, `reconnect_after_tunnel_kill`은 D2 행. `sshd=` 줄은 세 OS 모두 `sshd=openssh`만(ssh_reverse_attach 20줄, 두 test 단계 합) | `3caf273a` | 통과 | 충족 |
| D4 | (a) 파일 안 시험 전부의 ok 줄: `tests/punch.rs` 32/32, `tests/lifecycle.rs` 32/32, `tests/two_process.rs` 1/1, rendezvous `tests/server.rs` 34/34(세 OS 같음). (b) `tests/p2p_adapter.rs` 41/41(세 OS). (c) `p2p_attach_echo`·`unpaired_peer_is_refused`·`bulk_transfer_matches_bytes` 1·1·1 | `3caf273a` | 통과 | 충족 |
| D5 | (a) `rendezvous` 46313901221의 `rendezvous-check` 잡 141506260982 success, `rendezvous-check result=ok`. (b) 원격 빌드 환경 로그 RBUILD_RC=0, 스크립트 종료 코드 0, `rendezvous-check result=ok devices=same-host-processes path=host image=built peer=built sha=3caf273a7151cbd480944f20a752014186ff2f4f`. 연결 정보(대조·데이터 두 실행이 같은 꼴, 주소는 종류로 적는다): dialer `local=<지정 없는 주소>:<dialer 포트>`, `remote=<이 호스트의 사설 IPv4>:<listener 포트>`. listener `local=<이 호스트의 사설 IPv4>`, `remote=<이 호스트의 사설 IPv4>:<dialer 포트>`. 두 끝 모두 `server=<루프백>:<게시한 주 포트>`이고, 직접 연결의 상대 포트는 게시한 서버 포트와 다르다. 두 끝의 `local_reflexive`는 Docker 기본 브리지 주소다. 경로는 `via path=host`, 경로 판정은 `nat=Dependent mode=HostOnly`. `step=no-forward ok`(서버 수신 대조 19492 B, 데이터 19677 B, 상한 38984 B, 기기 사이 최소 196608 B) | `3caf273a` | 통과 | 충족 |
| D6 | 원격 빌드 환경 로그 RBUILD_RC=0, `cargo test --workspace --locked`. 시험 결과 58블록, 통과 1146, 실패 0 | `3caf273a` | 통과 | 충족 |
| D7 | 정적 검사 잡 141512458893의 `no-tasty-deps` 단계 success("패키지 259개 · workspace 안 path 11개 · git 0개 · 위반 0개", 자체 시험 30개 통과) | `3caf273a` | 통과 | 충족 |
| D8 | 같은 잡의 `p2p-isolation` 단계 success("대상 크레이트 2개 · workspace 크레이트 11개 · 위반 0개"). 세 clippy·test 잡의 단독 실행 단계 success: `cargo test -p tasty-net-p2p --locked` 통과 135·135·135, `cargo test -p tasty-net-rendezvous --locked` 통과 79·79·78, 실패 0 | `3caf273a` | 통과 | 충족 |
| D9 | 열세 시험 모두 ok 줄 1·1·1 | `3caf273a` | 통과 | 충족 |
| D10 | `settings_list_matches_query` 6·6·6(정의 6개), `defaults_match_design_tables` 7·7·7(정의 7개, 여섯 크레이트와 ffi), p2p 네 시험·`an_accepted_entry_shows_where_each_value_came_from`·`applied_options_show_which_value_wins` 1·1·1, `ssh_connection_reports_applied_sources` 1·1·0(아래 비고). 정적 검사 잡의 `no-hidden-constants` 단계 success(자체 시험 41개 통과, "위반 0개") | `3caf273a` | 통과(Windows의 한 시험은 컴파일 대상 밖) | 충족 |
| D11 | mobile-android 141512421281: `no-process-spawn`(위반 0개)·`mobile-check aarch64-linux-android`·`mobile-check x86_64-linux-android` 단계 success. mobile-ios 141512466433: `mobile-check aarch64-apple-ios`·`aarch64-apple-ios-sim` success. 네 target 모두 `scripts/mobile-crates.list` 10행이 통과, `MOBILE_CHECK_REQUIRE=1`. ubuntu clippy·test 잡의 `ffi bindgen (Linux)` 단계 success(Kotlin·Swift 생성) | `3caf273a` | 통과 | 충족 |

비고:

- `CI` 46313901135의 첫 시도에서 ubuntu clippy·test 잡(141506261412)이 `test` 단계에서 실패했다. 실패한 시험은 rendezvous `tests/server.rs`의 `every_socket_is_free_when_the_shutdown_returns`(`round 3: ... is free again: Address already in use`)다. 실패한 잡만 다시 돌렸고, 두 번째 시도에서는 그 시험을 포함해 통과했다. 위 표는 두 번째 시도의 잡이다.
- `ssh_connection_reports_applied_sources`가 든 transport `tests/ssh.rs`는 `#![cfg(all(unix, feature = "system-ssh"))]`라서 Windows에서는 컴파일되지 않는다. D10 행에는 세 OS 조건이 없어서, Linux·macOS의 ok 줄로 판정했다.

## P2P를 사용자에게 내놓기 전 기준

이 절은 tasty 전환 시작 판단에 쓰지 않는다. hub rendezvous 배포와 P2P 사용자 공개의 선행 조건이다.

| # | 항목 | 증거 형태 |
|---|---|---|
| P1 | hub rendezvous 배포 때 다른 망 사이 펀칭 실험으로 서버 설정 `punch_window`·`quic_handshake_timeout`과 기기 설정 `punch.probe_interval`의 기본값을 확정하고 반영. 망 조합별 성공률을 기록 | [P2P](p2p.md#결과-실험-뒤-채운다) 표, 반영 커밋 sha |

## 모바일 공개 전 기준

이 절은 tasty 전환 시작 판단에 쓰지 않는다. tasty-android 앱이 내장 SSH 백엔드로 원격에 붙는 기능을 사용자에게 내놓기 전의 조건이다(director 2931). 판정 규칙은 위와 같다(한 sha, `ok` 줄, 미실행은 미충족). 태그 조건으로 쓸 때의 판정 커밋은 [버전·호환](versioning.md#태그와-브랜치)을 따른다. E1의 시험은 두 백엔드를 함께 켠 빌드에서 돈다. 이 레포의 기본 조합(E1 전에는 `system-ssh`만)으로는 증거가 나오지 않으므로, E1을 판정할 CI 조합은 내장 SSH 백엔드 작업이 만든다([SSH 백엔드의 따로 정한 것](ssh-backends.md#따로-정한-것)).

| # | 항목 | 판정 대상 | 확인하는 것(요약) | 증거 형태 |
|---|---|---|---|---|
| E1 | 내장 SSH 백엔드 attach | `crates/tasty-net-demo/tests/ssh_attach.rs`·`ssh_reverse_attach.rs`의 D2·D3 흐름을 내장 백엔드로 도는 시험(이름 끝 `_embedded`, [SSH 백엔드 시험 목록](ssh-backends.md#시험-목록) "내장 백엔드 attach"), 같은 목록의 "폴백 선택", "`ssh -G` 대조"(`tasty-net-ssh-config` `tests/matches_openssh.rs`), "`ssh-keygen -F` 대조"(`tests/known_hosts_matches_openssh.rs`), "호스트 키" 시험. 적용 OS는 시험 계약대로다: 두 기준 클라이언트 대조는 Linux·macOS([비교 시험의 기준 클라이언트](ssh-backends.md#비교-시험의-기준-클라이언트), Windows는 대조를 돌리지 않는다), 나머지는 세 OS. 시험은 후속 작업(OpenSSH 해석 이식, 내장 SSH 백엔드)이 만들고, 시험 함수 이름은 그때 이 행에 적는다. 내장 백엔드 첫 커밋 묶음의 이름: attach는 `ssh_attach.rs`의 `connect_and_echo_embedded`·`reconnect_after_session_drop_embedded`·`reconnect_after_server_restart_embedded`와 `ssh_reverse_attach.rs`의 `reversed_holder_echo_embedded`·`reconnect_after_session_drop_embedded`, 거절 흐름은 `ssh_attach.rs`의 `wrong_token_is_rejected_without_retry_embedded`와 `ssh_reverse_attach.rs`의 `refused_proposal_stops_without_retry_embedded`·`self_attach_is_rejected_embedded`, 폴백 선택은 `tasty-net-ssh` `connector/embedded_tests.rs`의 `auto_falls_back_to_embedded_only_when_the_program_file_is_missing`·`embedded_forced_by_the_setting_is_configured`와 `backend.rs`의 발견 시험, 호스트 키는 `embedded/hostkey/tests.rs`. CI 조합은 clippy·test 잡의 `test, both SSH backends (E1)` 단계다 | D2·D3의 연결·끊기·재연결·거절 흐름이 OpenSSH 클라이언트 없이 내장 백엔드로 같게 돌고, 백엔드 선택과 설정·known_hosts 해석이 기준 클라이언트와 맞음 | D1 실행의 잡 로그에서 시험마다 `ok` 줄 |

## 내장 폴백 활성 기준

E1이 충족되기 전에는 `ssh.backend = auto`가 내장 백엔드로 떨어지는 폴백이 동작하는 빌드를 tasty 릴리스로 내지 않는다(director 2931). 그 폴백은 두 백엔드(`system-ssh`·`embedded-ssh`)가 함께 빌드되면 동작한다([선택 규칙](ssh-backends.md#선택-규칙)). 그래서 이 레포는 E1 전에 `embedded-ssh`를 기본 feature에 넣지 않고([SSH 백엔드 feature 계약](ssh-backends.md#2단계-내장-백엔드-이식-크레이트-뒤)), tasty도 E1 전에는 데스크톱 빌드에서 `embedded-ssh`를 켜지 않는다. 그 전의 tasty 전환 태그에서는 기본 빌드가 `system-ssh`만이므로 `auto`가 OpenSSH를 찾지 못하면 지금처럼 시스템 ssh 없음 오류로 끝난다([선택 규칙](ssh-backends.md#선택-규칙)).
