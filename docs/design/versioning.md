# 버전·호환 규칙

## 크레이트 버전

- 모든 크레이트가 workspace 버전 하나(`[workspace.package] version`)를 같이 쓴다. 크레이트끼리 서로의 판을 맞출 일이 없어지고, tasty는 태그 하나로 모든 크레이트를 고정한다.
- semver를 따른다. 1.0 전에는 공개 API를 깨는 변경이면 minor를, 그 밖은 patch를 올린다. 1.0부터는 표준 semver다.
- crates.io에 올리지 않는다. 모든 크레이트에 `publish = false`를 둔다. 올리기로 하면 이 문서를 먼저 고친다.

## 태그와 브랜치

- 브랜치는 git-flow(`develop`·`release`·`main`)이고 tasty의 `docs/dev-guide/branching.md`와 같다. 이 레포의 차이는 레포 기반 작업이 `docs/dev-guide/branching.md`에 적는다.
- 태그 형식은 `v<semver>`(예: `v0.1.0`)이고 `main`의 버전 커밋에만 붙인다.
- tasty 전환 태그(tasty가 이 레포 크레이트로 옮겨 가며 고정하는 태그)는 모바일 cross check(`aarch64-linux-android`·`x86_64-linux-android`, NDK API 29, [모바일](mobile.md#모바일-cross-check))가 통과한 커밋에만 붙인다. tasty-android 앱은 따로 태그를 받지 않고 같은 태그의 `rev`를 쓰기 때문이다(tasty-android의 요구).
- `embedded-ssh`가 기본 feature에 든(내장 폴백을 켠) 릴리스의 태그는 [내장 폴백 활성 기준](done-criteria.md#내장-폴백-활성-기준)을 채운 커밋에만 붙인다.
- 태그 조건(위 두 줄)의 판정 커밋은 태그를 붙일 버전 커밋이다. [동작 수준 기준](done-criteria.md#판정-규칙)의 "S는 `develop`의 커밋"은 tasty 전환 판단에만 쓴다. 일반 릴리스는 `release`에, hotfix는 태그 없이 `main`에 push한 버전 커밋에서 수동 실행한 CI로 판정한다.
- 태그 push 순서(hotfix를 포함한 모든 태그): 버전 커밋을 먼저 push하고, 그 브랜치에서 `ci.yml`과 `rendezvous.yml`을 수동 실행한다(`workflow_dispatch`). 그 커밋의 두 실행(모바일 cross check 포함)이 모두 success인 것을 본 뒤에 태그를 push한다. 태그 push가 같은 커밋에서 CI를 다시 돌린다. 브랜치 push로는 CI가 돌지 않는다(사용자 결정 2026-12-27, [CI](../dev-guide/ci.md)). 버전 커밋과 태그를 한 번에 push하지 않는다. tasty 전환 태그 뒤의 태그도 같으므로 모든 태그가 모바일 cross check를 통과한 커밋에 붙는다.

## tasty가 쓰는 방식

- git 의존 + `rev` 고정: `tasty-net-transport = { git = "https://github.com/tasty-terminal/tasty-network", rev = "<태그가 가리키는 커밋 sha>" }`. 태그 이름은 옮겨질 수 있으므로 `rev`로 고정하고 옆 주석에 태그 이름을 적는다.
- 로컬 개발은 Cargo의 `[patch."https://github.com/tasty-terminal/tasty-network"]`로 이 레포 checkout 경로를 연결한다. 이 패치는 커밋하지 않는다(개인 `.cargo/config.toml` 등에 둔다).
- tasty가 여러 크레이트를 쓰면 모두 같은 `rev`를 쓴다.

## 와이어 버전과 크레이트 버전

- 와이어 버전은 handshake의 `proto`다. 지금 2([handshake v2](handshake.md)). 크레이트 버전과 따로 움직인다.
- `proto`는 handshake나 프레임 형식이 호환되지 않게 바뀔 때만 올린다. 기능 추가는 `caps`로 협상한다.
- `proto`를 올리는 릴리스는 크레이트 minor(1.0 뒤에는 major)도 올린다.
- 토폴로지 메시지의 형식 변경은 새 capability 이름(예: `net.topology.v2`)으로 낸다.
- 예외: 첫 태그 전의 형식 변경은 이름을 유지한다. 엣지의 `link_id` 필수화와 `transport` 값 정리(`p2p_direct`·`p2p_relay` → `p2p_udp`)가 그렇다. 아직 태그된 판을 쓰는 소비자가 없고 마이그레이션을 지원하지 않으므로(사용자 결정 2026-11-27) 옛 형식을 함께 받을 이유가 없다. 첫 태그 뒤의 형식 변경부터 새 이름으로 낸다.
- rendezvous 조정 프로토콜은 따로 번호를 가진다. `hello.proto`(지금 1)와 서버 ALPN `tasty-rendezvous/1`이 같이 움직인다. 서버가 모르는 `proto`는 종료 코드 `unsupported_proto`로 닫는다([rendezvous](rendezvous.md#메시지)). 마이그레이션 미지원 정책(사용자 결정 2026-11-27)대로 서버는 한 번에 한 판만 받는다. 판을 올릴 때는 서버와 기기를 함께 올린다.
- `hello.credential`과 종료 코드 7은 조정 프로토콜 번호를 올리지 않는다. 자격이 없으면 키를 보내지 않으므로 옛 서버가 받는 바이트가 그대로이고, 옛 서버는 모르는 필드를 버린다. 자격을 요구하는 서버만 새 코드를 보내며, 코드 7을 모르는 옛 기기는 그 서버에 등록할 수 없다.
- 페어링 규약은 따로 번호를 가진다: 초대의 `version`(지금 1), 메시지의 `v`(지금 1), 저장 레코드의 판(지금 1). 초대에 새 필드를 더하는 것은 확장(TLV)으로 하고 판을 올리지 않는다. 기존 필드의 뜻이나 자리를 바꾸면 `version`을, 승인 교환의 순서나 `proof` 계산을 바꾸면 `v`와 HMAC의 이름표(`tasty-pair/1`)를 올린다([페어링](pairing.md)).
- 펀칭 프로브의 STUN 속성(`TASTY-PUNCH`)과 기기 사이 ALPN `tasty-net/2`는 위 두 번호에 묶인다. 프로브 형식을 바꾸면 조정 프로토콜 번호를 올린다.

## 구버전 peer와의 호환 범위

| 상대 | 결과 |
|---|---|
| 같은 `proto`(2)의 다른 크레이트 버전 | 연결된다. 모르는 `caps`는 무시한다 |
| `proto` 1(지금 tasty), SSH | 연결되지 않는다. 받는 쪽이 v2면 거절 ACK `legacy_protocol`, dialer가 v2면 로컬 오류 `PeerTooOld`([handshake v2](handshake.md) "구버전 처리") |
| `proto` 3 이상, SSH | 연결되지 않는다. 거절 ACK `unsupported_protocol`(ACK에 자기 `proto`를 싣는다) |
| `proto`가 다른 P2P | ALPN이 달라 기기 사이 QUIC/TLS 협상에서 실패한다. 앱 스트림이 열리지 않으므로 ACK도 사유도 없다. dialer는 로컬 오류 `P2pConnectError::AlpnMismatch`로 받고 다시 걸지 않는다. 받는 쪽은 소비자에게 알리지 않는다(로그만). 소비자는 이 오류를 "상대와 프로토콜 판이 다르다, 양쪽을 업데이트하라"는 안내로 바꾼다. 지금 P2P는 tasty에 없으므로 이 경우는 `proto` 3 이후에만 생긴다 |

## 의존 고정

- P2P의 QUIC ALPN(`tasty-net/2`)은 `proto`와 같은 숫자를 쓴다. `proto`를 올리면 ALPN도 바꾼다. ALPN이 다르면 와이어 버전을 읽을 길이 없으므로 P2P 쪽 호환 판정은 위 표의 ALPN 행이다.
- Rust 최소 판: workspace의 `rust-version`은 의존 그래프 전체의 최솟값보다 낮게 적지 않는다. 재는 방법은 `cargo metadata --locked --format-version 1`의 `packages[].rust_version` 가운데 workspace 멤버(값을 상속하므로)를 뺀 최댓값이다. 지금 값 1.89는 demo의 dev 의존 russh 0.65.4와 russh를 거쳐 들어오는 pageant 0.2.5·aes 0.9.4의 선언에서 왔다. 그다음은 `sha2` 0.11.2(1.88)다. identity가 iroh-base를 걷어내고 `ed25519-dalek` 3.0.0(1.85)을 직접 쓰면서 iroh 1.5.0의 1.91은 빠졌다. p2p 크레이트가 quinn 0.11.12(`rust-version = "1.85"`)·rustls 0.23.46(1.71)·socket2 0.6.5·getrandom 0.4를 더한 뒤 다시 재도 최댓값은 1.89 그대로다(quinn 문서의 "최소 1.74.1"은 옛 판의 값이라 쓰지 않는다). 그 판에서 `cargo +1.89 check --workspace --all-targets --locked`가 통과한다. 낮출 수 있어도 고정 툴체인(`rust-toolchain.toml`)을 바꾸는지는 레포 기반 작업이 정한다.
- iroh 계열 의존은 두지 않는다(사용자 결정 2026-11-27). 앞선 설계의 iroh `=1.5.0` 고정과 relay 이미지 `n0computer/iroh-relay:v1.5.0` 고정은 없앤다.
- `quinn`·`rustls`는 `=`로 정확히 고정한다. 둘 다 1.0 전 판(0.x)이라 minor 안에서도 API·동작이 바뀔 수 있고, raw public key처럼 쓰는 곳이 적은 경로에 기대기 때문이다. 올릴 때는 [P2P](p2p.md)의 API 서술(raw public key 설정, grease 설정, 경로 이동, keepalive)을 새 판으로 다시 확인하고 같은 커밋에서 고친다. `tokio`는 semver 범위로 둔다(`Cargo.lock`이 고정한다).
- rendezvous 서버 이미지는 이 레포가 빌드한다. 서버와 기기 크레이트는 같은 workspace 버전이다. 외부 서버 이미지를 고정할 일은 없다.
- `Cargo.lock`을 커밋하고 검사는 `--locked`로 한다.

### 새 판 게시 2주 규칙

이 규칙의 정본은 이 절이다. 다른 문서는 이 절을 가리킨다.

- 보는 것: `Cargo.lock`에 새로 잠그는 판(간접 의존 포함)의 crates.io 게시일. 그 판이 게시된 지 2주가 지나야 잠근다.
- 재는 때: 판을 잠그는 커밋, 그리고 태그를 붙이는 버전 커밋. 버전 커밋에서는 그 커밋의 `Cargo.lock` 전체를 다시 잰다.
- 예외:
  - 보안 공지를 해결한 판. 기다리지 않고 잠근다. 예외 표에 공지 ID를 적는다.
  - 태그 판정 기준 sha S([동작 수준 기준](done-criteria.md#판정-규칙))의 증거를 만든 판. 태그 시점에 다른 판으로 다시 잠그면 S의 증거를 처음부터 다시 만들어야 하기 때문이다.
- 예외로 둔 판은 아래 표에 적는다(판, 게시일, 2주가 되는 날, 근거 한 줄). 게시일은 UTC 날짜다.

첫 태그 결정(2026-11-30): `v0.1.0`은 S = `3caf273a`의 `Cargo.lock` 그대로 태그한다. 그래서 `russh` 0.65.4의 앞선 조건("태그가 2026-12-05 전이면 판 커밋에서 다시 정한다", [SSH 백엔드](ssh-backends.md#의존-사실))은 이 결정으로 닫혔다.

v0.2.0은 이 표의 판을 바꾸지 않고 태그한다(판정 커밋은 v0.2.0 버전 커밋). v0.1.0 뒤 SFTP 단계가 `russh-sftp` 4.0.0과 그 간접 의존 16판을 더했고, 그 가운데 2주가 안 된 판은 `russh-sftp` 하나라 아래 표에 더했다. 표의 줄은 2주가 지나도 이력으로 남긴다.

v0.3.0도 이 표의 판을 바꾸지 않고 태그한다(판정 커밋은 v0.3.0 버전 커밋). v0.2.0 뒤 `Cargo.lock`의 외부 판은 바꾸지 않았다.

v0.3.1도 이 표의 판을 바꾸지 않고 태그한다(판정 커밋은 v0.3.1 버전 커밋). v0.3.0 뒤 `Cargo.lock`의 외부 판은 바꾸지 않았다.

| 판 | 게시일 | 2주가 되는 날 | 근거 |
|---|---|---|---|
| `curve25519-dalek` 5.1.0 | 2026-11-29 | 2026-12-13 | 보안 공지 해결판(RUSTSEC-2026-0620) |
| `sha2` 0.11.2 | 2026-11-25 | 2026-12-09 | S 판정에 쓴 판 |
| `toml` 1.2.3+spec-1.1.0 | 2026-11-25 | 2026-12-09 | S 판정에 쓴 판 |
| `toml_parser` 1.1.7+spec-1.1.0 | 2026-11-25 | 2026-12-09 | S 판정에 쓴 판 |
| `hashbrown` 0.17.2 | 2026-11-22 | 2026-12-06 | S 판정에 쓴 판 |
| `russh` 0.65.4 | 2026-11-21 | 2026-12-05 | S 판정에 쓴 판 |
| `russh-sftp` 4.0.0 | 2026-11-21 | 2026-12-05 | v0.2.0 판정 증거를 만든 판. `russh` 0.65.4와 함께 게시된 짝([SSH 백엔드](ssh-backends.md#의존-사실)) |
| `cc` 1.11.3 | 2026-11-20 | 2026-12-04 | S 판정에 쓴 판 |
| `pin-project-lite` 0.2.18 | 2026-11-19 | 2026-12-03 | S 판정에 쓴 판 |
| `rand_pcg` 0.10.3 | 2026-11-18 | 2026-12-02 | S 판정에 쓴 판 |
| `nix` 0.31.4 | 2026-11-17 | 2026-12-01 | S 판정에 쓴 판 |
| `bytes` 1.12.2 | 2026-11-17 | 2026-12-01 | S 판정에 쓴 판 |
| `zeroize` 1.9.2 | 2026-11-17 | 2026-12-01 | S 판정에 쓴 판 |

## CHANGELOG

- 레포 루트에 `CHANGELOG.md`를 둔다. 태그마다 절 하나, 그 안에 "Wire"(와이어·`proto`·`caps` 변화)와 "API"(공개 API 변화)를 나눈다. tasty가 `rev`를 올릴 때 이 두 칸만 보면 된다.
- 첫 릴리스 태그를 준비하는 작업이 파일을 만든다.
