# 크레이트 구성

이 표가 크레이트 이름·경로·의존 방향의 정본이다. 다른 문서와 작업 계획은 이 표를 따른다. 이름을 바꾸려면 이 표를 먼저 고친다.

## 크레이트 표

| 크레이트 | 경로 | 가안 → 확정 | 맡는 것 | 이 레포 안 의존 |
|---|---|---|---|---|
| `tasty-net-frame` | `crates/tasty-net-frame` | 가안 그대로 | 프레임 코덱(`write_frame`·`read_frame`), `StreamTag`, 프레임 상한, heartbeat 상수, 읽기 실패 분류(`ReadFailure`), mesh 청크 분할·재조립, bulk 청크·mux 바이트 형식 | 없음 |
| `tasty-net-ssh` | `crates/tasty-net-ssh` | 가안 그대로 | 시스템 `ssh` 실행, `-L` 터널, 원격 포트 발견, 셸 감지, 취소, backoff, 리스너 판정, 자식 생성 훅. 후속 작업으로 내장(russh) 백엔드, 백엔드 선택, exec, SFTP가 더해진다(SFTP 읽기는 `sftp.rs`·`embedded/sftp.rs`·`system/sftp.rs`로, 쓰기는 `sftp/write.rs`로 들어갔다, [SSH 백엔드](ssh-backends.md)) | ssh-config(시스템 전용 빌드는 지시어 목록만 쓴다) |
| `tasty-net-ssh-config` | `crates/tasty-net-ssh-config` | 새로 정함(2026-11-27). OpenSSH 해석 이식 1단계가 `ssh_config` 해석으로 만들었고 2단계가 known_hosts 해석과 호스트 키 판정, `IdentityFile`·`CertificateFile` 펼침을 더했다 | OpenSSH 10.6p2의 `ssh_config` 해석과 known_hosts 해석을 옮긴 코드, 지시어 분류, 호스트 키 판정. 라이선스가 다른 유일한 크레이트다(아래 "라이선스", [SSH 백엔드](ssh-backends.md#openssh-해석-이식-크레이트)) | 없음 |
| `tasty-net-identity` | `crates/tasty-net-identity` | 가안 그대로 | 기기 키·기기 ID, 서명·검증, 연결 토큰, 권한 걸린 비밀 파일, TOFU 판정 | 없음 |
| `tasty-net-transport` | `crates/tasty-net-transport` | 가안 그대로 | 전송 trait, 논리 채널, handshake v2, 역할, bulk 자격, 요청 채널, heartbeat 송수신, SSH 정방향·역할 반전 전송, 메모리 전송, P2P 어댑터(`tasty-net-p2p`의 스트림 → `RawChannel`, 연결 공유), 세 경로를 모은 연결 목록([전송 추상화](transport.md#연결-목록)). `P2pCloseReason`은 p2p의 것을 다시 내보낸다 | frame, ssh(내부 feature `ssh`가 켜질 때만. `ssh`는 백엔드 feature `system-ssh`(기본)·`embedded-ssh`가 켠다, [SSH 백엔드](ssh-backends.md#feature-계약)), identity, p2p(feature `p2p`가 켜질 때만, 기본 꺼짐, [전송 추상화](transport.md#feature-p2p)) |
| `tasty-net-p2p` | `crates/tasty-net-p2p` | 다시 정함(2026-11-27, iroh 제거) | P2P 소켓과 패킷 나누기, NAT 판별, 펀칭, quinn 연결과 스트림, 기기 키 인증, 페어링 허용 목록과 페어링 후보 입장, 상태 기계·연결 정보·설정값 조회, `P2pCloseReason`과 QUIC 종료 코드 표, 소유 런타임과 동기 API | identity, rendezvous |
| `tasty-net-rendezvous` | `crates/tasty-net-rendezvous` | 새로 정함(2026-11-27) | 라이브러리: 조정 메시지 형식, STUN 부분 집합 코덱, 펀칭 프로브 형식, raw public key TLS 설정, 서버 본체(상태·상한·접근 정책). 실행 파일 `tasty-rendezvous` | identity |
| `tasty-net-pairing` | `crates/tasty-net-pairing` | 새로 정함(2026-12-28) | QR 초대의 형식과 부호화, 승인 교환의 양쪽 상태, 확인 코드, 페어링 레코드([페어링](pairing.md)). 소켓·런타임이 없다 | identity |
| `tasty-net-topology` | `crates/tasty-net-topology` | 가안 그대로 | 노드·엣지 모델, 질의·결과 메시지, 탐색 상태 기계 | frame, identity |
| `tasty-net-demo` | `crates/tasty-net-demo` | 새로 정함 | 예제 바이너리, 전송 계층 두 프로세스 통합 시험(SSH, transport 위 P2P), 시험용 sshd 도우미. 배포하지 않는다(`publish = false`) | transport, p2p, pairing, ssh, identity, frame. 시험 전용으로 rendezvous·ffi(아래 "의존 방향") |
| `tasty-net-ffi` | `crates/tasty-net-ffi` | 새로 정함(2026-11-27). 1단계가 만들었다(2026-11-28) | UniFFI로 Kotlin·Swift 바인딩을 만드는 경계, FFI용 레코드·오류 enum, 이벤트 끌어오기, 앱 수명 이벤트 전달, SSH exec·SFTP 노출([모바일](mobile.md#바인딩-층)). 시험 전용 cdylib `tasty-net-ffi-link-test`(`crates/tasty-net-ffi/link-test`, 배포하지 않는다)가 rlib 링크와 생성 검사를 맡는다 | transport, p2p, pairing, identity, frame, ssh(`embedded-ssh`만, 2단계). topology는 그 바인딩이 들어올 때 |
| (크레이트 아님) | `rendezvous/` | 다시 정함(2026-11-27) | rendezvous 서버 이미지 빌드 파일, 설정 예시, compose 예시, 설정 검사 스크립트, 자체 운영 안내([rendezvous](rendezvous.md#배포-형태)) | 없음 |

각 크레이트가 모바일 target의 대상인지와 그 근거는 [모바일](mobile.md#크레이트별-판정)에 있다. 모바일 대상이 아닌 것은 `tasty-net-demo`와 rendezvous 실행 파일이다.

가안과 달라진 자리:

- 예제와 두 프로세스 통합 시험은 `tasty-net-demo` 한 크레이트에 둔다. 통합 시험이 띄우는 바이너리는 `env!("CARGO_BIN_EXE_<이름>")`로 찾는데, 이 값은 같은 패키지의 `[[bin]]`에만 생긴다. 그래서 바이너리와 시험을 한 패키지에 둔다. 시험용 sshd 도우미도 이 크레이트의 `tests/support/`에 둔다. 제품 크레이트는 시험 도구에 의존하지 않는다.
- 펀칭 측정과 P2P 두 프로세스 연결 예제는 `tasty-net-p2p`의 `examples/`(`p2p_peer.rs`, `punch_probe.rs`)에 둔다. P2P 크레이트가 단독으로 시험과 예제를 돌릴 수 있어야 한다는 요구(사용자 결정 2026-11-27) 때문이다. 예제도 `cargo build --example`로 실행 파일 하나가 되므로 다른 망의 기기로 옮기기 쉽다. 크레이트 안의 두 프로세스 시험은 시험 바이너리가 자기 자신을 자식 프로세스로 다시 실행하는 방식으로 띄운다(`CARGO_BIN_EXE_*`는 `[[bin]]`에만 생기므로 예제 경로를 쓰지 않는다). 예제 실행 파일 두 개를 띄우는 확인은 시험이 아니라 검사 단계 `p2p-example-pair`가 한다([CI와 시험 환경](testing.md#크레이트-단독)).

`tasty-net-demo` 바이너리 이름(정본):

| 바이너리 | 하는 일 |
|---|---|
| `demo-server` | handshake v2를 받는 쪽. 정방향이면 workspace 제공 쪽 흉내로 링크 시작 때 Control로 snapshot 흉내를 한 번 보내고 Data를 그대로 돌려준다(echo). 역할 반전 제안은 옵션에 따라 수락·거절하고, 수락한 링크에서는 holder로서 dialer의 descriptor를 받고 입력을 보내 echo를 받는다. bulk 채널과 요청 채널도 받는다. 연결 목록을 사건 줄로 찍는다 |
| `demo-dialer` | SSH 정방향 또는 역할 반전으로 연결한다. 정방향은 입력을 보내 echo를 받고, 역할 반전은 workspace 제공 쪽으로 descriptor를 보낸 뒤 받은 Data를 돌려준다. 끊기면 transport의 `Redialer`로 다시 연결. 옵션으로 bulk·요청 채널과 같은 터널 위 두 번째 링크를 연다. 연결 목록을 사건 줄로 찍는다 |
| `p2p-link` | transport 위 P2P 링크 하나. `--listen` 또는 `--dial <기기 ID>`로 동작을 고르고 rendezvous 서버 주소·공개키를 받는다. `tests/p2p_attach.rs`가 띄운다 |
| `p2p-pair` | 페어링 한 번([페어링](pairing.md)). `--host`는 초대 글을 찍고 stdin의 `yes`로 승인하며, `--join <초대 글>`은 요청한다. 승인되면 레코드를 `--state` 폴더에 쓴다. `tests/p2p_pairing.rs`가 띄운다 |

## 의존 방향

화살표는 의존하는 크레이트에서 의존 대상으로 간다(위 표의 "이 레포 안 의존"과 같다).

```
transport  ─> frame, ssh, identity, p2p   (ssh는 feature `ssh`, p2p는 feature `p2p`가 켜질 때만)
p2p        ─> rendezvous, identity
rendezvous ─> identity
pairing    ─> identity
topology   ─> frame, identity
demo       ─> transport, p2p, pairing, ssh, identity, frame
ffi        ─> transport, p2p, pairing, identity, frame, ssh   (ssh는 embedded-ssh만. topology: 그 바인딩이 들어올 때)
ssh        ─> ssh-config   (시스템 전용 빌드는 지시어 목록만 쓴다)
frame, ssh-config, identity ─> (없음)
```

시험 전용(dev) 의존은 위 그림과 따로 둔다. 일반 의존 방향은 위 그림 그대로다.

```
transport  ─dev─> rendezvous   (tests/p2p_adapter.rs가 프로세스 안 서버를 띄운다. `p2p` 시험만 쓴다. tokio도 시험 전용)
demo       ─dev─> rendezvous   (tests/p2p_attach.rs가 프로세스 안 서버를 띄운다. p2p-link 바이너리는 서버 주소·공개키만 받는다)
demo       ─dev─> ffi          (tests/ffi_ssh.rs가 바인딩의 SSH 입구를 공개 `TastyNet`으로 끝까지 돌린다)
ffi        ─dev─> rendezvous   (src/p2p_tests.rs가 공개 TastyNet의 P2P 시험에 프로세스 안 서버를 띄운다. tokio도 시험 전용)
ffi-link-test ─> ffi           (시험 전용 cdylib. 일반 의존이지만 패키지 자체가 시험 전용이고 어떤 크레이트도 이것에 의존하지 않는다)
```

- 이 그림에 없는 의존은 만들지 않는다(위 시험 전용 의존은 예외로 적어 둔 것만 둔다). 특히 화살표를 거꾸로 가는 의존(의존 대상이 의존하는 크레이트에 의존)은 순환이라 만들 수 없고, 만들지 않는다. p2p와 rendezvous는 transport에 의존하지 않는다(아래 "P2P 크레이트 격리"). topology는 transport에 의존하지 않는다. 탐색은 "이웃에게 질의를 보내는 함수"를 주입받는 순수 상태 기계라서 전송을 몰라도 된다([토폴로지](topology.md)).
- tasty 레포의 크레이트에는 경로·git 어느 방식으로도 의존하지 않는다. 확인 방법은 [동작 수준 기준](done-criteria.md)의 D7이다. `cargo metadata`에서 path 의존과 workspace 멤버는 둘 다 `source`가 null이므로, 판별은 git 의존의 `source` URL과 path 의존 패키지의 `manifest_path`가 이 workspace 루트 밖인지를 함께 본다.
- feature로 기능을 켜고 끄지 않는다. 소비자는 크레이트 단위로 고른다.
- 위 규칙의 예외는 둘이다. 하나는 SSH 백엔드 feature다. `tasty-net-ssh`의 `system-ssh`·`embedded-ssh`와 transport의 내부 feature `ssh`와 `system-ssh`·`embedded-ssh`이고, 두 단계로 들어간다. 계약(단계별 기본값, 꺼진 빌드에서 사라지는 API)은 [SSH 백엔드](ssh-backends.md#feature-계약)에 있다. 모바일 빌드가 다른 프로그램 실행 코드를 빼기 위해서다. `tasty-net-ssh-config`에는 feature가 없다.
- 다른 하나는 transport의 `p2p`다(2026-12-01 결정, 기본 꺼짐 원칙: P2P를 쓰지 않는 소비자에게 quinn·rustls·tokio와 tracing의 `log` feature를 들이지 않는다). 계약(꺼진 빌드에서 사라지는 API, 검사 단계)은 [전송 추상화](transport.md#feature-p2p)에 있다.
- 의존 비용: transport는 p2p를 어댑터로 쓰지만(사용자 결정 2026-11-27) 그 의존은 feature `p2p` 뒤에 있다. transport 기본 빌드(`system-ssh`)와 `--no-default-features` 빌드에는 `tasty-net-p2p`·quinn·rustls·tokio가 없다. P2P를 쓰는 소비자만 `p2p`로 그 묶음(quinn·rustls·ring·tokio)을 들인다. 내장 SSH 백엔드(`embedded-ssh`)는 따로 russh·ring·tokio를 들인다. transport 없이 프레임·SSH만 쓰려는 소비자는 `tasty-net-frame`과 `tasty-net-ssh`(`default-features = false, features = ["system-ssh"]`)를 직접 쓴다. 그 빌드에도 `tasty-net-ssh-config`와 그 의존 `sha1`·`hmac`·`base64`와 그 아래 `digest`·`block-buffer`·`crypto-common`·`hybrid-array`·`typenum`·`ctutils`·`cmov`·`cpufeatures`·`cfg-if`는 들어온다(`ssh.overrides`의 지시어 판정, [SSH 백엔드](ssh-backends.md#2단계-내장-백엔드-이식-크레이트-뒤)). `tasty-net-ssh`의 기본 feature는 내장 백엔드 작업 뒤 `embedded-ssh`를 포함하므로 russh·ring·tokio를 들인다.

## P2P 크레이트 격리

사용자 결정(2026-11-27, 원문 "tasty-network쪽에 이것도 격리된 crate 같은거로 네트워크 라이브러리 만들어서 넣어"): P2P 직접 구현은 workspace 안의 독립 크레이트로 둔다.

- `tasty-net-p2p`(P2P 전송 라이브러리)와 `tasty-net-rendezvous`(서버 라이브러리 + 실행 파일)를 따로 둔다.
- 둘은 tasty 레포에 의존하지 않고, 이 workspace의 `tasty-net-ssh`·`tasty-net-topology`·`tasty-net-transport`·`tasty-net-frame`에도 의존하지 않는다. 이 workspace 안에서 의존하는 것은 공용 크레이트 `tasty-net-identity` 하나와, p2p → rendezvous(같은 P2P 묶음 안)뿐이다.
- 공용 크레이트를 identity 그대로 쓰는 근거:
  1. P2P에 필요한 공용 타입은 기기 키·기기 ID·서명 검증이고, identity가 이미 그 정본이다. transport의 handshake와 topology도 같은 `DeviceId` 타입을 쓰므로, 따로 떼면 같은 값의 타입이 둘이 되거나 identity를 쪼개는 코드 이동이 필요하다.
  2. identity의 외부 의존(serde_json, getrandom, subtle, libc, windows-sys, ed25519 구현)에는 네트워크·런타임이 없다. 연결 토큰과 TOFU 판정은 P2P가 쓰지 않지만 의존을 더하지 않는다.
  3. frame은 쓰지 않는다. P2P 스트림은 바이트 스트림이고 프레임은 transport가 그 위에 얹는다. 조정 메시지의 길이 접두는 rendezvous의 형식 모듈이 따로 정한다(4바이트 길이 + JSON, frame의 tag 구조가 필요 없다).
- rendezvous → p2p 방향이 아니라 p2p → rendezvous인 근거: p2p의 시험과 예제가 서버를 프로세스 안에서 띄워야 하고, 메시지 형식은 한 곳에 있어야 한다. 서버가 p2p에 의존하면 p2p 시험이 서버를 쓰기 위해 순환(dev 의존)이 생긴다.
- transport는 feature `p2p`일 때 p2p를 어댑터로 쓴다. `P2pCloseReason`과 QUIC 종료 코드 표의 정의는 p2p에 있고 transport는 다시 내보낸다.
- 확인: 정적 검사 `p2p-isolation`(`scripts/check.sh p2p-isolation`, `cargo metadata`에서 두 크레이트의 workspace 안 의존이 위 범위 밖이면 실패)이 [동작 수준 기준](done-criteria.md) D8이다.

## 외부 의존 원칙

- 제품 크레이트의 외부 의존은 필요한 것만 둔다. 예정: `tracing`(모두), `serde`·`serde_json`(identity의 연결 레코드와 그 파서, transport·topology·rendezvous·pairing), `ed25519-dalek`(identity, 아래), `quinn`·`rustls`·`tokio`(p2p·rendezvous, 정확한 판 고정, [P2P](p2p.md#외부-의존과-고정)·[버전·호환](versioning.md)), Windows API 바인딩 `windows-sys`(identity의 ACL, transport의 소켓 깨우기, rendezvous의 보내기 오류 번호). transport는 서명 대상 해시 `sha2`와 nonce·bulk 자격용 OS 난수 `getrandom`을 쓰고, `ssh` feature에서는 SSH 터널 채널의 로컬 소켓을 연결 전에 루프백 주소에 묶는 `socket2`(p2p와 같은 판)를 쓴다([SSH 백엔드](ssh-backends.md) "리스너 판정"). topology는 질의의 `request_id`·`branch`용 OS 난수 `getrandom`을 쓴다. ssh는 Windows 시스템 백엔드 exec와 SFTP가 자식의 출력을 제한시간 있게 읽는 겹친 I/O 파이프에 `mio`(tokio가 들이는 판)를 쓴다, 그 파이프의 자식 쪽 끝을 여는 보안 플래그에 `windows-sys`(다른 크레이트와 같은 판)를 쓴다([SSH 백엔드](ssh-backends.md)의 시스템 exec 문단). ssh는 Android target의 `embedded-ssh`에서 지역망 차단 사유를 읽는 NDK 함수를 실행 중에 찾는 `dlsym`·`dlopen`에 `libc`(그래프에 이미 있던 0.2.191)를 쓴다([모바일](mobile.md#직접-lan-연결-android-지역망-권한)). identity는 이 밖에 OS 난수 `getrandom`(기기 키 seed와 토큰), 상수 시간 비교 `subtle`, Unix의 `libc`(유효 사용자 ID와 `O_NOFOLLOW`)를 쓴다. rendezvous는 펀칭 토큰에 `getrandom`을, 서버 설정 파일(TOML) 파싱에 `toml`을, 작은 차수 공개키 거절에 `ed25519-dalek`(identity와 같은 판)의 `VerifyingKey::is_weak`를, 경로보다 큰 보내기의 오류 번호(`EMSGSIZE`)에 Unix의 `libc`를, IPv6 소켓의 `IPV6_V6ONLY`에 `socket2`를 쓴다. pairing은 초대와 승인 메시지의 해시·인증에 `sha2`·`hmac`(ssh-config와 같은 판)을, 상수 시간 비교에 `subtle`을, 초대의 비밀과 nonce에 `getrandom`을, 메시지와 레코드에 `serde`·`serde_json`을 쓴다. p2p는 재연결 지연의 무작위 폭에 `getrandom`을, P2P 소켓의 `IPV6_V6ONLY`와 버퍼 크기에 `socket2`를 쓴다.
- 모바일 작업에서 더할 예정: `russh`(ssh의 `embedded-ssh`, `default-features = false`, `ring`·`rsa`), `russh-sftp`(ssh의 `embedded-ssh`), `uniffi`(ffi). 판·라이선스와 근거는 [SSH 백엔드](ssh-backends.md#의존-사실)·[모바일](mobile.md#바인딩-층). `russh-config`는 쓰지 않는다. CI에 `cargo audit` 단계를 둔다(내장 백엔드 작업). 내장 백엔드 첫 커밋 묶음에서 `russh` `=0.65.4`(`default-features = false`, `ring`·`rsa`)와 `tasty-net-ssh`의 직접 의존 `ring`·`base64`(`accept-new`가 쓰는 해시 이름과 키 blob, 그래프에 이미 있던 판)가 들어갔고 CI `audit` 잡이 생겼다. SFTP 읽기에서 `russh-sftp` `=4.0.0`이 `embedded-ssh`로 들어갔다(그 간접 의존과 게시일은 [SSH 백엔드](ssh-backends.md#의존-사실)). 메모리 키에서 `embedded-ssh`의 직접 의존 `zeroize` `=1.9.2`(`default-features = false`, `alloc`. 메모리 키의 바이트와 passphrase 지우기, `ssh-key`가 이미 들이던 판)와, 의존 안의 키 사본을 지우는 `zeroize` feature만 켜는 직접 의존 `bcrypt-pbkdf` `=0.11.0`·`ed25519` `=3.0.0`(`default-features = false`, `zeroize`. 둘 다 `ssh-key`·`ed25519-dalek`이 이미 들이던 판), 암호 걸린 PKCS#8 메모리 키의 봉투를 passphrase 전에 읽는 직접 의존 `pkcs8` `=0.11.0`(`default-features = false`, `encryption`. russh가 이미 들이던 판)이 들어갔고, transport의 시험 키를 만드는 dev 의존 `russh`(demo와 같은 선언)가 들어갔다([SSH 백엔드](ssh-backends.md#의존-사실)). `tasty-net-ssh-config`의 `sha1`(`%C`)·`hmac`·`base64`(known_hosts 해시 호스트와 키 blob)는 이식 크레이트가 이미 더했다.
- iroh 계열 의존(`iroh`, `iroh-relay`, `iroh-base`)은 두지 않는다(사용자 결정 2026-11-27, iroh 제거).
- 기기 키의 ed25519 구현은 `ed25519-dalek`을 직접 쓴다. identity는 `ed25519-dalek` 3.0.0을 정확한 판으로 직접 선언하고 기본 feature와 같은 `fast`·`zeroize`만 켠다. 전에 거치던 `iroh-base` 1.5.0(`key` feature)과 같은 판이라 키 바이트·서명·기기 ID 문자열은 바뀌지 않았다. `iroh-base`의 `relay` feature 몫으로 들어오던 `url`·`idna`·`icu_*`는 빠졌다([기기 키·토큰](identity.md)).

## 오류 규칙

- 공개 API의 오류는 크레이트마다 구체 타입(enum 또는 enum을 담은 구조체)이고 `std::error::Error`를 구현한다. 공개 API에 `anyhow`를 쓰지 않는다. 크레이트 안에서 쓰는 것은 된다.
- `Display` 문구는 영어 한 문장으로 고정한다. 번역하지 않는다. 사용자에게 보일 문구는 소비자가 enum 값으로 분기해 자기 i18n 키로 만든다.
- 사용자에게 보일 수 있는 실패는 종류를 enum 값으로 구분한다. 문자열을 비교해 분기할 일이 없게 한다.
- `ReadFailure::of_error`는 `&(dyn std::error::Error + 'static)`를 받아 `source()` 사슬에서 `io::Error`를 찾는다. tasty가 `anyhow::Error`를 그대로 넘길 수 있다(`anyhow::Error`는 `AsRef<dyn Error + Send + Sync>`).

## 동기·비동기 규칙

- 소비자에게 보이는 API는 동기(std 스레드·블로킹 I/O)다. tasty의 attach 호출 경로가 동기 스레드 코드이기 때문이다(`tasty:crates/tasty-ipc/src/client/stream.rs`, `tasty:crates/tasty-remote/src/transport.rs`). tasty가 tokio를 전혀 안 쓰는 것은 아니다(다른 경로에서 쓴다). tokio 쪽 코드에서 부를 때는 블로킹 경계를 거친다([전송 추상화](transport.md) "동기·비동기 경계").
- quinn은 tokio 위에서 돈다. `tasty-net-p2p`가 자기 tokio 런타임을 소유하고 동기 API 뒤로 숨긴다. transport 어댑터는 그 동기 API를 쓴다. 자세한 경계는 [전송 추상화](transport.md) "동기·비동기 경계". `tasty-net-rendezvous`의 서버는 비동기 라이브러리 API(서버를 띄우는 쪽이 런타임을 준다)와, 자기 런타임을 만드는 실행 파일을 둔다.

## 설정값 규칙

사용자 결정(2026-11-27, 원문 "타이머, 재시도횟수 이런것은 전부 설정가능 및 보기 가능값이어야하지"): 모든 타이머·재시도 횟수·간격·타임아웃·keepalive 주기·상한은 설정으로 바꿀 수 있고, 실행 중에 현재 적용값과 출처(`default`·`configured`)를 조회할 수 있어야 한다. 코드 안 상수로만 있는 값은 두지 않는다. 와이어 형식 값(바이트 길이, magic 값, 속성 번호)은 시간·횟수가 아니므로 해당하지 않는다.

| 크레이트 | 적용 |
|---|---|
| `tasty-net-p2p`, `tasty-net-rendezvous` | 처음부터 따른다. 항목 표는 [P2P](p2p.md#설정값), [rendezvous](rendezvous.md#서버-설정값) |
| `tasty-net-transport` | 따른다(링크 시간 값과 heartbeat, 받는 쪽 handshake 상한, SSH 전송 값, 연결 목록·`Redialer`·P2P 리스너 값). 항목 표는 [전송 추상화](transport.md#전송-설정값), "보관 상한과 재연결 도우미", "P2P 받는 쪽 대기 상한" |
| `tasty-net-ssh` | 따른다(연결·keepalive 옵션, 포트 발견 기한·출력 상한, 터널 준비 기한, backoff). 항목 표는 [전송 추상화](transport.md#ssh-크레이트-설정값) |
| `tasty-net-frame` | 따른다. heartbeat 간격과 기본 읽기 시간 제한은 그 값을 쓰는 transport의 설정(`link.heartbeat_interval`·`link.read_timeout`)으로 옮겼고, 남은 값은 와이어 형식(프레임 머리·tag·상한, mux·bulk·mesh 청크 배치)이라 설정이 아니다 |
| `tasty-net-identity` | 따른다. 항목 표는 [기기 키·토큰](identity.md#설정값) |
| `tasty-net-pairing` | 처음부터 따른다. 항목 표는 [페어링](pairing.md#설정값) |
| `tasty-net-topology` | 따른다(탐색 기한·상한). 메시지 크기 상한은 프레임 상한에서 나온 와이어 형식이라 제외. 항목 표는 [토폴로지](topology.md#설정값) |

확인: 설정 항목 목록과 조회 결과가 같은지 보는 시험, 코드 기본값을 설계 표와 값까지 비교하는 시험, 설정 모듈 밖의 리터럴을 허용 목록(0·1도 전역 예외가 아니다)과 대조하는 정적 검사([CI와 시험 환경](testing.md#설정값-시험), [동작 수준 기준](done-criteria.md) D10).

## 라이선스

- 모든 크레이트는 MIT다. 예외는 `tasty-net-ssh-config` 하나다: `license = "BSD-2-Clause AND BSD-3-Clause AND ISC AND SSH-short"`(`BSD-3-Clause`는 `openbsd-compat` 파생 파일), 크레이트 폴더의 `LICENSE-OpenSSH`(OpenSSH `LICENCE` 전문), 옮긴 파일마다 원본 고지와 `derived from OpenSSH, modified`(사용자 결정 2026-11-27, 추가 결정 4). `BSD-2-Clause`·`BSD-3-Clause`·`ISC`는 `deny.toml` 허용 목록에 이미 있고 `SSH-short`는 이식 크레이트 작업이 더한다([라이선스](ssh-backends.md#라이선스)).
- 이 크레이트를 담는 앱(tasty, Android 앱)은 라이선스 고지에 OpenSSH 고지를 넣는다. 앱 쪽 작업은 전환 때 한다.

## unsafe 규칙

- `tasty-net-frame`·`tasty-net-ssh`·`tasty-net-ssh-config`·`tasty-net-topology`·`tasty-net-pairing`은 `#![forbid(unsafe_code)]`다. `tasty-net-ssh`는 내장 백엔드 작업부터 예외다(아래).
- `tasty-net-ffi`는 크레이트 루트에 `#![deny(unsafe_code)]`를 둔다. UniFFI 매크로가 만드는 `extern "C"` 함수가 그 규칙에 걸리면 매크로 호출 자리(`uniffi::setup_scaffolding!`)에만 허용을 둔다. 손으로 쓰는 `unsafe`는 없다.
- OS API를 불러야 하는 크레이트(identity의 Windows ACL, transport의 Windows 소켓 I/O 취소)는 크레이트 루트에 `#![deny(unsafe_code)]`를 두고 OS 호출 모듈에서만 허용한다. 모든 `unsafe` 블록에 `SAFETY:` 주석을 단다.
- `tasty-net-ssh`(내장 백엔드 작업부터): Android 지역망 차단 사유를 읽는 NDK 호출([모바일](mobile.md#직접-lan-연결-android-지역망-권한)) 때문에 크레이트 루트를 `#![deny(unsafe_code)]`로 바꾸고, `cfg(target_os = "android")` 모듈 하나에서만 허용한다. 블록마다 `SAFETY:` 주석을 단다. 그 모듈 밖의 `unsafe`가 0건인지는 검사(grep 또는 clippy 설정)로 보인다.
  - 들어간 것: 크레이트 루트가 `#![deny(unsafe_code)]`이고, 시험 `crates/tasty-net-ssh/tests/unsafe_scope.rs`가 `src/` 안 `src/android*` 밖에서 `unsafe_code`를 낮추는 속성(`allow`·`expect`·`warn`. lint 목록 안, `cfg_attr` 안, 여러 줄 속성도)을 실패로 보고, 같은 검사가 android 모듈의 허용 하나를 찾는지 대조한다. android 모듈 `src/android.rs`(`cfg(all(target_os = "android", feature = "embedded-ssh"))`)가 NDK 호출(android 요구 #14)과 함께 들어갔다: `dlsym`·`dlopen`으로 `android_getnetworkblockedreason`을 찾고 부르는 `unsafe` 블록마다 `SAFETY:` 주석을 단다. 그 밖의 파일에는 `unsafe`가 없다.

## 시험의 자리

| 시험 | 자리 |
|---|---|
| 크레이트 단위 시험 | 각 크레이트의 `src/` 안 `mod tests`와 `tests/` |
| 소켓 없이 도는 handshake·heartbeat·취소 시험 | `tasty-net-transport`의 메모리 전송 위 |
| P2P 단위 시험(STUN 코덱, NAT 판별, 프로브 순서, 상태 기계 전이, 설정값 조회) | `tasty-net-p2p`의 `src/` 안 `mod tests` |
| 프로세스 안 서버와 모의 NAT로 도는 펀칭·연결 시험, 크레이트 안 두 프로세스 시험 | `tasty-net-p2p`의 `tests/`. 서버는 `tasty-net-rendezvous` 라이브러리로 띄운다 |
| 서버 시험(등록, 접근 정책, 상한, 만료, 밀어내기, 중계 없음) | `tasty-net-rendezvous`의 `tests/` |
| P2P 어댑터 위 채널 시험(한 스트림 안 순서, 닫기 범위, 첫 스트림 거절 ACK 전달, 양방향 마지막 프레임 전달) | `tasty-net-transport`의 `tests/`(p2p는 feature `p2p`일 때의 정식 의존이다. 시험은 `p2p` feature에서만 돈다(`tests/p2p_adapter.rs`의 `#![cfg(feature = "p2p")]`)). 서버는 `tasty-net-rendezvous` 라이브러리로 띄우고, 이를 위해 transport에 시험 전용 dev 의존 `tasty-net-rendezvous`·`tokio`가 있다(`p2p`를 켜면 정식 그래프에도 있다) |
| 실제 `ssh`·`sshd`와 별도 OS 프로세스 두 개를 쓰는 시험 | `crates/tasty-net-demo/tests/ssh_attach.rs`, `ssh_reverse_attach.rs` |
| 별도 OS 프로세스 두 개의 P2P 시험 | `crates/tasty-net-demo/tests/p2p_attach.rs`, `p2p_pairing.rs` |
| rendezvous 서버 설정 검사와 STUN 응답 확인 | `rendezvous/check-config.sh`(CI workflow `rendezvous.yml`). STUN 질의는 `tasty-net-rendezvous`의 `examples/stun_probe.rs`가 이 크레이트의 STUN 코덱으로 보낸다 |
| 같은 망 안에서 실제 서버 프로세스를 거치는 연결 확인 | `rendezvous/container-check.sh`(원격 빌드 환경, D5 (b)) |
