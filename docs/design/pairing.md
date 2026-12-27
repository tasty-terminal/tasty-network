# 페어링 (초대와 승인)

두 기기가 처음 서로를 허용 목록에 넣는 절차의 정본이다. 한쪽(초대한 쪽, 보통 PC)이 초대를 만들어 QR로 보이고, 다른 쪽(스캔한 쪽, 보통 휴대폰)이 읽어 요청하며, 초대한 쪽의 사람이 승인한다. 순수 로직은 `tasty-net-pairing`([크레이트 구성](crates.md))이, 받는 쪽의 입장 판정은 `tasty-net-p2p`([P2P](p2p.md#페어링))가 맡는다.

아래에서 P는 초대한 쪽, J는 스캔한 쪽이다.

## 사용자 결정 (2026-12-28)

- QR 페어링은 제품 기능이다. 인터넷을 건너는 연결도 지원한다.
- 실험에서 쓰던 `tasty-pair-v1` 형식은 제품 형식이 아니다. 호환하지 않는다.
- 어느 rendezvous 서버를 쓸지 지정할 수 있고, 그 서버가 초대에 들어간다. PC가 서버를 겸할 필요는 없다.
- 기본 서버는 hub가 로그인한 계정에 제공한다. 그래서 규약에 서버 접근 자격의 자리가 필요하다. 자격을 발급하는 hub API는 이 레포의 범위 밖이다. 자격을 요구하지 않는 자체 운영 서버도 계속 동작한다.

## 구조

- 페어링 메시지는 초대에 적힌 rendezvous 서버로 펀칭한 기기 사이 QUIC 스트림으로 간다. 서버는 페어링 메시지를 나르지 않는다([rendezvous](rendezvous.md#중계-없음)의 보장이 그대로다). 따로 여는 TCP 포트나 초대별 인증서가 없다.
- P의 신원은 초대에 든 기기 ID다. J가 그 ID로 연결하면 TLS가 raw public key로 확인한다([P2P](p2p.md#인증)).
- J의 신원은 P가 같은 TLS에서 확인한 기기 ID다. 메시지에 싣지 않는다.
- 승인이 끝나면 페어링 연결을 닫고, J가 보통 연결로 다시 건다. 페어링 연결 위에서 handshake v2를 하지 않는다.

```text
P                         rendezvous 서버                        J
| 초대를 만든다(QR), 후보 입장을 연다 |                             |
|                              |                    QR을 읽는다    |
|                              | <---- 등록, punch_request(P) ---- |
| <---- punch_offer(J) ------- |                                  |
| (목록 밖이지만 초대가 열려 있다) 수락 → 펀칭 → QUIC 연결           |
| <=================== pair_request ============================= |
| ==================== pair_challenge ==========================> |
|   양쪽 화면에 같은 확인 코드 6자리. 사람이 비교하고 P에서 승인     |
| 허용 목록에 J를 넣는다                                           |
| ==================== pair_result =============================> |
|                                    허용 목록에 P를 넣고 연결을 닫음 |
| <================ 보통 연결(handshake v2) ====================== |
```

## 초대

초대는 이진 payload를 글로 부호화한 것이다. 정수는 big-endian이다.

| 필드 | 바이트 | 뜻 |
|---|---|---|
| `version` | 1 | 초대 형식의 판. 지금 1 |
| `flags` | 1 | bit 0: 서버가 접근 자격을 요구한다. 나머지 비트는 0이고, 아니면 읽기를 거절한다 |
| `expires` | 4 | 만료 시각, Unix 초 |
| `host_id` | 32 | P의 기기 ID(ed25519 공개키) |
| `server_key` | 32 | rendezvous 서버의 공개키 |
| `secret` | 16 | 이 초대의 비밀. OS 난수 |
| `server_port` | 2 | 서버의 UDP 포트. 0은 거절한다 |
| `server_host` | 1 + n | 길이 n(1–253)과 글자. DNS 이름, IPv4 또는 IPv6 주소(대괄호와 zone 없음) |
| 확장 | 가변 | `tag`(1) `len`(1) `value`(len)의 나열. 없어도 된다 |
| `check` | 4 | 앞의 모든 바이트의 SHA-256 앞 4바이트 |

- 확장: `tag`의 최상위 비트가 1이면 꼭 이해해야 하는 확장이라 모르면 초대를 거절한다. 0이면 건너뛴다. v1이 정한 tag는 없다. 서버를 여럿 싣거나 J에게 줄 자격을 싣는 일은 이 자리로 한다.
- `check`는 사고로 생긴 손상을 네트워크 전에 가리는 값이지 인증이 아니다. 의도적으로 바꾼 초대는 아래 `proof`가 가린다. `version`이 첫 바이트이고 `check`가 마지막 4바이트인 것은 모든 판에서 같다. 읽는 쪽은 `check`를 먼저 보고 그다음 `version`을 본다.
- 글: `TASTY-PAIR:` + payload의 [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) §6 Base32(대문자, 패딩 없음). 글자가 모두 QR 영숫자 모드에 든다. 읽는 쪽은 대소문자를 가리지 않고 앞뒤 공백을 버린다. Base32의 남는 비트가 0이 아니면 손상이다.
- 크기: 서버 이름이 24자면 payload 117바이트, 글 199자다. QR version 8, 오류 정정 M의 영숫자 용량은 221자다(데이터 코드워드 154개 = 1232비트, 모드 4비트와 글자 수 9비트를 뺀 1219비트에 두 글자 11비트씩). 확장이 없으면 서버 이름 38자까지 version 8에 든다. 더 길면 QR 판이 커질 뿐 형식은 같다.
- 서버 접근 자격의 원문은 초대에 넣지 않는다. 화면에 보이는 글이고 사진으로 남기 때문이다. J는 자기 자격을 따로 얻는다(`flags` bit 0이 필요하다는 것만 알린다).

### 만료와 일회성

- 만료의 정본은 P의 시계다. P는 `now >= expires`면 요청을 `expired`로 거절한다. J는 자기 시계가 `expires + pairing.clock_skew`를 넘었을 때만 네트워크 전에 `Expired`로 끝낸다.
- 초대는 승인 한 번으로 소모된다. 거절은 초대를 소모하지 않지만, 받아들인 요청 수가 `pairing.max_requests_per_invite`를 넘으면 `busy`다.
- P가 여는 초대는 하나다. 새 초대를 열면 옛 초대는 닫힌다.
- 초대는 P의 메모리에만 있다. 프로세스가 끝나면 초대도 끝난다.

## 승인 교환

페어링 연결에서 J가 연 첫 양방향 스트림을 쓴다. 메시지는 UTF-8 JSON 객체 하나와 LF로 된 한 줄이다. LF를 포함해 4096바이트를 넘는 줄, JSON 객체가 아닌 줄, 필수 필드가 없는 줄은 프로토콜 오류다. 모르는 필드는 버린다. 모든 메시지는 확장 자리로 객체 `ext`를 가질 수 있고 v1은 읽지 않는다.

기호: K = `secret`, H = payload 전체(`check` 포함)의 SHA-256, ID_J·ID_P = 두 기기 ID의 32바이트, ‖ = 이어 붙이기. 바이트 값은 소문자 hex로 싣는다.

| 순서 | 메시지 | 필드 |
|---|---|---|
| 1. J → P | `pair_request` | `v`(지금 1), `invite_id` = SHA-256("id" ‖ K)의 앞 8바이트, `device_name`, `proof` = HMAC-SHA256(K, "tasty-pair/1 request" ‖ H ‖ ID_J ‖ ID_P) |
| 2. P → J | `pair_challenge` | `nonce`(16바이트, OS 난수), `device_name`, `proof` = HMAC-SHA256(K, "tasty-pair/1 challenge" ‖ H ‖ ID_J ‖ ID_P ‖ nonce) |
| 3. P → J | `pair_result` | `ok`(참), 또는 `ok`(거짓)와 `reason` |

- `type` 필드가 메시지 이름이다. P는 1을 받고 거절할 때 2 없이 바로 3을 보낸다.
- P의 검사 순서: `v` → `unsupported_version`, `invite_id`가 지금 초대가 아님 → `unknown_invitation`, 만료 → `expired`, 이미 승인에 씀 → `consumed`, `proof`가 다름 → `tampered`, 요청 수 초과 → `busy`.
- J는 2의 `proof`를 검사하고 다르면 `Tampered`로 끝낸다. 두 `proof`가 payload 전체의 해시를 덮으므로, 초대의 어느 바이트든 양쪽이 다르게 알면 여기서 드러난다. 비교는 상수 시간이다.
- 확인 코드: HMAC-SHA256(K, "tasty-pair/1 code" ‖ H ‖ ID_J ‖ ID_P ‖ nonce)의 앞 4바이트를 부호 없는 정수로 읽어 1 000 000으로 나눈 나머지, 0을 채운 6자리. 2 뒤에 양쪽 화면에 보이고, 사람이 같은지 비교한 뒤 P에서 승인한다. nonce는 J의 키가 TLS로 정해진 뒤에 P가 고른다. 그래서 초대를 본 제3자가 코드가 맞는 키를 미리 고를 수 없다.
- J가 확인 코드를 화면에 보이지 못하면 결과를 기다리지 않고 연결을 닫고 `CodeNotShown`으로 끝낸다. 비교할 코드가 없으므로 P가 그 뒤 승인해도 J는 P를 저장하지 않는다. P가 이미 승인했으면 P만 J를 기억하고, 복구는 아래 결과가 닿지 못한 때와 같다.
- 승인 기한은 `pairing.approval_timeout`과 초대 만료 중 이른 쪽이다. 앞의 것이 지나면 `approval_timeout`, 뒤의 것이 지나면 `expired`다. 사람이 거절하면 `rejected`다.
- P는 `ok`를 보내기 전에 J를 허용 목록에 넣고 초대를 소모한다. J가 결과를 받자마자 다시 걸어도 거절되지 않게 하기 위해서다. 결과가 J에게 닿지 못하면 P만 J를 기억한다. 목록에 든 기기는 초대가 열려 있어도 후보가 아니라 보통 연결로 입장하므로([후보 입장](#후보-입장)), 이때 J가 새 초대로 요청해도 승인 교환에 닿지 못한다. 복구하려면 P에서 J를 [해제](#저장과-해제)한 뒤 새 초대를 연다.
- 닫기: J는 결과를 읽은 뒤(승인이면 허용 목록에 P를 넣은 뒤) 연결을 종료 코드 0으로 닫는다. P는 결과를 보내고 보내는 쪽을 끝낸 뒤 `pairing.message_timeout`까지 J가 닫기를 기다렸다가 닫는다. P가 먼저 닫으면 아직 가지 않은 결과가 버려진다.
- `device_name`은 화면에 보일 이름이다. 보내는 쪽은 UTF-8 128바이트 안으로 자르고, 받는 쪽은 넘으면 프로토콜 오류로 본다. 받는 쪽은 제어 문자와 글 방향을 바꾸는 문자를 U+FFFD로 바꾼다. 상대가 고른 글이므로 신원으로 쓰지 않는다.

거절 사유(닫힌 집합): `rejected`, `expired`, `consumed`, `tampered`, `unknown_invitation`, `busy`, `unsupported_version`, `approval_timeout`. 다른 값은 프로토콜 오류다.

## 후보 입장

초대가 열려 있는 동안만 P는 허용 목록 밖 기기의 `punch_offer`를 받는다. 판정과 상한은 [P2P](p2p.md#페어링)에 있다. 그 연결은 보통 `accept`로 나오지 않으므로 handshake v2에 닿지 못한다. 이미 목록에 든 기기는 후보가 되지 않는다. 끝난 후보 연결은 `accept_pairing`으로 나오지 않고 큐에 남지 않는다. 소비자는 초대를 열 때 후보 입장을 열고, 초대가 소모되거나 만료되거나 닫히면 닫는다. 만료는 진행 중인 승인 교환이 있어도 만료 시각에 닫는다. 이미 선 후보의 교환은 끊지 않고, 원래 기한(`pairing.message_timeout`, 승인 기한)과 [승인 교환](#승인-교환)의 판정 순서대로 끝난다. 그래서 대개 `expired`로 거절되지만, 사람이 먼저 거절하면 `rejected`이고 요청 줄이 읽기 기한 안에 오지 않으면 응답 없이 끝난다. 입장은 연결이 선 직후 한 번 더 판정하므로, 그 사이에 닫으면 J의 연결은 종료 코드 `not_paired`로 끝난다. J는 이것을 `Declined`와 같게 다룬다.

## 저장과 해제

- 양쪽이 상대마다 `PairedPeer` 레코드 하나를 둔다: 레코드 판(지금 1), 상대 기기 ID, 표시 이름, 서버(host·port·공개키), `credential_required`, `paired_at`(Unix 초). 상대의 주소와 자격 원문은 저장하지 않는다. 라이브러리는 JSON 변환(`to_json`·`from_json`)만 주고, 어디에 두는지는 소비자가 정한다.
- 허용 목록의 값은 상대 기기 ID 하나다.
- 해제는 자기 목록에서 상대를 지우는 것이다. v1에는 해제를 알리는 메시지가 없다. 상대는 다음 연결의 `Declined`나 종료 코드 `not_paired`로 안다.
- 알려진 한계: 이미 열린 연결은 목록에서 지워도 끊기지 않는다. 소비자가 `P2pConnection::close(NotPaired)`로 닫는다.

## 서버 접근 자격

- 기기는 등록 메시지 `hello.credential`에 자격 하나를 실을 수 있다([rendezvous](rendezvous.md#기기-인증)). 서버가 거절하면 종료 코드 7 `credential_rejected`이고 기기는 멈춘다. 자격은 그 서버와 기기만 아는 불투명한 글이고, 보이는 ASCII(0x21–0x7E) 1–4096바이트다([메시지 표](rendezvous.md#메시지-표)). 발급하는 쪽(hub)은 이 범위로 내야 한다.
- 서버는 자격의 원문을 본다. 초대가 가리키는 서버가 악의적이면 그 자격을 모을 수 있다. 그래서 자격은 그 서버에만 쓰이게 발급해야 한다. hub가 지킬 요구다.

## 오류 구분

| 상황 | J가 받는 것 |
|---|---|
| Tasty 초대가 아닌 글 | `InvitationError::NotAnInvitation` |
| 글이 손상됨 | `InvitationError::Corrupt` |
| 초대의 판이나 꼭 이해해야 할 확장·플래그를 모름 | `UnsupportedVersion`, `UnsupportedField` |
| 자기가 만든 초대 | `SelfInvitation` |
| 만료(J가 앎, P가 앎) | `InvitationError::Expired`, `Refused(expired)` |
| 이미 쓴 초대 | `Refused(consumed)` |
| 초대가 바뀜 | `Tampered`(J가 앎), `Refused(tampered)`(P가 앎) |
| J가 확인 코드를 보이지 못함 | `CodeNotShown` |
| P의 목록에 J가 이미 있음(해제하지 않고 새 초대로 요청) | P가 보통 연결을 받고 있으면(`P2pListener`) `Io(UnexpectedEof)`, 받지 않으면 `pairing.message_timeout` 뒤 `Timeout`. P에서 J를 해제하고 새 초대를 연다 |
| 사람이 거절, 답하지 않음 | `Refused(rejected)`, `Refused(approval_timeout)` |
| 초대가 닫혀 있음 | `P2pConnectError::Declined` |
| P가 서버에 없음(꺼짐, 다른 서버) | `P2pConnectError::PeerNotFound` |
| NAT 때문에 길이 없음 | `P2pConnectError::NatUnsupported`, `PunchFailed` |
| 서버가 자격을 거절 | `RendezvousUnavailable{stopped: CredentialRejected}` |
| 서버가 기기를 거절 | `RendezvousUnavailable{stopped: AccessDenied}` |

## 설정값

[설정값 규칙](crates.md#설정값-규칙)을 따른다. `pairing.max_candidates`는 `tasty-net-p2p`의 값이라 [P2P](p2p.md#설정값) 표에 있다.

| 키 | 기본 | 범위 | 근거 |
|---|---|---|---|
| `pairing.invite_ttl` | 5 min | 1 s ~ 24 h | 휴대폰을 꺼내 스캔하고 요청할 시간. 초대가 열려 있는 동안 T13이 있으므로 짧게 둔다 |
| `pairing.clock_skew` | 2 min | 0 ms ~ 24 h | J의 시계가 P보다 앞설 때의 여유. 만료의 정본은 P라 넉넉해도 안전하다 |
| `pairing.max_requests_per_invite` | 3 | 1 ~ 100 | 실수로 거절하거나 연결이 끊긴 뒤 다시 하는 횟수. 확인 코드를 맞혀 보는 횟수도 묶는다 |
| `pairing.approval_timeout` | 2 min | 1 s ~ 24 h | 사람이 코드를 비교하고 누르는 시간. J는 결과를 이 값에 `pairing.message_timeout`을 더한 만큼 기다린다 |
| `pairing.message_timeout` | 10 s | 1 ms ~ 1 h | 사람을 기다리지 않는 메시지 한 줄의 기한. 직접 경로 왕복 몇 번과 손실 재전송 |

### 와이어 형식 상수 (설정 아님)

| 상수 | 값 |
|---|---|
| 초대 판, 메시지 `v`, 레코드 판 | 1, 1, 1 |
| 글의 앞머리 | `TASTY-PAIR:` |
| `secret`, nonce | 16 B, 16 B |
| `invite_id`, `check` | 8 B, 4 B |
| `server_host` 길이 | 1–253 B |
| 메시지 줄 상한(LF 포함) | 4096 B |
| `device_name` 상한 | 128 B |
| 확인 코드 | 6자리 |

## 위협

[위협 모델](threat-model.md)의 T11(초대를 본 제3자), T12(악의적 rendezvous 서버), T13(초대가 열린 동안의 주소 노출)에 있다.

## 확인하지 못한 것

- 실제 휴대폰 카메라로 QR version 8을 읽는 것.
- 서로 다른 실제 NAT 뒤의 두 기기 사이 페어링.
- hub 서버와 실제 자격을 쓰는 등록.
- Android의 지역망 권한이 필요한 판에서의 페어링 흐름.
