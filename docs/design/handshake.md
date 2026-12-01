# handshake v2

`tasty:<경로>`는 tasty 레포 698aa49e03 기준이다. 필드 이름·사유 이름은 이 문서가 정본이다. 정확한 바이트 형식과 서명 대상의 인코딩은 `tasty-net-transport`의 `handshake.rs`와 그 시험이 정본이다.

## 지금(v1)의 형식

- dialer가 JSON 한 줄을 보낸다: `{"jsonrpc":"2.0","id":1,"method":"stream.open","params":{"proto":1,...}}`. `params`는 `StreamOpenParams{proto, target, target_workspace, bulk_workspace}`(`tasty:crates/tasty-ipc/src/stream.rs:199`).
- 그 뒤로는 프레임이다. 서버의 ACK는 Control 프레임 안의 `StreamAck{ok, client_id, proto, error}` JSON이다(`stream.rs:263`).
- 서버는 `proto == STREAM_PROTO`만 받는다(`tasty:src/adapters/production/tcp_ipc_server.rs` `validate_stream_proto`). 잘못된 params는 파싱 실패로 버려져 `proto = 0`이 되고 "버전 불일치"로 거절된다(`parse_stream_handshake`).
- 토큰·기기 확인이 없다. 클라이언트는 `session_token: None`으로 연다(`tasty:crates/tasty-ipc/src/client/stream.rs:119`).

## 버전 결정: `proto`를 2로 올린다

- 인증을 넣는 변경은 기능 추가가 아니다. v1 peer는 토큰을 보낼 수 없으므로 v2 받는 쪽이 v1 요청을 받아 주면 인증이 무의미해진다. 그래서 capability 협상이 아니라 `proto` 값을 2로 올린다.
- 이후 기능 추가는 `proto`를 올리지 않고 capability 목록(`caps`)으로 협상한다. `proto`는 handshake나 프레임 형식이 호환되지 않게 바뀔 때만 올린다([버전·호환](versioning.md)).
- 프레임 형식(헤더 5바이트, tag 값, 상한)은 v1과 같다.

## 구버전 처리

| 상황 | 결과 |
|---|---|
| v2 받는 쪽이 `proto: 1` 요청을 받음 | `LegacyProtocol` 사유로 거절 ACK를 보내고 닫는다. 점유·등록 전에 끝난다. 설정으로 허용하는 길은 두지 않는다 |
| v2 받는 쪽이 `proto`가 없거나, JSON 정수가 아니거나, 음수이거나, u32 범위를 넘는 요청을 받음 | `Malformed` |
| v2 받는 쪽이 `proto`가 u32 안의 1·2가 아닌 값(0, 3 이상)인 요청을 받음 | `UnsupportedProtocol`(ACK에 자기 `proto`를 싣는다) |
| v2 dialer의 포트 발견이 포트 숫자만 돌려줌(지금 tasty의 `port` 출력·포트 파일) | 연결하지 않는다. 토큰이 없어 v2의 어느 목적도 열 수 없으므로 로컬 오류 `PeerTooOld { evidence: PortOnlyDiscovery }`로 끝낸다. 다시 걸지 않는다([기기 키·토큰](identity.md) "토큰 전달") |
| v2 dialer가 v1 받는 쪽에 연결 | v1 서버는 v2의 추가 params를 무시하고 `StreamAck{ok:false, proto:1, error}`를 보낸다. v2 dialer는 `ok:false`이고 `proto`가 1인 ACK를 `PeerTooOld { evidence: V1Ack }`(로컬 오류)로 끝낸다. 다시 걸지 않는다 |

v2의 거절 ACK는 `ok`·`proto`·`error`를 언제나 싣는다. `error`는 `ok:false`일 때 필수인 영어 한 문장이다. v1 클라이언트는 이 문자열을 `stream.open rejected: <error>`로 그대로 보여 주므로(`tasty:crates/tasty-ipc/src/client/stream.rs`) v1 사용자에게 보이는 문구는 이 값이다. `legacy_protocol` 거절의 `error`는 `unsupported stream proto 1 (server speaks 2); update Tasty on the connecting machine`로 고정한다. 앞부분은 지금 v1 서버의 거절 문구와 같은 모양이다(`tasty:src/adapters/production/tcp_ipc_server.rs` `validate_stream_proto`). 다른 사유의 `error` 문구는 `handshake.rs`가 사유마다 고정한다. v2 dialer는 `error`가 아니라 `reason`으로 분기한다.

tasty 전환 뒤에는 한쪽만 새 버전인 두 기기 사이 attach가 되지 않는다. 사용자에게는 거절 사유로 "상대를 업데이트하라"는 안내가 나간다(문구는 tasty 몫). 사용자 결정(2026-11-27): 마이그레이션은 지원하지 않는다. 허용 설정, 구버전 호환 계층, 별도 안내 작업을 두지 않는다. P2P 경로도 같다.

## 흐름 (SSH 경로)

메시지 1은 JSON 한 줄, 메시지 2부터는 Control 프레임 안의 JSON이다. 받는 쪽이 첫 줄로 `stream.open`인지 판정하는 지금 구조를 그대로 쓴다.

| 순서 | 방향 | 메시지 | 받는 쪽이 하는 검사 |
|---|---|---|---|
| 1 | dialer → acceptor | `stream.open` 줄. `params = {proto:2, purpose, token, device_id, instance_id, nonce, holder, caps, ext}` | `proto`·형식 검사, 토큰 상수 시간 비교. 실패하면 바로 거절 ACK |
| 2 | acceptor → dialer | `challenge = {device_id, instance_id, nonce, caps, sig}`. `sig`는 받는 쪽 키로 서명 대상(아래)에 서명한 값 | dialer: 서명 검증, 자기 인스턴스 비교, TOFU 판정 |
| 3 | dialer → acceptor | `proof = {sig}`. dialer 키로 서명 대상에 서명한 값 | 서명 검증, 자기 인스턴스 비교, TOFU 판정, 역할 검사 |
| 4 | acceptor → dialer | `ack = {ok, proto, reason?, error?, client_id?, bulk_credential?, ext?}` | — |

- 서명 대상은 아래 필드를 이 순서로 이어 붙인 바이트의 SHA-256이다. 각 필드는 4바이트 big-endian 길이 + 바이트로 넣어 경계가 모호하지 않게 한다.
  1. 도메인 구분 문자열 `tasty-net handshake v2`(UTF-8)
  2. 서명자 표지 `dialer` 또는 `acceptor`(UTF-8). 같은 대상에 양쪽이 서명하되 서로의 서명을 되쓰지 못하게 한다
  3. `proto`(u32 big-endian 4바이트), `purpose`(UTF-8), `holder`(UTF-8, 없으면 빈 바이트)
  4. dialer 기기 ID, acceptor 기기 ID(각 32바이트 공개키 원본)
  5. dialer 인스턴스 ID, acceptor 인스턴스 ID(UTF-8)
  6. dialer nonce, acceptor nonce(각 32바이트 원본)
  7. dialer `caps`, acceptor `caps`. 각 목록은 이름 개수(u32 big-endian) 뒤에 이름마다 4바이트 big-endian 길이 + 바이트를 이은 것이다. 이름은 바이트 오름차순으로 정렬한다. 빈 목록은 개수 0 하나다. 이 목록은 위 "각 필드는 4바이트 길이 + 바이트" 규칙의 예외다. 목록 전체를 그 길이로 한 번 더 감싸지 않는다. 고정 입력의 기대 SHA-256은 구현과 따로 계산한 값으로 시험이 고정한다. 이름 문법과 중복 처리는 아래 "capability"
  8. `ext`. 와이어의 `ext`는 JSON 문자열이고 그 안에 소비자의 JSON 텍스트가 들어 있다. 서명 대상은 그 문자열 값을 JSON 문자열로 풀어낸 UTF-8 바이트 그대로다. 다시 직렬화하지 않으므로 숫자 표기·키 순서가 양 끝의 `serde_json` feature(`arbitrary_precision` 등)에 따라 달라지지 않는다. 없으면 빈 바이트

  그래서 두 기기 ID, 역할, capability 제안, 도메인 요청이 이 채널 하나에 묶인다. 이 인코딩을 바꾸면 `proto`를 올린다.
- 메시지 2·3·4(와 P2P의 hello)는 Control 프레임 하나에 JSON 객체 하나다. 최상위 키 하나로 무엇인지 가른다: `{"challenge": {..}}`, `{"proof": {..}}`, `{"hello": {..}}`. ACK만 감싸지 않고 v1 `StreamAck`과 같은 평평한 객체(`ok` 키가 있음)다. 그래서 dialer는 메시지 2 자리에서 거절 ACK도 읽을 수 있다.
- 받는 쪽은 토큰 검사를 통과하기 전에는 challenge를 보내지 않는다. 토큰 없는 상대는 기기 ID조차 받지 못한다.
- 4번 ACK가 `ok:true`이면 양쪽이 일반 프레임 흐름으로 넘어간다. 그 뒤 첫 도메인 프레임은 목적마다 다르다(아래 "상태 표"의 "성공 ACK 뒤 첫 도메인 프레임"). heartbeat Ping은 이 규칙에 세지 않는다. 양쪽은 성공 ACK 직후부터 Ping을 보낼 수 있다([전송 추상화](transport.md) "heartbeat와 읽기 시간 제한").

## 흐름 (P2P 경로)

- P2P 연결은 QUIC의 TLS 1.3에서 양쪽 기기 키를 raw public key로 확인한다([P2P](p2p.md#인증)). 연결이 확인한 상대 기기 ID는 `P2pConnection::remote_device_id()`다(아래에서 "연결의 상대 기기 ID"). 받는 쪽 `tasty-net-p2p`는 그 기기 ID가 페어링 허용 목록에 있는지 QUIC 연결을 받은 직후에 본다(펀칭 요청 단계에서 이미 한 번 거른다). 없으면 스트림을 받지 않고 QUIC 연결을 종료 코드 `not_paired`(아래 "QUIC 종료 코드")로 닫는다. ACK를 보내지 않으므로 `not_paired`는 ACK의 `reason`이 아니라 QUIC 종료 코드이고, dialer는 이것을 로컬 오류 `HandshakeError::Closed(P2pCloseReason::NotPaired)`로 받는다.
- 메시지 1의 `token`·`nonce`와 메시지 2·3의 서명은 없다. 기기 ID는 연결의 상대 기기 ID로 정한다. 메시지 1의 `device_id`가 그 값과 다르면 `Malformed`. 기기 확인은 TLS가 한 번만 하고 handshake v2는 필드가 맞는지만 본다.
- 그래서 P2P 흐름은 1 → (challenge 대신 받는 쪽 정보 `hello = {device_id, instance_id, caps}`) → 4다. 메시지 1·hello·4의 필드 이름은 SSH 경로와 같다.
- 받는 쪽은 아래 "검사 순서"를 모두 마친 뒤에 hello와 성공 ACK를 이어 보낸다. 검사에 실패하면 hello 없이 거절 ACK만 보낸다. 그래서 거절된 상대는 받는 쪽 인스턴스 ID와 `caps`를 받지 못한다.
- dialer는 성공 ACK를 받은 뒤 hello의 `device_id`가 연결의 상대 기기 ID와 같은지, `instance_id`가 자기와 다른지 본다. 어긋나면 그 스트림을 닫고 로컬 오류로 끝낸다.
- 자기 기기 ID로 거는 연결은 `tasty-net-p2p`가 네트워크에 보내기 전에 `P2pConnectError::SelfAttach`로 끝낸다. transport 어댑터는 그것을 로컬 오류 `SelfAttach`로 분류한다. 인스턴스 ID 비교는 연결이 선 경우에만 한다([P2P](p2p.md)).

## 상태 표

| 경로 × 목적 | 메시지 1 필수 필드 | 이어지는 메시지 | 거절이 나는 단계와 형식 | 성공 ACK 뒤 첫 도메인 프레임(Ping 제외) |
|---|---|---|---|---|
| SSH · attach | `proto, purpose, token, device_id, instance_id, nonce, holder, caps` (+`ext`) | challenge → proof → ACK | 검사 1~3(아래): challenge 없이 바로 거절 ACK. 검사 4 이후: proof를 받은 뒤 거절 ACK. dialer 쪽 검사 실패: proof를 보내지 않고 닫음(로컬 오류) | workspace 제공 쪽이 보내는 도메인 descriptor(O2). 정방향은 acceptor, 역할 반전은 dialer([전송 추상화](transport.md) "역할") |
| SSH · request | `proto, purpose, token, device_id, instance_id, nonce, caps` | challenge → proof → ACK | attach와 같음. 역할 검사 없음 | dialer의 첫 요청 `{id, method, params}`. acceptor는 요청을 받기 전에 보내지 않는다 |
| SSH · bulk | `proto, purpose, token, instance_id, bulk_credential` (+`ext`) | ACK | 검사 1~3과 8~9 실패: 거절 ACK. 서명 없음(자격이 부모 링크의 인증을 잇는다) | 도메인이 정한다(tasty는 보내는 쪽의 `ClientLossNotify` 선언, 이어서 `BulkBegin`. [전송 추상화](transport.md) O12). 이 레포는 정하지 않는다 |
| P2P · attach | `proto, purpose, device_id, instance_id, holder, caps` (+`ext`) | hello → ACK | 페어링 실패: QUIC 연결 종료(`not_paired`). 검사 실패: hello 없이 거절 ACK | SSH · attach와 같음 |
| P2P · request | `proto, purpose, device_id, instance_id, caps` | hello → ACK | P2P · attach와 같음. 역할 검사 없음 | SSH · request와 같음 |
| P2P · bulk | `proto, purpose, instance_id, bulk_credential` (+`ext`) | ACK | 자격이 이 스트림과 같은 QUIC 연결 위 attach 링크의 것인지 본다. 그래서 상대 기기 ID는 메시지 1의 필드가 아니라 연결의 상대 기기 ID가 부모 링크의 상대와 같은 것으로 확인된다. 실패: 거절 ACK | SSH · bulk와 같음 |

거절 ACK를 보낸 쪽은 그 채널을 정상 종료로 닫는다. 상대가 ACK를 읽을 수 있게 송신을 끝낸 뒤 닫는다는 뜻이다(TCP는 `shutdown(Write)`, P2P는 `finish`). 성공 ACK 뒤에만 일반 프레임 흐름이 시작된다. P2P에서 채널을 닫는 것은 그 스트림만이고 QUIC 연결은 닫지 않는다. 그 연결이 거절로 비게 되면 거절 ACK를 읽은 dialer가 연결을 닫는다([전송 추상화](transport.md) "P2P의 닫기 범위"의 "연결을 닫는 때").

## 검사 순서

받는 쪽 `accept_handshake`는 아래 순서를 API 형태로 강제한다. 소비자의 도메인 콜백은 앞의 검사가 모두 통과한 뒤에만 불린다. 점유·hub 등록은 도메인 콜백 안에서 하므로 인증 전에 일어나지 않는다.

1. 메시지 1이 JSON 객체로 읽히는지와 `proto`(`Malformed`·`LegacyProtocol`·`UnsupportedProtocol`, 위 "구버전 처리"). 토큰이 없는 v1 요청도 여기서 `LegacyProtocol`이 된다
2. 토큰(SSH 경로). `token` 필드가 없으면 `TokenMissing`, 값이 틀리면(형식이 64자 hex가 아닌 경우 포함) `TokenInvalid`. P2P의 페어링 검사는 이보다 앞서 QUIC 연결 단계에서 끝난다
3. 목적별 필드(`Malformed`). `purpose` 값, 위 상태 표의 필수 필드, 필드 타입, `caps` 이름 문법, P2P의 `device_id`가 연결의 상대 기기 ID와 같은지. 토큰 뒤에 두므로 토큰 없는 상대는 어떤 필드가 틀렸는지도 알 수 없다. SSH 경로는 여기까지 통과해야 challenge를 보낸다
4. 서명(SSH 경로, proof를 받은 뒤, `SignatureInvalid`)
5. 자기 자신(`SelfAttach`). 기록을 바꿀 수 있는 TOFU보다 앞에 둔다. 자기 자신과의 연결이 빈 프로필에 자기 키를 기록해 두면, 사용자가 프로필 주소를 고친 뒤에도 그 기록 때문에 다시 등록해야 하기 때문이다
6. TOFU(`PeerKeyMismatch`). 소비자가 `PeerKeyStore`를 준 쪽만 본다. 저장소 자체가 실패하면 거절 사유가 아니다. 그 쪽은 ACK 없이 채널을 닫고 로컬 오류 `HandshakeError::Store`로 끝낸다. tasty dialer는 원격 프로필 이름으로 상대 키를 기록한다. 받는 쪽은 상대를 부를 이름이 없으므로 보통 주지 않고, 확인된 상대 기기 ID를 `Link::peer()`로 받아 기록·표시한다
7. 역할(`RoleRefused`). `holder = "acceptor"` 제안의 승인 대기도 여기다(아래 "역할 반전 승인의 기한")
8. bulk 자격(`purpose = bulk`일 때, `BulkCredentialInvalid`)
9. 소비자 도메인 콜백(`Domain`)

dialer 쪽도 2번 메시지를 받은 뒤 서명 → 자기 자신 → TOFU 순으로 보고, 실패하면 3번을 보내지 않고 닫는다.

### 역할 반전 승인의 기한

- 승인 대기는 `handshake_timeout`에 들어가지 않는다. `LinkTimeouts.role_proposal_timeout`(소비자가 줌)이 따로 잰다. 승인 콜백은 검사 1~6을 모두 통과한 뒤에만 부른다. 그래서 SSH에서는 토큰·서명, P2P에서는 페어링 목록에 있는 연결의 상대 기기 ID가 확인된 상대만 승인 대기에 들어간다. 받는 쪽은 승인 콜백을 부른 때부터 이 시간 안에 답이 없으면 `RoleRefused`로 거절한다. 그 밖의 단계는 `handshake_timeout`을 쓴다.
- dialer는 `holder = "acceptor"`로 연결할 때 ACK 기한을 `handshake_timeout + role_proposal_timeout`으로 잡는다. 양 끝이 같은 `LinkTimeouts` 값을 쓰는 것을 전제로 하고, 다르면 짧은 쪽이 먼저 끝난다.
- 도메인 등록은 검사 9의 콜백 안에서만 일어난다. 콜백은 승인이 돌아온 뒤 handshake가 아직 살아 있을 때(기한·취소·상대 종료가 먼저 이기지 않았을 때)만 불린다. 그래서 늦게 돌아온 승인은 등록을 남기지 않는다.
- 콜백이 돌려주는 수락 값은 소비자가 만든 등록 guard를 담는다. 성공 ACK를 다 쓰기 전에 기한·취소·쓰기 실패가 이기면 이 레포가 guard를 drop해 소비자가 등록을 되돌린다. ACK를 다 쓴 뒤 dialer가 기한으로 닫은 경우는 받는 쪽에서 성립한 링크가 곧 `PeerClosed`로 끝나는 보통 종료다.
- 받는 쪽은 ACK를 쓴 뒤 채널을 링크·bulk 채널·요청 채널로 넘길 때 소켓 timeout을 걸고, 넘기기 직전에 시도 취소와 한 순서로 그 채널을 시도에서 뺀다(dialer와 같은 방식). 취소가 먼저 왔으면 timeout 설정이 성공했어도 결과는 `Cancelled`이고 채널은 닫힌다. 이 설정이 실패했을 때 시도 취소가 이미 걸려 있으면 ACK를 보냈어도 결과는 `Cancelled`다. 채널은 호출자에게 가지 않고 닫히며(attach는 bulk 자격도 거둔다), 상대는 채널이 닫힌 것으로 본다. 취소가 없으면 P2P 종료 코드가 있을 때 `Closed`다. 끊긴 연결을 뜻하는 오류면 `PeerClosed`이고, 그 밖에는 `Io`다(`option_failed`). 판정이 `Io`면 그 글을 받는 쪽의 비밀(기대 토큰, bulk 채널에서는 메시지 1의 bulk 자격, attach에서는 성공 ACK가 보낸 bulk 자격)로 가리고, 같은 종류의 새 오류로 돌려준다. 설정 오류 자체와 그 OS 코드는 싣지 않는다(`accept_on`, [전송 추상화](transport.md#상대-글의-비밀-가림)). 받는 쪽의 이 인계(링크·bulk 채널·요청 채널)는 그 결과를 돌려준다. handshake 중 프레임을 읽고 쓰기 전의 timeout 설정 실패도 같은 규칙이다. 거는 쪽도 같다. handshake 중 설정 실패가 `Io`로 판정되거나 ACK 뒤 링크·bulk 채널·요청 채널의 timeout 설정이 실패하면, 그 글을 그 시도가 보낸 비밀(토큰, bulk 채널과 attach ACK 뒤에는 bulk 자격도)로 가린 같은 종류의 새 오류로 돌려준다. 거는 쪽에서는 handshake가 끝날 때 그 결과에 리스너 판정을 붙일 수 있다(`explain`). 판정은 채널에 판정 정보가 있을 때만 붙는데, 그 정보는 SSH 터널을 지나는 채널에만 있다(`open_through`). 그 결과가 원격 리스너 없음이나 채널 열기 거절이 되고, 판정이 없으면 `PeerClosed`로 남는다. `Link::open_bulk_with_cancel`은 이 판정과 프레이밍보다 먼저, handshake가 성공했든 실패했든 그 채널을 호출자의 시도 취소와 한 순서로 시도에서 뺀다. 취소가 먼저면 결과는 `Cancelled`이고 판정을 기다리지 않는다([전송 추상화](transport.md#시도-취소-닫기-회수)). 상대가 연결을 reset하면 macOS는 소켓 옵션을 `EINVAL`로 거부한다. 그래서 TCP 채널의 제어는 OS가 거부한 timeout 설정(OS 코드가 있는 오류)만 소켓에 남은 오류(reset)로 설명한다. 그 오류는 처음 한 번 소켓에서 꺼내 보관하고 뒤의 거부에도 돌려준다. 꺼내 보관한 오류가 없거나 OS 코드가 없는 실패(표준 라이브러리가 거부한 0초 timeout 등)는 설정 오류를 그대로 돌려준다(`TcpControl`, 시험 `a_timeout_call_on_a_reset_tcp_channel_gives_the_reset`). 이것은 제어가 돌려주는 값이고, handshake의 결과로는 위처럼 판정한 뒤 `Io`면 가린 새 오류가 된다.

## 필드

| 필드 | 메시지 | 뜻 |
|---|---|---|
| `proto` | 1, 4 | 2 |
| `purpose` | 1 | `attach` · `bulk` · `request` |
| `token` | 1 | 받는 쪽 인스턴스의 연결 토큰, 64자 소문자 hex([기기 키·토큰](identity.md)). SSH 경로만 |
| `device_id` | 1, 2 | 기기 ID 문자열 |
| `instance_id` | 1, 2 | 인스턴스 ID(소비자가 준 불투명 문자열). 비어 있으면 안 된다: 받는 쪽은 메시지 1의 빈 값을 `malformed`로 거절하고, dialer는 challenge·hello의 빈 값을 프로토콜 오류로 본다. 같은 규칙으로 dialer 설정 `DialConfig::new`와 받는 쪽 설정 `AcceptConfig::new`가 빈 값을 `InvalidInstanceId`로 돌려준다. 자기 자신 판정용 |
| `nonce` | 1, 2 | 32바이트 난수의 hex. SSH 경로만 |
| `holder` | 1 | `dialer` · `acceptor`. `purpose = attach`일 때만 |
| `caps` | 1, 2 | 이 레포 수준 capability 이름 목록(예: `net.request`, `net.topology`). 모르는 이름은 무시 |
| `ext` | 1, 4 | 도메인 확장. 소비자의 JSON 텍스트를 담은 JSON 문자열(위 서명 대상 8번). 이 레포는 해석하지 않는다 |
| `sig` | 2, 3 | ed25519 서명의 hex |
| `ok`, `error` | 4 | v1 `StreamAck`과 같은 뜻. `error`는 `ok:false`이면 필수인 영어 한 문장이다. v1 클라이언트는 이 값을 그대로 보여 준다(위 "구버전 처리") |
| `reason` | 4 | 거절 사유(아래). `ok:false`일 때 |
| `client_id` | 4 | 받는 쪽이 붙인 연결 번호. tasty가 `ext`가 아니라 여기에 싣는 것은 v1과의 모양 호환 때문이다 |
| `bulk_credential` | 1, 4 | `purpose = attach` 성공 ACK가 발급하고, `purpose = bulk` 메시지 1이 싣는다. 아래 "bulk 자격" |

## 거절 사유

거절 사유는 enum `RejectReason`이다. 와이어에는 snake_case 문자열로 싣는다. 모르는 값은 `Unknown(String)`으로 읽는다. 문구는 소비자가 만든다.

| 값 | 뜻 | 다시 걸어도 되는가(`is_retryable`) |
|---|---|---|
| `malformed` | 메시지 형식 오류, 필드 타입 틀림. bulk 요청에서 `bulk_credential`이 없거나 타입·길이가 틀린 경우도 여기다 | 아니오 |
| `legacy_protocol` | 상대가 v1(토큰 없음) | 아니오 |
| `unsupported_protocol` | `proto` 값이 다름 | 아니오 |
| `token_missing` | 토큰이 없음 | 아니오 |
| `token_invalid` | 토큰이 틀림 | 아니오 |
| `signature_invalid` | 서명 검증 실패 | 아니오 |
| `peer_key_mismatch` | TOFU 기록과 다른 기기 키 | 아니오 |
| `self_attach` | 같은 인스턴스끼리 연결 | 아니오 |
| `role_refused` | 받는 쪽이 요청한 역할을 받지 않음(역방향 제안 거절 포함) | 아니오 |
| `bulk_credential_invalid` | 형식은 맞지만 받는 쪽이 발급한 적 없거나 이미 폐기된 bulk 자격 | 아니오 |
| `domain` | 소비자 도메인 콜백이 거절. `ext`에 소비자 코드(예: `conflicting_targets`)를 싣는다 | 소비자가 정함 |
| `busy` | 받는 쪽이 지금 받을 수 없음(동시 handshake 상한 등) | 예 |

시간 초과와 취소는 와이어 사유가 아니라 로컬 오류(`HandshakeError::TimedOut`·`Cancelled`)다. P2P 페어링 거절은 ACK 사유가 아니라 QUIC 연결 종료 코드다(아래). 연결 시도 전이나 펀칭 단계에서 끝나는 P2P 로컬 오류(`Disabled`·`PeerNotFound`·`Declined`·`NatUnsupported`·`PunchFailed` 등)는 ACK가 오가지 않으므로 와이어 사유가 아니라 `P2pConnectError`다([P2P](p2p.md#재시도와-포기)).

### QUIC 종료 코드

기기 사이 QUIC 연결 전체를 닫을 때 quinn `Connection::close(error_code, reason)`에 싣는 값이다. 서버 조정 연결의 종료 코드는 따로 있다([rendezvous](rendezvous.md#메시지)). `error_code`는 QUIC `VarInt`, `reason`은 같은 이름의 ASCII 바이트다. 읽는 쪽은 `error_code`로만 판정한다.

| `error_code` | `reason` | `P2pCloseReason` | `is_retryable` |
|---|---|---|---|
| 0 | `closed` | `Closed`(보통 종료, 마지막 채널이 닫힘·endpoint 종료) | 예 |
| 1 | `not_paired` | `NotPaired` | 아니오 |
| 2, 3 | — | 쓰지 않음(예약) | — |
| 4 | `session_mismatch` | `SessionMismatch`(받는 쪽이 받은 연결의 TLS 기기 ID가 그 주소의 펀칭 세션 상대와 다름, [P2P](p2p.md#펀칭-절차) 9) | 아니오 |
| 그 밖 | — | `Unknown(u64)` | 아니오 |

- 2와 3은 iroh 설계의 `direct_path_timeout`·`direct_path_lost`였다. 중계 경로가 없어 직접 경로를 기다리거나 잃는 사유가 없으므로 없앤다. 번호는 다시 쓰지 않는다. 받으면 `Unknown(2)`·`Unknown(3)`이다.
- `P2pCloseReason`과 이 표는 `tasty-net-p2p`가 정의한다. 숫자 코드가 P2P 크레이트의 와이어 값이고, 의존 방향이 transport → p2p이기 때문이다([크레이트 구성](crates.md#p2p-크레이트-격리)). transport는 feature `p2p`일 때 그 enum을 다시 내보내 `HandshakeError`와 `Link`에 싣는다([전송 추상화](transport.md#feature-p2p)). 정의는 `tasty-net-p2p`의 `close` 모듈에 있고, `tasty_net_transport::P2pCloseReason`은 그 다시 내보내기다.
- handshake 중에 받으면 `HandshakeError::Closed(P2pCloseReason)`이다.
- 링크가 선 뒤에 받으면 읽기·쓰기는 `ReadFailure::PeerClosed`로 끝나고, 사유는 `Link::close_reason() -> Option<P2pCloseReason>`으로 읽는다. 이 쪽이 닫았으면 이 쪽이 보낸 사유가 들어 있다.
- 상대가 종료 프레임(CONNECTION_CLOSE)을 받은 경우에만 같은 사유를 얻는다. 받지 못하면 QUIC idle timeout으로 끝나고 `ReadFailure::HeartbeatTimeout`, `close_reason()`은 `None`이다([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) §10.2, quinn `Connection::close` 설명).

## 도메인 확장

- `ext`는 소비자가 채우고 소비자가 검사한다. 이 레포는 문자열을 그대로 넘기고, 소비자가 그 안의 JSON을 읽는다. tasty는 `target`·`target_workspace`·`bulk_workspace`를 `ext`에 그대로 싣는다.
- 소비자 도메인 콜백은 `ext`를 받아 수락(ACK의 `ext`와 bulk grant를 돌려줌)이나 거절(`domain` 사유와 코드)을 돌려준다. 콜백은 dialer가 보낸 그대로의 `ext`와 peer 값(`instance_id`·caps)을 받는다. 그 안에는 받는 쪽의 비밀(기대하는 토큰, bulk 채널의 bulk 자격)이 그대로 있을 수 있으므로, 콜백이 그 값을 로그나 화면에 쓰려면 `PeerInfo::shown_instance_id`·`shown_caps`와 `AttachRequest::shown_ext`·`BulkRequest::shown_ext`를 쓰거나(요청의 `Debug`도 이 표시형을 싣는다) 스스로 가린다([전송 추상화](transport.md#상대-글의-비밀-가림) "상대 글의 비밀 가림"). 거절 ACK의 `ext`는 `{"code": "<코드>"}` JSON 텍스트이고, dialer는 `domain_code(ext)`로 코드를 읽는다. bulk 채널의 도메인 콜백은 부모 링크와 그 grant를 함께 받는다.
- tasty 쪽 계약: `target`·`target_workspace`·`bulk_workspace`는 서로 배타다. 둘 이상이면 `domain` + `conflicting_targets`로 거절한다([레포 경계](repo-boundary.md) "`StreamOpenParams` 도메인 필드").

## bulk 자격

인스턴스 공용 토큰과 기기 ID만으로는 같은 기기의 두 세션을 구분하지 못한다. 그래서 bulk 채널을 부모 attach 링크에 묶는다.

- 발급·검증 주체는 부모 링크의 acceptor다. bulk 채널은 언제나 부모 링크의 dialer가 열고 acceptor가 받으므로([전송 추상화](transport.md) "채널 대응") 정방향(acceptor = workspace 제공 쪽)과 역할 반전(acceptor = holder B) 모두 같은 규칙이 성립한다.
- `purpose = attach` 성공 ACK에 `bulk_credential`(32바이트 난수의 hex)을 싣는다. acceptor 라이브러리는 자격 → (부모 링크, grant)를 기억한다. grant는 acceptor 소비자의 도메인 콜백이 attach 수락 때 돌려준 불투명 바이트다(tasty 정방향은 workspace ID와 점유 세대, 역할 반전은 holder 쪽 mirror 세션 표지).
- bulk 채널의 메시지 1은 `purpose = bulk`, 토큰(SSH), `bulk_credential`을 싣는다. SSH 경로에서도 서명은 다시 하지 않는다. 자격이 인증된 부모 링크에서 나왔기 때문이다.
- 부모 링크가 끝나면 그 자격은 폐기된다. 폐기된 자격의 bulk 요청은 `bulk_credential_invalid`.
- 등록과 종료의 순서는 acceptor의 부모 링크 상태 잠금 하나로 정한다.
  1. attach 수락: 자격을 만들어 표에 넣은 뒤 성공 ACK를 쓴다. ACK 쓰기가 실패하거나 기한·취소가 먼저 이기면 같은 잠금 아래에서 자격을 빼고 링크를 세우지 않는다.
  2. bulk 수락: 잠금 아래에서 자격을 찾고, 부모가 살아 있으면 그 bulk 채널을 부모의 자식으로 등록한 뒤 잠금을 풀고 도메인 콜백과 성공 ACK로 간다. 부모가 이미 끝났으면 `bulk_credential_invalid`로 거절한다.
  3. 부모 종료: 잠금 아래에서 부모를 끝남으로 표시하고 자격을 빼고 자식 목록을 가져온 뒤, 잠금 밖에서 자식들을 강제 종료로 닫는다.

  그래서 종료와 경쟁한 bulk는 2에서 거절되거나, 자식으로 등록돼 3에서 닫힌다. 확정 시점은 2의 자식 등록 하나다. 성공 ACK 송신은 잠금 밖이라 3과 겹칠 수 있지만 결과는 하나다. 자식으로 등록된 bulk는 부모 종료가 오면 ACK가 나갔든 아니든 3에서 강제 종료로 닫히고, 그 채널의 등록 guard도 그 닫기에서 drop된다. dialer는 ACK를 읽기 전에 닫혔으면 `HandshakeError`, ACK를 읽은 뒤면 bulk 채널의 `PeerClosed`(O12의 결과 불명)로 본다.
- 링크 ID: attach 링크의 양 끝이 함께 아는 식별자다. `link_id` = SHA-256(`tasty-net link id v1`(UTF-8) ‖ `bulk_credential`의 32바이트 원본)의 앞 16바이트, 소문자 hex 32자. 양 끝이 성공 ACK 뒤에 각자 계산하고 와이어로 따로 보내지 않는다.
  - 이 값을 고른 근거: 이미 있는 값 가운데 (1) 두 경로(SSH·P2P) 모두에서 (2) 양 끝이 같이 알고 (3) attach 링크마다 다른 것은 `bulk_credential`뿐이다. nonce와 서명 대상 해시는 SSH 경로에만 있다(P2P 흐름에는 nonce가 없다). 기기 ID·인스턴스 ID·holder·workspace는 같은 두 기기 사이 병렬 attach를 가르지 못한다. 연결 목록의 `ConnectionId`는 기기마다 따로 매기는 번호라 양 끝이 다르다.
  - 자격 원본을 그대로 쓰지 않고 해시하는 근거: 자격은 bulk 채널을 여는 비밀이고 링크 ID는 토폴로지 응답에 실려 다른 기기로 간다. 단방향 해시라 링크 ID에서 자격을 되찾을 수 없다. 도메인 문자열로 서명 대상 해시와 섞이지 않게 한다. SHA-256은 transport가 이미 쓰는 `sha2`다.
  - 자격이 링크 수명 동안 바뀌지 않으므로 링크 ID도 바뀌지 않는다. 재연결은 새 링크라 새 ID다.
- 자격은 링크 수명 동안 바뀌지 않는다. 그래서 자격을 갱신하는 메시지가 없다. grant가 지금도 유효한지는 bulk handshake마다 acceptor의 도메인 콜백이 (부모 링크, grant)를 받아 판단한다. grant가 바뀌었으면 `domain` 사유로 거절한다.
- 이미 열린 bulk 채널의 수명:

  | 일어난 일 | 열린 bulk 채널 | 완료 인가 |
  |---|---|---|
  | 부모 링크의 정상 종료 | 이 레포가 강제 종료로 닫는다. SSH는 그 bulk 소켓을 닫고(터널은 다른 채널이 쓰면 남는다), P2P는 부모와 함께 그 스트림을 닫는다 | 전송이 끝까지 가지 못하므로 결과 불명(O12) |
  | 부모 링크의 강제 종료 | 위와 같다 | 위와 같다 |
  | grant 변경(부모는 살아 있음) | 이 레포는 끊지 않는다 | tasty가 commit 시점에 확인한다. 지금도 활성 holder와 registration이 바뀌었으면 완료를 거절한다(`tasty:src/remote/server.rs` `finalize_bulk_transfer`) |

  열리는 중인 bulk 채널을 거는 쪽이 취소하면(`Link::open_bulk_with_cancel`) 그 열기의 채널만 강제 종료한다. 부모 링크와 다른 bulk 채널은 남는다. 받는 쪽이 보는 것은 하나로 정해지지 않는다. 메시지 1이 닿기 전이면 handshake를 시작하지 않거나 첫 줄 읽기에서 실패한다. 닿은 뒤면 ACK 쓰기·인계에서 실패하거나(지역 guard는 그 자리에서 drop된다), bulk 채널을 받아 다음 I/O에서 종료를 본다(넘긴 guard는 받는 쪽 bulk 채널이 쥐고 부모 종료로도 풀린다). 받는 쪽 도메인 콜백은 거는 쪽의 핸들을 모르므로, 거는 쪽은 그 콜백이 끝나기 전에 돌아올 수 있다. 아직 데이터 전송 전이라 O12(결과 불명)와는 다르다.

  이 규칙은 지금 tasty 동작을 바꾼다. 지금 tasty 서버는 부모 attach 연결의 writer를 정리한 뒤 메인 루프에 `Disconnected`를 넣어 점유를 해제하므로(`tasty:src/adapters/production/tcp_ipc_server.rs` `finish_stream_connection`), 그 사이에 도착한 별도 bulk 연결의 commit은 이전 점유를 보고 저장되고 결과가 같은 bulk 연결로 돌아올 수 있다(완료 인가 `tasty:src/remote/transfer_spool.rs` `current`는 bulk 연결의 등록과 점유를 볼 뿐 부모 소켓의 EOF를 보지 않는다). 새 설계에서는 부모 종료가 bulk 채널을 먼저 닫으므로 그 결과는 보내는 쪽에 오지 않는다. 부모 종료와 저장 완료가 겹칠 때 보내는 쪽이 받는 결과는 결과 불명(O12, 자동 재시도 없음)이다. 받는 쪽에서 이미 저장된 파일은 되돌리지 않는다.

## capability

- `caps`는 이 레포 수준의 기능만 담는다: `net.request`(요청 채널), `net.topology`(토폴로지 질의). attach 도메인 capability(`ipc.stream.*`)는 지금처럼 tasty descriptor에 둔다.
- 이름 문법: ASCII 소문자·숫자로 시작하고 소문자·숫자·`.`·`_`·`-`만 쓰는 1~64바이트. 그래서 빈 이름과 줄바꿈이 들어갈 수 없다. 한 목록에 같은 이름이 두 번 있으면 `malformed`다. 서명 인코딩은 위 "흐름 (SSH 경로)" 7번이다.
- 상대가 모르는 capability는 무시한다. 기능을 쓰기 전에 상대의 `caps`를 본다.
