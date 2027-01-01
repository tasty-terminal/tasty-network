# 전송 추상화, 채널, 역할

`tasty:<경로>`는 tasty 레포 698aa49e03 기준이다. 아래 타입·함수 이름은 `tasty-net-transport`의 정본 이름이다. 시그니처는 구현 때 정하되 이름과 계약은 이 문서를 따른다.

## 용어

| 용어 | 뜻 |
|---|---|
| 전송(transport) | 두 기기 사이에 바이트 채널을 만드는 방법. SSH 정방향, SSH 역할 반전, P2P(`tasty-net-p2p`의 quinn 연결을 쓰는 어댑터), 시험용 메모리 |
| 채널(channel) | 순서를 지키는 양방향 프레임 흐름 하나. SSH에서는 터널을 지나는 TCP 연결 하나, P2P에서는 QUIC 양방향 스트림 하나 |
| 링크(`Link`) | handshake를 마친 채널 묶음. 목적(`purpose`)이 `attach`이면 순서 채널 하나와 나중에 여는 bulk 채널들을 가진다 |
| dialer / acceptor | 채널을 연 쪽 / 받은 쪽. SSH를 누가 띄웠는지, 누가 holder인지와 별개다 |

## 전송 trait

두 층으로 나눈다. 전송마다 다른 것은 아래 층(`RawChannel`)뿐이고, handshake·heartbeat·링크 수명은 위 층이 모든 전송에 같게 한다.

- `RawChannel`: 전송 구현이 제공하는 채널 하나. 읽기 반쪽(`Read`), 쓰기 반쪽(`Write`), 제어(`ChannelControl`: `set_read_timeout`, `set_write_timeout`, `shutdown_write`, `shutdown_and_wake`, P2P의 `close_reason`)로 나눌 수 있다.
- `Transport`: `connect(&self, target, &AttemptCancel) -> Result<Connection, ConnectError>`로 순서 채널을 연다. `Connection`은 그 채널(`channel`)과 이번 연결이 닿은 끝점(`endpoint: Endpoint`)이다. 같은 끝점에 두 번째 채널(bulk·요청)을 여는 `Endpoint::connect_more`가 있고, `Transport::connect_more(&Endpoint, ..)`는 그것을 부른다. 끝점은 SSH 경로의 토큰(발견한 연결 레코드의 것)이나 P2P 연결이 확인한 상대 기기 ID(`P2pConnection::remote_device_id()`)도 들고 있어 handshake가 쓴다. SSH 구현은 터널을 한 번 만들고 그 로컬 포트에 TCP를 다시 연다. P2P 구현은 같은 QUIC 연결에 양방향 스트림을 하나 더 연다.
- `Listener`: 받는 쪽. `accept() -> Result<RawChannel, AcceptError>`. SSH 경로에서는 소비자의 루프백 TCP listener가 받은 소켓을 `RawChannel::from_tcp`로 감싼다. 첫 줄 분기(`stream.open`인지 일반 JSON-RPC인지)는 소비자가 하고, 이미 읽은 바이트를 넘긴다(아래 "받는 쪽 진입").
- 위 층 함수: `dial_handshake`(dialer)와 `accept_handshake`(acceptor)가 `RawChannel`에 handshake v2를 돌려 `Link`(또는 bulk·요청 채널)를 만든다([handshake v2](handshake.md)).

`Link`가 소비자에게 주는 것:

| 항목 | 계약 |
|---|---|
| `take_ordered()` | 순서 채널의 `ChannelReader`·`ChannelWriter`를 한 번만 꺼낸다. 읽기 스레드와 쓰기 스레드가 따로 가진다 |
| `open_bulk(ext)` | 부모 링크의 bulk 자격으로 bulk 채널을 연다([handshake v2](handshake.md) "bulk 자격") |
| `open_bulk_with_cancel(ext, cancel)` | `open_bulk`와 같은 열기를 호출자의 `AttemptCancel` 아래에서 한다. 다른 스레드의 `cancel()`은 그 열기를 `HandshakeError::Cancelled`로 끝내고 그 열기의 채널만 강제 종료한다. 링크, 순서 채널, 이미 연 bulk 채널, 공유 SSH 터널·QUIC 연결은 남는다. 이미 취소된 핸들이면 곧 `Cancelled`다. 취소는 그 열기가 채널을 시도에서 뺄 때까지 효력이 있다. 빼는 때는 handshake 결과가 나온 직후, 그 결과를 판정하거나 쓰기 전이다. 그보다 먼저 온 취소는 성공이든 실패든 이긴다. 그 뒤의 취소는 돌려준 채널도 오류도 바꾸지 않는다. 열기마다 새 핸들을 쓴다(아래 "시도 취소, 닫기, 회수"). `open_bulk(ext)`의 결과는 바뀌지 않는다 |
| `peer()` | handshake가 확인한 상대 정보: 기기 ID, 인스턴스 ID, 역할, capability 목록, 전송 종류. 전송 종류는 `TransportKind{Ssh, Tcp, P2p, Memory}`이고 이 쪽에서 본 값이다. SSH 경로의 받는 쪽은 루프백 listener가 받은 소켓이라 `Tcp`이고, 역할 표(아래 "역할")는 `Ssh`·`Tcp`에 같다 |
| `closer()` | 복제 가능한 `LinkCloser`. 강제 종료와 끝 사유 확정 |
| `Drop` | 그 링크의 모든 채널(이미 꺼낸 순서 채널의 반쪽 포함)을 양쪽으로 닫고 bulk 자격을 폐기하고, 내부 워커 스레드를 join하고, SSH 터널 참조를 놓는다. 그 터널의 마지막 참조였으면 터널 자식을 끝내고 회수한다(아래 "터널 수명과 재연결") |

`ChannelReader::read_frame`은 `tasty-net-frame`의 `read_frame`을 쓰고 실패를 `ReadFailure`로 분류해 돌려준다. `ChannelWriter::write_frame`은 헤더와 payload를 한 버퍼로 모아 `write_all`을 한 번 부르고 `flush`한다(`tasty:crates/tasty-ipc/src/stream.rs` `write_frame`). `write_all`이 안에서 부분 쓰기를 다시 시도하므로 시스템 호출 하나를 보장하지는 않는다.

### 받는 쪽 진입

tasty 서버는 포트 하나에서 첫 줄을 읽어 `stream.open`이면 스트림으로, 아니면 요청·응답 루프로 보낸다(`tasty:src/adapters/production/tcp_ipc_server.rs` `handle_connection`). 그 첫 줄을 읽은 `BufReader`에는 이미 다음 바이트가 들어와 있을 수 있다. `accept_handshake`는 `(RawChannel, first_line, buffered: Vec<u8>)`를 받아 버퍼 바이트를 먼저 읽고 소켓으로 이어 읽는다. 버퍼를 버리면 첫 프레임이 사라진다.

인증 전 읽기의 경계:

- SSH 경로에서는 첫 줄을 소비자가 읽는다. 그래서 첫 줄의 크기 상한과 기한은 소비자 책임이다. tasty는 지금처럼 요청 줄 크기 상한과 첫 줄 전체 기한으로 읽고, 넘으면 거절하고 닫는다(`tasty:src/adapters/production/tcp_ipc_server.rs` `read_first_line`·`read_line_capped`). 이 레포는 같은 일을 하는 도우미 `read_first_line(reader, max_len, deadline)`을 주고, `accept_handshake`는 받은 첫 줄 길이가 `MAX_HANDSHAKE_LINE`(구현이 정하는 상수, tasty 요청 줄 상한 이하)을 넘으면 `malformed`로 거절한다.
- `LinkTimeouts.handshake_timeout`은 첫 줄을 받은 뒤부터 ACK까지의 전체 기한이다. 첫 줄 기한과 합쳐 인증 전 연결 하나가 머무는 시간의 상한이 된다. 구현은 프레임을 읽고 쓰기 전마다 남은 시간을 소켓 timeout으로 다시 걸고, 프레임 하나가 끝난 직후와 도메인 콜백 직전에 전체 기한을 확인해 지났으면 `TimedOut`으로 끝낸다. 다만 프레임 하나 안에서는 부분 읽기·쓰기마다 시스템 호출 timeout이 다시 적용되므로, 상대가 바이트를 조금씩 보내면 그 프레임 하나가 끝나기까지는 기한을 넘을 수 있다. 최악은 프레임 크기(바이트 수)에 남은 시간을 곱한 만큼이고, 그 프레임은 끝난 직후의 확인에서 거절된다. 역할 반전 승인 대기만 이 기한 밖이고 `role_proposal_timeout`이 따로 잰다([handshake v2](handshake.md) "역할 반전 승인의 기한"). 승인 대기는 검사 순서 1~6(전송별 인증: SSH는 토큰·서명, P2P는 페어링 목록의 `remote_device_id()`와 메시지 1 검사)을 통과한 연결에만 생긴다.
- P2P 경로에서는 스트림을 이 레포가 받으므로 첫 메시지의 크기 상한과 기한도 이 레포가 건다(같은 상수와 `handshake_timeout`).

### 상대 글의 비밀 가림

dialer는 메시지 1에 연결 토큰(SSH 경로)을, bulk 채널의 메시지 1에 bulk 자격을 싣는다. 상대는 받은 값을 자기가 채우는 글에 넣어 돌려보낼 수 있다. 그러면 그 비밀이 소비자의 오류·연결 목록·이벤트·`Debug`·로그로 나간다. 그래서 dialer 쪽 handshake와 요청 클라이언트는 상대 글이 이 끝 밖으로 나가는 자리(오류·원인·이벤트·연결 목록·`Debug`, 그리고 그것을 옮기는 FFI 레코드)에서 그 시도가 보낸 비밀을 가린다(`crates/tasty-net-transport/src/secrets.rs`). 판정과 판정에 쓰이는 입력은 상대가 보낸 그대로 쓴다(아래 "원값을 쓰는 판정").

- 가리는 글: 거절 ACK의 `error`·`ext`·모르는 `reason` 코드(`HandshakeError::Rejected`, 그것에서 나온 `Cause::Rejected`), 성공 ACK의 `ext`의 표시형(`Link::shown_ext`·`BulkChannel::shown_ext`, `BulkChannel`의 `Debug`, FFI의 `ext()`), 상대의 `instance_id`와 capability 이름의 표시형(`PeerInfo::shown_instance_id`·`shown_caps`, 그것을 복제하는 연결 목록의 `peer.instance_id`, `PeerInfo`의 `Debug`), 요청 응답의 `error` 값(`RequestError::Remote`, 문자열과 객체 키), handshake의 I/O 오류 글(attach·request·bulk 모두. 성공 ACK 뒤 링크나 채널을 넘기기 전의 프레이밍 실패도 포함한다. `HandshakeError::Io`와 그것에서 나온 `Cause::ConnectFailed`, bulk 채널을 열 때의 `Connect(ConnectError::Io)`·`Connect(ConnectError::P2p(P2pError::Io))`: 종료 문구를 I/O 오류 글에 싣는 전송을 위한 것이다. P2P의 스트림 열기 오류는 아래 "QUIC 연결 단위 종료"대로 종료 문구를 싣지 않는다. SSH 판정은 가리기 전 오류로 한다), 성립한 링크·bulk 채널의 읽기·쓰기 오류 글(`ChannelReader::read_frame`의 `ReadError`가 `source()`로 싣는 I/O 오류, `ChannelWriter::write_frame`·`half_close`의 오류. 상대 글을 오류 글에 직접 싣는 전송을 위한 것이다. handshake가 프레이밍할 때 그 링크의 비밀을 채널에 넘기고, 모든 전송의 양쪽 끝이 같다), SSH 포트 발견 레코드의 `instance_id`(연결 목록에 미확인으로 들어가는 값, 그 레코드의 토큰으로 가린다. handshake가 거절돼도 목록에 남는 값이다). `PeerInfo`의 `Debug`가 표시형을 쓰므로 그것을 싣는 `Link`·`BulkChannel`·`RequestClient`의 `Debug`도 가려진다.
- 원값을 쓰는 판정: 판정과 판정에 쓰이는 입력은 상대가 보낸 그대로 쓴다. 서명 대상, 자기 인스턴스 비교, 인스턴스 ID 규칙 검사, 받는 쪽의 토큰·bulk 자격 대조, SSH 터널 공유 키(발견 레코드의 인스턴스 ID), 소비자에게 주는 `PeerInfo::instance_id`·`caps`·`has_cap`(같은 상대인지, capability가 있는지)과 `Link::ext`·`BulkChannel::ext`(성공 ACK·요청의 `ext` JSON), 받는 쪽 도메인 콜백 입력(`AttachRequest`·`BulkRequest`의 peer와 `ext` JSON, `accept_request`·역할 반전 제안의 peer)이다. 도메인 콜백과 `ext`를 읽는 소비자는 앱의 판정 코드라 `ext` JSON의 필드(`target`·`target_workspace` 등)를 보낸 그대로 읽어야 한다. 가린 글에서는 비밀이 걸친 필드가 사라질 수 있다. 그래서 콜백이 받는 값에는 이 끝의 비밀이 그대로 있을 수 있고, 콜백이 그 값을 로그나 화면에 쓰려면 `PeerInfo::shown_instance_id`·`shown_caps`, `AttachRequest::shown_ext`·`BulkRequest::shown_ext`, `Link::shown_ext`를 쓰거나 스스로 가린다. `AttachRequest`·`BulkRequest`의 `Debug`는 peer와 `ext`의 표시형을 싣는다. 연결 목록과 이벤트의 `peer.instance_id`는 가린 표시형이라 같은 상대 판정에 쓰지 않는다(서로 다른 ID가 가린 뒤 같아질 수 있다).
- 가리는 비밀: 그 채널이 보낸 연결 토큰, 그리고 attach 링크와 그 bulk 채널에서는 그 링크의 bulk 자격(attach 성공 ACK가 준 값이라 그 ACK의 `ext`와 상대 정보에도 건다). 토큰은 `[token]`, bulk 자격은 `[bulk_credential]`이 된다.
- 찾는 형태: 비밀의 hex(대소문자 무관)와, 그 바이트가 유효한 UTF-8이면 바이트 문자열 그대로(상대가 hex를 풀어 글로 보낼 수 있다). 원문에서 모든 비밀의 일치 구간(겹치는 일치 포함)을 먼저 찾고, 겹치거나 붙은 구간을 하나로 합쳐 그 안의 비밀 표식으로 한 번에 바꾼다. 비밀의 바이트가 표식을 품으면 바꾼 결과에서 비밀이 다시 생길 수 있어서, 일치가 없을 때까지 되풀이한다(표식이 비밀보다 짧아 한 번 바꿀 때마다 글이 줄어드므로 끝난다). 다른 방식으로 바꿔 넣은 값(escape, base64 등)은 찾지 못한다. 가림은 돌려보낸 비밀이 화면과 로그에 그대로 나가는 것을 막을 뿐이고, 상대를 믿을 수 있게 하지 않는다.
- QUIC 연결 단위 종료: P2P에서 상대가 QUIC 연결을 닫으면(quinn `ConnectionError`의 `ApplicationClosed`·`ConnectionClosed` 등, 그것을 안에 든 스트림 읽기·쓰기 오류와 스트림 열기 오류, 연결 종료 대기) `tasty-net-p2p`는 상대의 종료 문구를 싣지 않는다. 오류는 지금의 분류(`ConnectionReset` 등, 그래서 `ReadFailure::PeerClosed` 판정이 그대로다)와 종료 코드만 담은 고정 글이고 quinn 오류를 안쪽 오류로 두지 않는다(`conn::logged_connection`). P2P endpoint 이벤트의 연결 종료 원인(`P2pEvent::Transition`의 `cause`, `P2pConnectionInfo::last_cause`·`history`)도 같다. 한 QUIC 연결을 같은 상대의 여러 링크가 함께 쓰므로(아래 "P2P의 닫기 범위") 종료 문구에 다른 링크의 bulk 자격이 올 수 있고, 한 링크의 비밀로는 그것을 가리지 못하기 때문이다. 그래서 P2P 채널의 오류에는 위 채널 가림이 가릴 상대 글이 남지 않는다.
- I/O 오류: 가림을 거친 I/O 오류는 비밀이 없어도 같은 종류와 가린 글로 새로 만든다. 안쪽 오류는 싣지 않는다(`Debug`·`source()`에 없다). 안쪽 오류는 글에 없는 상대 글을 `Debug`에 들고 있을 수 있기 때문이다. 다만 채널 읽기·쓰기의 OS 오류(OS 코드가 있는 오류)는 OS 코드와 OS의 글만 들고 상대 글이 없어 그대로 둔다(`Secrets::channel_io`).
- 로그: handshake와 그 정리의 로그는 I/O 오류의 종류와 OS 코드만 싣는다. 오류 글은 상대 글을 실어 이 끝의 비밀을 품을 수 있기 때문이다(`secrets::logged_io`). 양쪽 끝의 attach·request·bulk, TCP·P2P 모두 같다. 정리는 링크나 채널을 넘기기 전의 취소, 실패 뒤 채널을 닫는 일(`force_close`·`shutdown_quietly`, 성공 ACK를 쓰지 못했거나 프레이밍이 실패한 뒤 포함), 그 채널의 P2P 스트림을 끝내는 일, 받는 쪽이 거절 ACK를 쓰는 일과 그 뒤 정리(송신 방향 종료, 읽기 시간 제한 설정, 상대 바이트를 버리는 읽기)다. I/O 오류가 아닌 연결 오류는 고정 글만 싣는다(`secrets::logged_connect`). 링크·bulk 채널이 성립한 뒤의 로그(heartbeat 쓰기, `ChannelWriter::finish`의 송신 방향 종료, 링크의 정상 종료, 요청 채널의 끝)도 같다. 링크의 비밀을 모르는 연결 단위 로그(P2P 연결의 스트림 감시, P2P endpoint 수락 루프의 끝, 들어오는 QUIC handshake의 실패)는 상대의 종료 문구를 싣지 않는다. I/O 오류는 종류와 OS 코드만(`secrets::logged_io`), P2P 오류는 그 종류만(`secrets::logged_p2p`), QUIC 연결 오류는 분류와 종료 코드만(`tasty-net-p2p` `conn::logged_connection`) 싣는다. 한계: 의존 크레이트(quinn·quinn-proto)의 TRACE 로그는 이 레포의 가림보다 앞에서 받은 종료 프레임을 `Debug`로 적어 상대의 종료 문구를 담을 수 있다(고정판 quinn-proto 0.11.19 `src/connection/mod.rs`의 프레임 기록). 이 레포는 그것을 막지 않으므로, 그 크레이트의 TRACE를 켜는 소비자는 그 로그를 비밀로 다룬다.
- 요청 결과 값(`result`)과 프레임 내용은 소비자 데이터라 바꾸지 않는다.
- 받는 쪽도 같은 방식으로 가린다. 받는 쪽이 기대하는 토큰(`AcceptConfig`의 토큰)과, bulk 채널에서는 메시지 1이 보인 bulk 자격이 그 끝의 비밀이다. 그 값을 아는 dialer가 자기 `instance_id`·capability 이름·`ext`에 넣어 오면, 받는 쪽이 이 끝 밖으로 내보내는 값(받는 쪽 `PeerInfo`의 표시형과 `Debug`, 받는 쪽 `Link::shown_ext`·`BulkChannel::shown_ext`, 그것을 복제하는 연결 목록 `ssh_inbound`·P2P 항목의 `peer.instance_id`, 이벤트, `Link`·`BulkChannel`·`RequestServer`의 `Debug`, 도메인 콜백 입력의 `shown_ext`와 `Debug`)에서 가린다. 도메인 콜백 입력(`AttachRequest`·`BulkRequest`의 peer·`ext`, `accept_request`의 peer)과 `PeerInfo::instance_id`·`caps`, 받는 쪽 `Link::ext`·`BulkChannel::ext`는 위 "원값을 쓰는 판정"이라 받은 그대로다. 받는 쪽 오류는 고정 사유만 싣고 상대 글을 싣지 않는다. 다만 handshake의 I/O 오류 글(`HandshakeError::Io`, 그것에서 나온 연결 목록의 `Cause::ConnectFailed`와 이벤트)은 전송이 준 글을 옮기고, 종료 문구를 I/O 오류 글에 싣는 전송에서는 상대의 글이 들어갈 수 있다. 그래서 그 글도 기대 토큰과, bulk 채널에서는 메시지 1이 보인 bulk 자격으로 가린다. attach의 성공 ACK가 보낸 bulk 자격도 그 뒤 실패의 글에서 가린다(ACK 쓰기와 flush의 실패, 그 뒤 프레이밍 설정의 실패 등 링크를 넘기기 전의 모든 실패). 그 ACK가 상대에게 닿은 뒤에는 상대가 그 자격을 종료 문구에 실어 돌려보낼 수 있기 때문이다. P2P 스트림에서 이 끝이 첫 줄(메시지 1)을 읽다 실패했을 때도 같다. 이때는 시도 취소와 상대의 종료 코드를 먼저 가른 뒤 남은 I/O 오류를 기대 토큰으로 가린다(아직 메시지 1을 읽지 못해 bulk 자격은 모른다). TCP 경로는 소비자가 첫 줄을 읽어 넘기므로 이 라이브러리가 읽지 않는다. 성립한 링크·bulk 채널의 읽기·쓰기 오류 글도 dialer 쪽과 같이 기대 토큰과 그 링크의 bulk 자격으로 가린다. 로그는 위 "로그"를 따른다. 요청 채널의 요청 `params`는 소비자 데이터라 바꾸지 않는다.

## feature `p2p`

transport의 P2P 어댑터와 `tasty-net-p2p` 의존은 feature `p2p` 뒤에 있다(`p2p = ["dep:tasty-net-p2p"]`). 기본값은 `default = ["system-ssh"]`이고 `p2p`는 들지 않는다. 기본 꺼짐 원칙(2026-12-01 결정)에 따라, P2P를 쓰지 않는 소비자에게 quinn·rustls·tokio와 tracing의 `log` feature를 들이지 않는다. P2P를 쓰는 소비자는 transport에 `features = ["p2p"]`를 켠다. workspace 안에서는 `tasty-net-ffi`(`["embedded-ssh", "p2p"]`)와 `tasty-net-demo`(`["p2p"]`)다. [크레이트 구성](crates.md#의존-방향)의 "feature로 기능을 켜고 끄지 않는다"의 예외이고, [SSH 백엔드 feature](ssh-backends.md#feature-계약)와 같은 규칙을 쓴다.

- cfg 경계: P2P 어댑터 모듈 전체(`P2pListenerConfig` 포함)와 `tasty-net-p2p`의 타입을 싣는 항목을 `#[cfg(feature = "p2p")]`로 뺀다. 그 밖에 P2P를 뜻하지만 그 크레이트의 타입을 싣지 않는 항목은 조합과 관계없이 남는다.
- 빠지는 enum 변형은 모두 `#[non_exhaustive]` enum에 있다. 그래서 feature 통합으로 변형이 생기거나 사라져도 소비자의 `match`는 이미 `_` 갈래를 가진다. `#[non_exhaustive]`가 아닌 enum에서는 변형을 빼지 않는다.
- 꺼진 빌드에서 부르는 곳이 없어지는 내부 도우미는 cfg로 빼거나, SSH도 쓰는 것은 `ssh`·`p2p`가 모두 꺼진 빌드에서만 `dead_code`를 허용한다(workspace의 `dead_code = "deny"`).
- workspace 빌드에서는 ffi·demo가 켠 `p2p`가 feature 통합으로 transport에 늘 켜진다. 꺼진 조합은 transport 단독으로만 보인다.

### `p2p`가 꺼진 transport에서 사라지는 것

| 항목 | 지금 자리 | 비고 |
|---|---|---|
| `P2pTransport`, `P2pListener`, `P2pListenerConfig`, `P2pInbound` | `src/p2p/`, `src/lib.rs` 다시 내보내기 | 모듈 `p2p`째 빠진다 |
| `AppEvent` 다시 내보내기, `ConnectionTable::app_event` | `src/reject.rs`, `src/lib.rs`, `src/connection_table/lifecycle.rs` | 앱 수명 이벤트는 `tasty-net-p2p`가 정의한다 |
| `P2pCloseReason` 다시 내보내기 | `src/reject.rs`, `src/lib.rs` | 정의는 `tasty-net-p2p`에 있다 |
| `ConnectError::P2p(P2pError)` | `src/transport.rs` | `ConnectError`는 `#[non_exhaustive]` |
| `HandshakeError::Closed(P2pCloseReason)` | `src/reject.rs` | `HandshakeError`는 `#[non_exhaustive]` |
| 연결 목록 `Cause::P2pConnect`·`Cause::P2p`·`Cause::P2pClosed`, `Phase::P2p`, `Via::Rendezvous` | `src/connection_table/info.rs` | 셋 모두 `#[non_exhaustive]` |
| `ConnectionInfo.attempt` 필드 | 같다 | `ConnectionInfo`는 `#[non_exhaustive]` |
| `From<&P2pError> for P2pFailureKind` | 같다 | `P2pFailureKind` 자체는 남는다 |
| `settings::SettingValue::P2p`, `settings::SettingSource::P2p` | `src/settings.rs` | 둘 다 `#[non_exhaustive]` |
| `ChannelControl::close_reason`(기본 구현이 있는 trait 메서드), `Link::close_reason` | `src/channel.rs`, `src/link.rs` | 반환 타입이 `P2pCloseReason`이다 |

- 원인 코드 문자열 `p2p_connect_failed`·`p2p_closed`와 `tasty-net-p2p`의 원인 이름은 꺼진 빌드에서 나오지 않을 뿐 다른 뜻으로 다시 쓰지 않는다.
- 두 빌드에 `lifecycle.*` 설정 키와 조회·설정 메서드, `OnNetworkChange`·`InBackground`, `ConnectOptions::home`·`is_home`, `ConnectionInfo.home`, `Cause`의 앱·망 원인 네 가지가 남는다. `p2p`가 꺼져 있으면 항상 포그라운드이고 망이 있는 것으로 동작한다.
- 남는 공개 항목: `TransportKind::P2p`, `DialAuth::P2p`, `PathKind::P2pUdp`, `EdgeTransport::P2pUdp`, `HandshakeError::PeerMismatch`, `ConnectError::SelfAttach`, `Cause::P2pUnavailable`, `P2pFailureKind`, `ConnectionInfo.p2p_id`, `accept_p2p_handshake`, `settings::P2P_ACCEPT_QUEUE_LIMIT`과 `DEFAULTS`의 `p2p.accept_queue_limit` 행. 설정 조회에는 P2P 받는 쪽이 없으므로 그 행이 보이지 않는다(`ssh_transport.*` 행과 같다).
- 꺼진 빌드의 `ConnectError::SelfAttach`는 연결 목록에서 `Cause::HandshakeFailed`(재시도 안 함)로 분류한다. `ConnectError::is_retryable`의 `SelfAttach`가 false인 것과 같다. 꺼진 빌드에서 그 변형을 내는 곳은 없다(만드는 곳은 P2P 어댑터뿐이다).
- 꺼진 빌드에서 handshake의 실패 분류는 QUIC 종료 코드를 보지 않는다. 채널이 종료 코드를 주지 않는 지금의 SSH·메모리 채널 순서와 같다.
- 의존 그래프: 기본·`--no-default-features` 빌드의 일반 의존에 `tasty-net-p2p`·`tasty-net-rendezvous`·quinn·rustls·tokio가 없고, tracing의 `log` feature가 켜지지 않는다. `--no-default-features --features embedded-ssh` 빌드에는 P2P 묶음이 없다(tokio는 내장 SSH가 들인다). 시험 전용 dev 의존 rendezvous는 P2P 시험만 쓴다.
- 확인: 검사 단계 `scripts/check.sh transport-no-p2p`([CI](../dev-guide/ci.md))가 의존 그래프를 `--features p2p` 그래프와 대조해 판정하고, 기본 조합의 clippy·시험·문서와 `--no-default-features --features p2p`의 clippy·문서를 돌린다. 판정 조건은 그 스크립트가 정본이다.

## 채널 대응

| 채널 | SSH(정방향·역할 반전) | P2P | 메모리(시험) |
|---|---|---|---|
| 순서 채널 | 터널 로컬 포트로 연 TCP 연결 하나. `set_nodelay(true)` | `purpose = attach`로 연 QUIC 양방향 스트림 | 프로세스 안 파이프 한 쌍 |
| bulk 채널 | 같은 로컬 포트로 연 두 번째 TCP 연결(`tasty:src/app/attach_client/bulk.rs:123`과 같음) | 같은 QUIC 연결의 추가 양방향 스트림 | 파이프 한 쌍 더 |
| 요청 채널 | 같은 로컬 포트로 연 TCP 연결. attach 링크 없이 혼자 열 수 있다 | `purpose = request`로 연 양방향 스트림. QUIC 연결의 첫 스트림이어도 되고 attach 링크가 없어도 된다 | 파이프 한 쌍 더 |

채널마다 handshake를 한 번 한다. 첫 메시지의 `purpose`가 `attach`·`bulk`·`request` 중 무엇인지로 받는 쪽이 구분한다.

bulk 채널은 전송 구조상 언제나 부모 링크의 dialer가 열고 acceptor가 받는다. SSH 역할 반전에서 B(holder, acceptor)는 A의 `-L` 로컬 포트에 새 연결을 열 수 없기 때문이다. 데이터를 보내는 방향은 이와 별개로 도메인이 정한다(정방향은 holder인 dialer가 보내고, 역할 반전은 holder인 acceptor B가 A가 연 bulk 채널로 보낸다). 그래서 역할 반전에서 holder B가 파일을 보내려면 A에게 bulk 채널을 열어 달라고 요청해야 하고, 그 요청 메시지는 tasty 도메인 Control이다. 자격 발급·검증 주체는 [handshake v2](handshake.md) "bulk 자격".

## heartbeat와 읽기 시간 제한

- 읽기 시간 제한은 링크마다 정한다. `LinkTimeouts`(값은 아래 "전송 설정값"의 `link.*`)를 `DialConfig::with_timeouts`·`AcceptConfig::with_timeouts`로 handshake에 넘긴다. 기본 `link.read_timeout`은 30초다. tasty는 새 연결마다 설정값을 읽어 넘긴다(`tasty:src/app/attach_heartbeat.rs`). 시험은 짧은 값을 넘긴다.
- Ping 송신 정책은 연결 쪽마다 고른다(`tasty:docs/dev-guide/attach-behavior.md` "연결 생존 확인 (read timeout + heartbeat)").
  - `HeartbeatPolicy::WhenIdle`: 송신이 Ping 간격 동안 조용할 때만 Ping을 보낸다. tasty 서버 write 스레드의 동작이다.
  - `HeartbeatPolicy::Periodic`: 트래픽과 관계없이 Ping 간격마다 보낸다. tasty GUI·CLI 클라이언트의 동작이다.
  - 실제 간격은 `link.heartbeat_interval`(기본 5초)과 `link.read_timeout`의 6분의 1 중 짧은 쪽이고 1 ms보다 짧지 않다. 시험처럼 `read_timeout`을 짧게 준 링크에서도 상대의 시간 제한보다 Ping이 먼저 간다. 연결 목록의 `applied`가 이 값을 `link.heartbeat_effective_interval`로 보인다(아래 "전송 설정값").
- 채널마다 따로 돈다. bulk 채널도 자기 Ping과 시간 제한을 가진다.
- Ping 송신과 읽기 시간 제한은 성공 ACK 직후부터 양쪽 모두 시작한다. 첫 도메인 프레임(descriptor, 첫 요청 등)이 heartbeat 주기보다 늦어도 연결이 끊기지 않게 하기 위해서다. `ChannelReader`는 Ping을 받아 시간 제한만 갱신하고 소비자에게 넘기지 않는다(지금 tasty client reader도 Ping을 건너뛴다, `tasty:crates/tasty-remote/src/transport.rs`). 그래서 Ping은 O2(첫 Control은 descriptor)나 상태 표의 "첫 도메인 프레임" 규칙에 들어가지 않는다.
- 시간 제한은 소켓 읽기 시간 제한이라 프레임 일부를 읽은 뒤에도 만료될 수 있다(`tasty:crates/tasty-ipc/src/stream/read_failure.rs` 주석). 시간 초과뿐 아니라 어떤 읽기 실패든 헤더나 payload 일부를 이미 소비했을 수 있다(`tasty:crates/tasty-ipc/src/stream.rs` `read_frame` 주석). 그래서 한 번 읽기 실패가 난 `ChannelReader`는 종류와 관계없이 이후 읽기도 같은 실패를 돌려준다. 같은 채널에서 다시 읽어 프레임 경계를 잃는 일을 막는다.

## 읽기 실패 분류

`ReadFailure{HeartbeatTimeout, PeerClosed, Protocol, Other}`는 `std::io::ErrorKind`로 판정한다. 대응은 tasty와 같다(`tasty:crates/tasty-ipc/src/stream/read_failure.rs` `of_io`).

| `io::ErrorKind` | 분류 |
|---|---|
| `WouldBlock`(macOS·Linux 시간 초과), `TimedOut`(Windows 시간 초과) | `HeartbeatTimeout` |
| `UnexpectedEof`, `ConnectionReset`, `ConnectionAborted` | `PeerClosed` |
| `InvalidData`(모르는 tag, 상한 초과) | `Protocol` |
| 그 밖 | `Other` |

`tasty-net-p2p`는 QUIC 오류를 이 `ErrorKind`로 바꿔 돌려주고 어댑터는 그대로 쓴다. 상대가 연결이나 스트림을 닫음 → `ConnectionReset` 또는 `UnexpectedEof`, QUIC idle timeout → `TimedOut`, 이 쪽이 닫음 → `ConnectionAborted`. 그래서 소비자는 전송 종류를 모른 채 같은 분류를 쓴다. 연결 전체가 종료 코드와 함께 닫힌 경우의 사유는 분류가 아니라 `Link::close_reason()`으로 받는다([handshake v2](handshake.md) "QUIC 종료 코드"). 정확한 대응은 `tasty-net-p2p` 시험이 정본이다. 경로가 펀칭된 직접 경로 하나뿐이므로 iroh 설계에 있던 "relay로 되돌아감" 같은 경로 사유는 없다.

## 시도 취소, 닫기, 회수

| 동작 | 계약 | 참고한 tasty 동작 |
|---|---|---|
| 시도 취소 `AttemptCancel` | 연결 시도마다 하나. 시도 중 만든 소켓·스트림과, 아직 다른 채널에 공개하지 않은 SSH 터널·QUIC 연결을 등록한다. `cancel()` 뒤 진행 중인 `connect`·handshake는 정해진 시간 안에 `Cancelled`로 돌아오고 등록된 자원은 닫히고 회수된다. 이미 공개된 터널·연결을 쓰는 시도는 자기 소켓·스트림만 소유한다(아래 "P2P의 닫기 범위"의 "연결 공유의 시작", "터널 수명과 재연결") | `tasty:crates/tasty-remote/src/outbound.rs` `register_socket` |
| bulk 열기 취소 `Link::open_bulk_with_cancel` | bulk 열기도 이미 공개된 터널·연결 위의 시도라 자기 소켓·스트림만 등록한다. handshake 결과가 나오면 리스너 판정(`explain`)과 프레이밍보다 먼저 그 채널을 시도 취소와 한 순서로 시도에서 뺀다(`Registration::release`). 취소가 먼저면 결과는 handshake의 성공·실패와 관계없이 `Cancelled`이고, 채널을 drop하기 전에 강제 종료 경로가 정해진다. 그래서 일반 종료(P2P의 finish·drain)로 가지 않는다. P2P에서는 강제 종료 표시를 먼저 세운 스레드가 reset·stop과 자리 반납을 한다. 취소 스레드가 먼저 세웠으면 그 일은 열기가 `Cancelled`를 돌려준 뒤에 끝날 수 있다. 빼기가 먼저면 결과는 그대로 정해지고 뒤의 취소는 닿지 않는다. 성공 인계를 취소와 한 순서로 정하는 것은 attach·요청 채널의 거는 쪽(`dial_open`)과 받는 쪽 인계(`hand_over`)에 공통이고, 실패까지 판정 앞에서 정하는 순서는 이 메서드에만 있다(`open_bulk`는 돌아올 때까지 등록을 쥔다). 연결 단계에서 취소가 깨우는 범위는 전송마다 다르다. P2P 스트림 열기 대기(상대의 동시 스트림 한도)는 곧 깬다. SSH 터널 로컬 포트로의 루프백 연결은 깨지 않고 끝난 뒤 취소를 본다(유효 `ssh_transport.local_connect_timeout` 이내). 메모리 끝점은 기다리지 않는다. 사용자 정의 `EndpointHandle`은 그 구현이 핸들을 따르는 만큼이다. 시험: `tests/bulk_cancel.rs`, `src/bulk_cancel_tests.rs`, `src/p2p/bulk_cancel_tests.rs`, `a_cancel_ends_a_bulk_openings_wait_for_a_stream`, `a_cancelled_bulk_opening_leaves_the_tunnel_and_skips_the_verdict_wait` | 없음(이 레포에서 더함) |
| 쓰기 반쪽 닫기 `ChannelWriter::half_close` | 상대가 남은 프레임을 끝까지 읽은 뒤 EOF를 본다. TCP는 `shutdown(Write)`, QUIC는 송신 스트림 `finish` | `tasty:crates/tasty-remote/src/transport.rs` `Shutdown::Write` |
| 강제 종료 `LinkCloser::force_close(reason)` | 그 링크의 모든 채널을 닫고 막혀 있는 읽기를 깨운다. TCP는 `shutdown(Both)` 뒤 Windows에서 진행 중 I/O 취소까지 한다. P2P는 그 링크의 스트림만 닫는다(아래 "P2P의 닫기 범위") | `tasty:crates/tasty-utils/src/socket_wake.rs` `shutdown_both_and_wake` |
| 끝 사유 | 사유는 올라가기만 하고 한 번만 확정된다. 먼저 확정한 쪽의 사유가 최종이다. 깨우기는 두 가지로 나눈다. 소켓 I/O 깨우기(`shutdown_and_wake`)는 확정 결과와 관계없이 한다. 소비자에게 끝을 알리는 콜백은 확정에 이긴 쪽만 부른다 | `tasty:crates/tasty-remote/src/transport_end.rs` |
| 회수 | `Link`를 drop하면 내부 워커를 join하고 SSH 터널 참조를 놓는다. 마지막 참조를 놓은 쪽(링크든 요청 채널이든)이 터널 자식을 끝내고 회수한다. 시험이 끝난 뒤 자식 프로세스와 스레드가 남지 않는다 | `tasty:crates/tasty-remote/src/transport.rs` 워커 묶음의 깨우기·join·터널 회수 |

### 종료 순서

tasty attach writer의 종료 순서(`tasty:crates/tasty-remote/src/transport.rs` `spawn_attach_write_thread`·`drain_reader_then_settle`·`settle_by_writer`)를 링크 계약으로 옮긴다.

1. writer가 Detach를 썼거나, 쓰기에 실패했거나, 끝 사유가 이미 올라 있으면 쓰기 반쪽을 닫는다.
2. reader가 끝나기를 기다린다. 기다리는 것은 EOF 자체가 아니라 reader의 종료 표지다. reader는 EOF, 끝내는 프레임(`force_detached` 통지·Detach처럼 소비자가 끝이라고 판정한 프레임), 읽기 실패 중 먼저 오는 것에서 끝난다. 끝내는 프레임을 읽으면 남은 바이트를 더 읽지 않는다. 그 사이 reader가 읽은 통지는 끝 사유를 올린다. reader가 panic해도 종료 표지는 선다.
3. reader가 먼저 끝나면 reader가 확정한다. 안전 상한(`LinkTimeouts.drain_cap`)까지 끝나지 않으면 writer가 사유를 `Lost`로 올리고 → 확정하고 → 양쪽 닫기와 읽기 깨우기를 한다.
4. 소켓 I/O 깨우기는 확정 결과와 관계없이 한다. 소비자에게 끝을 알리는 콜백은 확정에 이긴 쪽만 부른다(위 표 "끝 사유").

받는 쪽(서버)의 지금 순서는 다르다. tasty 서버 writer는 끝내는 프레임을 다 썼으면 쓰기 반쪽만, 아니면 양쪽을 닫고 끝난다. 연결 정리는 그 writer를 join한 뒤 `Disconnected`를 메인 루프에 넣어 점유를 해제한다(`tasty:src/adapters/production/tcp_ipc_server/stream_writer.rs` `close_after_writer`, `tasty:src/adapters/production/tcp_ipc_server.rs` `finish_stream_connection`). 그래서 상대는 점유 해제보다 EOF를 먼저 볼 수 있다. 아래 O9가 이 차이를 다룬다.

블로킹 쓰기에는 쓰기 시간 제한을 건다. 워커 join도 깨우기 뒤에 하므로 막힌 읽기·쓰기 때문에 회수가 끝없이 기다리지 않는다.

### P2P의 닫기 범위

P2P에서 두 endpoint 사이의 QUIC 연결 하나를 그 위의 모든 링크와 채널이 함께 쓴다. 아래 규칙은 transport의 P2P 어댑터([feature `p2p`](#feature-p2p))가 지킨다. `tasty-net-p2p`는 스트림·연결·종료 코드의 수단만 준다([P2P](p2p.md#스트림과-연결-어댑터와의-경계)). 한 연결 위에 attach 링크 여럿과 요청 채널이 있을 수 있다.

| 일어난 일 | 닫히는 것 | 닫는 방식 | 남는 것 |
|---|---|---|---|
| 한 스트림의 handshake 거절 ACK | 그 스트림 | 정상 종료 | 같은 연결의 다른 링크·채널 |
| 요청 채널 닫기 | 그 스트림 | 정상 종료 | 나머지 |
| 부모 링크의 정상 종료(양쪽이 `half_close`를 마치고 reader가 끝남, 위 "종료 순서") | 그 링크의 순서 스트림과 그 링크를 부모로 연 bulk 스트림 | 순서 스트림은 정상 종료, 진행 중 bulk 스트림은 강제 종료(아래) | 같은 연결의 다른 링크·요청 채널 |
| `LinkCloser::force_close`, `Link` drop, 시도 취소(bulk 열기 취소 포함) | 그 링크(또는 시도)의 스트림 | 강제 종료 | 같은 연결의 다른 링크·요청 채널 |
| 페어링 거절(`not_paired`) | QUIC 연결 전체와 그 위 모든 링크·채널. 종료 코드는 [handshake v2](handshake.md) "QUIC 종료 코드" | `Connection::close` | 없음 |
| 연결 위 마지막 링크·채널이 닫힘, endpoint 종료 | QUIC 연결(코드 0 `closed`) | 아래 "연결을 닫는 때" | 없음 |

- 정상 종료는 마지막 프레임을 상대가 읽게 하는 종료다. 송신 스트림을 `finish`한다. 거절 ACK와 요청 채널의 마지막 응답은 이 방식으로 보낸다. 송신 스트림의 완료 확인(`SendStream::stopped`)은 상대 QUIC 스택이 받았다는 뜻일 뿐 상대 앱이 읽었다는 뜻이 아니므로, 그것을 근거로 연결을 닫지 않는다(아래).
- 강제 종료는 남은 바이트를 버린다. 송신 쪽 `reset`과 수신 쪽 `stop`을 쓴다. `force_close`, 시도 취소, 진행 중 bulk를 부모와 함께 끊을 때만 쓴다.
- 연결을 닫는 때: 코드 0 종료는 마지막 데이터를 받는 쪽이 한다. `Connection::close`는 진행 중 작업을 모두 실패시키고, 상대 QUIC 스택에 도착했어도 상대 앱이 아직 읽지 않은 데이터를 버릴 수 있기 때문이다(quinn `Connection::close` 설명, [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) §10.2).
  - QUIC 연결 위 스트림은 그 연결의 dialer만 연다. 연결을 받은 쪽이 채널을 열려면 자기 QUIC 연결을 새로 연다. 연결을 받은 쪽이 연 스트림은 받지 않는다(강제 종료). 그래서 그 연결 위 모든 채널에서 채널 dialer = 연결 dialer다.
  - 정상 종료에서 acceptor는 자기 reader가 상대 EOF를 읽은 뒤에만 자기 송신을 `finish`한다(`drain_cap`까지 오지 않으면 그때 `finish`. 그 전에 QUIC 연결이 끝나면 더 기다리지 않는다. 오지 않을 EOF를 기다리며 스트림과 endpoint를 `drain_cap`까지 붙잡지 않기 위해서다). acceptor가 먼저 끝내고 싶으면 끝내는 프레임(예: `force_detached` 통지)을 보내고 상대의 `half_close`를 기다린다. 거절 ACK만 예외다. 상대가 더 보낼 것이 없으므로 ACK 뒤 바로 `finish`한다. 그래서 dialer가 acceptor의 EOF를 읽었으면 양방향 데이터가 모두 상대 앱에 소비된 뒤다.
  - 그 QUIC 연결을 연 dialer가 닫는다. dialer는 연결 위 마지막 채널의 reader가 acceptor의 EOF까지 읽은 뒤 코드 0으로 닫는다. 앱이 EOF를 읽기 전에 채널을 놓았으면 어댑터가 그 채널의 링크 `drain_cap`까지 남은 바이트를 읽어 버리며 EOF를 기다린다. 거절 ACK와 요청 채널의 마지막 응답도 dialer가 받는 쪽이므로, dialer가 그것을 읽은 뒤에 연결이 닫힌다.
  - acceptor는 마지막 채널이 끝나도 코드 0으로 닫지 않고 상대의 종료를 기다린다. `drain_cap` 안에 오지 않으면 그때 코드 0으로 닫는다. 그 경우 dialer가 아직 읽지 않은 프레임은 잃을 수 있고, dialer는 `ReadFailure::PeerClosed`로 본다.
  - 첫 스트림이 거절돼 공유 링크가 하나도 없는 연결도 같다. 이 규칙은 handshake와 링크 계약을 쓰는 transport의 P2P 어댑터가 지키므로 시험도 `tasty-net-transport`의 `tests/`에 둔다([크레이트 구성](crates.md#시험의-자리)). 시험은 `rejected_first_stream_ack_is_read`(거절 ACK의 `reason`을 dialer가 읽음)와 `bidirectional_last_frames_are_read`(양쪽이 마지막 프레임을 보낸 정상 종료에서 두 앱이 모두 상대의 마지막 프레임을 읽음)다.
- 연결 공유의 시작: 새 QUIC 연결은 그 연결을 만든 시도의 첫 채널 handshake가 성공할 때까지 그 시도의 `AttemptCancel`이 소유한다. 그동안 다른 채널은 그 연결을 쓰지 않는다(공개를 기다리거나 시도가 끝나면 새 연결을 연다). handshake가 성공하면 연결을 공유 목록에 공개하고 `AttemptCancel`에서 뺀다. 그 뒤의 연결 수명은 공유 목록이 갖고, 시도 취소는 그 시도의 스트림만 닫는다. 공유 연결에서 채널을 열지 못하면 열려던 때 그 연결이 이미 닫혀 있던 경우(채널 자리를 못 받았거나, 연 스트림이 끝난 연결에서 실패한 경우. 종료 코드 없이 idle timeout으로 끝난 연결도 같다)에만 새 연결을 연다. 그 밖의 실패(시도 취소, async 작업 안의 호출)는 그 실패 뒤 채널 자리를 놓아 연결이 닫히더라도 새 펀칭 없이 그 `connect`의 오류로 돌아온다.

### P2P 받는 쪽 대기 상한

`P2pListener`는 받은 연결의 dialer가 연 스트림을 채널로 받아, `accept`가 가져갈 때까지 대기 큐에 둔다. 큐에 이미 `p2p.accept_queue_limit`개가 있으면 새 스트림은 받지 않고 강제 종료(`reset`·`stop`)한다. 그 스트림을 연 dialer의 handshake는 읽기·쓰기 실패로 끝나고, 같은 연결의 다른 링크·채널과 큐에서 기다리던 채널은 남는다. 근거: `accept`를 부르지 않는 소비자 때문에 메모리가 늘지 않게 한다. 연결 하나의 동시 스트림은 `quic.max_bidi_streams`가 막지만([P2P](p2p.md#설정값)) 연결 수에는 상한이 없다.

| 키 | 기본 | 근거 |
|---|---|---|
| `p2p.accept_queue_limit` | 64 | 연결 하나가 동시에 열 수 있는 양방향 스트림 수 `quic.max_bidi_streams`의 기본 64와 같다. 연결 하나가 한꺼번에 연 스트림은 모두 기다릴 수 있다. 1 이상만 받는다 |

- 바꾸기: `P2pListenerConfig::with_queue_limit`로 주고 `P2pListener::with_config`에 넘긴다. 1보다 작으면 `with_config`가 `InvalidInput`(원인은 `InvalidSetting`)으로 거절한다. `P2pListener::new`는 기본값이다.
- 조회: `P2pListener::settings()`가 `{key, value, source}`(`default`·`configured`)로 돌려준다.

### 터널 수명과 재연결

- SSH 터널은 공유 핸들 `SshTunnel`이 소유한다. `SshTransport`는 공유 키 (대상, 발견한 원격 포트, 원격 `instance_id`)마다 공개된 터널을 하나 두고, `connect`·`connect_more`로 연 채널(attach 링크, bulk, 요청 채널)이 각각 그 핸들의 참조를 가진다. 마지막 참조가 사라지면 터널 자식을 끝내고 회수한다. 그래서 attach 없이 연 요청 채널은 자기가 만든 터널을 혼자 소유하고, attach와 터널을 함께 쓰던 요청 채널은 attach가 먼저 닫혀도 계속 쓸 수 있다. 터널 자체가 죽으면 그 위 모든 채널이 `PeerClosed`로 끝난다.
- 터널 공개는 P2P의 "연결 공유의 시작"과 같은 규칙이다. 새 터널은 그 터널을 만든 시도의 첫 채널 handshake가 성공할 때까지 그 시도의 `AttemptCancel`이 소유하고, 그동안 다른 채널은 쓰지 않는다. 성공하면 공유 목록에 공개하고 `AttemptCancel`에서 뺀다. 그 뒤 시도 취소는 그 시도의 소켓만 닫는다.
- 새 터널 준비 중 취소는 준비 기한(`tunnel.ready_timeout`, 기본 5초, 옛 OpenSSH는 두 번. 아래 "SSH 크레이트 설정값") 뒤에 `Cancelled`로 돌아온다. `tasty-net-ssh`의 준비 대기가 취소를 받지 않기 때문이다. 준비가 성공했든 실패했든 그 사이 취소가 왔으면 결과는 `Cancelled`이고, 띄운 터널은 회수한다.
- 공유 키에 발견 결과가 들어가므로, 재발견한 원격 포트나 `instance_id`가 바뀌면 옛 터널은 남은 참조가 있어도 새 연결에 쓰지 않는다. 옛 터널은 남은 참조가 놓일 때 회수된다.
- 공유 터널에서 채널이 응답 없이 끊겼을 때 "원격 리스너 없음"인지는 채널마다 가린다. 채널을 열기 직전에 `SshTunnel::listener_verdict()`로 받은 판정 핸들로 그 채널의 실패를 판정한다. 그래서 같은 터널에서 이미 세어진 앞선 거절은 뒤에 연 채널의 판정에 섞이지 않는다. 터널이 받자마자 닫은 채널은 로컬 연결이 오류를 돌려줘도(macOS) 그 소켓에 상대가 있으면(`peer_addr` 성공) 맺어진 연결로 이어 가므로, 분류 없는 입출력 오류가 아니라 이 판정으로 간다. 상대 조회가 실패하면 연결의 원래 오류를 `ConnectError::Io`로 낸다([SSH 백엔드](ssh-backends.md) "리스너 판정"). 실패 줄은 stderr 중계가 센 시점 기준이라, 중계가 늦으면 앞 채널의 거절이 뒤 채널 판정 핸들을 받은 뒤에 세어져 섞일 수 있다([레포 경계](repo-boundary.md) "포트 발견의 tasty 관례").
- 부모 링크가 끝나면(정상 종료든 강제 종료든) 그 링크의 진행 중 bulk 채널은 이 레포가 닫는다. 터널은 다른 채널이 쓰고 있으면 남는다. P2P도 같게 맞춘다(위 표). bulk가 부모보다 오래 살지 않는다는 규칙은 두 전송에 같다([handshake v2](handshake.md) "bulk 자격").
- 언제 다시 거는지(backoff 간격, 포기 조건, 거절 사유별 재시도 여부)는 소비자가 정한다. 이 레포는 `tasty-net-ssh`의 `Backoff`와 거절 사유 enum, 그리고 그 결정을 설정값으로 맡길 수 있는 선택지 `Redialer`(아래 "보관 상한과 재연결 도우미")를 준다. 인증 거절(`TokenInvalid` 등)은 다시 걸어도 같은 결과이므로 소비자가 재시도하지 않게 거절 사유에 `is_retryable()`을 둔다.
- 다시 걸 때는 포트 발견부터 새로 하고, 발견 결과로 공유 키를 다시 만든다. 원격 인스턴스가 다시 시작하면 포트가 바뀌기 때문이다(`tasty:src/app/auto_attach.rs` `resolve_endpoint`).

## 전송 설정값

`tasty-net-transport`의 시간·횟수·상한은 [크레이트 구성](crates.md#설정값-규칙)의 규칙을 따른다. 기본값의 원천은 코드의 기본값 표 하나다(`tasty_net_transport::settings::DEFAULTS`). 시험이 아래 표와 "보관 상한과 재연결 도우미"·"P2P 받는 쪽 대기 상한" 표를 읽어 코드와 키·값을 대조한다([CI와 시험 환경](testing.md#설정값-시험)). heartbeat 간격과 기본 읽기 시간 제한은 `tasty-net-frame`의 상수였던 것을 이 표로 옮겼다. 그 값을 쓰는 곳이 transport의 heartbeat 송수신과 `LinkTimeouts`이기 때문이다. 아래 표 범위 칸의 하한(0은 1 ms)과 상한은 실행값이다. getter와 `settings()`, 연결 목록의 `applied`도 준 값이 아니라 그 실행값을 보이고, 출처는 준 그대로 `configured`다.

- 바꾸기: `link.*`는 `LinkTimeouts::new().with_read_timeout(…)`처럼 값마다 `with_*`로 주고 `DialConfig::with_timeouts`·`AcceptConfig::with_timeouts`에 넘긴다. `accept.*`는 `AcceptConfig::with_max_handshakes`·`with_proposal_poll`로 준다. `ssh_transport.*`는 `SshTransport::with_local_connect_timeout` 등으로 준다(`ssh` feature(`system-ssh`·`embedded-ssh`) 빌드에만). 주지 않은 값은 기본값이다.
- 조회: `LinkTimeouts::settings()`, `AcceptConfig::settings()`, `SshTransport::settings()`가 `{key, value, source}`를 돌려준다. `with_*`로 준 값만 `configured`이고, 기본값과 같은 값을 준 경우도 `configured`다. 받는 쪽이 만든 항목(`ssh_inbound`, P2P 받는 쪽)의 `applied`에는 `accept.*`도 실린다. SSH를 띄운 쪽 항목의 `applied`에는 `ssh_transport.*`와, 그 전송의 `SshConnector` 설정 중 수와 시간 값(`SshSettings::entries`, 출처는 `tasty-net-ssh`의 `default`·`configured`)이 실린다. 내장 백엔드의 `embedded.*`는 싣지 않는다([SSH 백엔드](ssh-backends.md#transport-연결-목록): 항목의 백엔드는 `ssh` 필드가, 그 값과 출처는 `SshConnector::inspect`의 `settings`가 보인다). 대상의 ssh 옵션이나 `ssh.overrides`가 설정을 이기면(`ConnectTimeout`, 아래 "SSH 크레이트 설정값"의 대상마다의 적용값) 그 행은 이긴 값과 그 출처(`target`·`override`)다(`SshConnector::applied_options`와 같고, 값은 `AppliedOption::time`). 이 크레이트가 읽지 못하는 이긴 값은 글이라 그 행을 싣지 않고 `applied_options`에만 보인다. 공유 터널을 다시 쓴 재연결 항목에는 그 터널을 연 시도의 `ssh_transport.*`·`ssh.*` 값이 실린다. 그 채널은 그 터널의 값으로 돌기 때문이다. 연결 목록 항목과 링크 행의 `applied`에 같은 값이 실리고, 그 뒤에 링크가 실제로 쓰는 Ping 간격 `link.heartbeat_effective_interval`이 붙는다. 그 값은 `link.heartbeat_interval`과 `link.read_timeout`의 6분의 1 중 짧은 쪽(1 ms 하한)이고, 출처는 그 값을 정한 키의 출처다. 이 키는 설정이 아니라 표에 없다.
- 터널 사망의 판정: 연결됐던 터널 항목의 마지막 링크가 `lost`·`peer_closed`로 끝났고 터널 자식이 아직 살아 있으면, 마지막 터널 참조를 놓는 drop이 `ssh_transport.tunnel_exit_grace`까지 자식의 종료를 기다린다. 그 안에 끝나면 원인은 `tunnel_exited`, 아니면 링크의 원인이다. 기다리는 스레드는 마지막 참조를 놓은 스레드다. 보통은 링크·채널 반쪽·요청 클라이언트·endpoint를 놓은 소비자의 스레드다. 요청 클라이언트의 reader 워커도 채널 반쪽을 쥐지만, 클라이언트의 drop이 그 워커를 join한 뒤에 writer를 놓으므로 마지막 참조는 소비자 쪽에서 놓인다. 참조를 잠깐 올리는 조회(`SshTransport::live_tunnels`)를 부른 스레드도, 그동안 다른 스레드가 자기 참조를 놓으면 마지막이 되어 거기서 기다릴 수 있다. 그 drop은 이 크레이트의 잠금 밖에서 돈다(조회는 올린 참조를 잠금을 푼 뒤에 놓는다). 앱의 비동기 작업에서 놓거나 조회하면 아래 "동기·비동기 경계"대로 그 워커가 막힌다. 다른 원인으로 끝난 링크와 이미 죽은 터널은 기다리지 않는다.
- 범위: 링크가 기한을 계산하는 `link.*` 시간 값(handshake, 역할 제안, 읽기·쓰기 시간 제한, `link.drain_cap`)은 지금 시각에 더할 수 있어야 한다. 넘으면 handshake가 `InvalidTimeouts`로 거절한다(`link.handshake_timeout`은 `link.role_proposal_timeout`을 더한 값으로 본다). 읽기·쓰기 시간 제한 0은 소켓 API에서 "제한 없음"이라 1 ms로 쓴다. 그 밖의 값은 이 검사를 받지 않고 아래 표의 범위 칸대로 돈다.
- 설정이 아닌 값: 와이어 형식(`PROTO` 2, handshake 줄 상한 `MAX_HANDSHAKE_LINE` 64 KiB, 능력 이름 1~64 B, nonce·bulk 자격·링크 ID 길이, JSON-RPC id, proto 0·1의 뜻, 스트림 reset 코드 0, `tasty-net-frame`의 프레임 머리·tag·`MAX_FRAME_LEN`·mux·bulk·mesh 청크 배치), 비밀 가리기의 가장 짧은 비밀 길이 32 B(설정으로 두면 비밀이 새는 값을 고를 수 있어 고정한다, 위 "상대 글의 비밀 가림"), 소켓 API의 가장 짧은 시간 제한 1 ms, 버려지는 바이트를 읽는 버퍼 크기 4 KiB(읽는 단위일 뿐 상한이 아니다), 시험용 메모리 전송의 대기 조각 1 h(남은 시간을 나눠 기다릴 뿐 전체 대기는 읽기 시간 제한 그대로다), 번호·세기의 시작값과 증가분, 끝 사유의 상태 비트. 목록은 `scripts/no-hidden-constants.list`의 transport·frame 줄에 이유와 함께 있다.

| 키 | 기본 | 범위 | 근거 |
|---|---|---|---|
| `link.read_timeout` | 30 s | 0 이상(0은 1 ms) | 채널마다의 읽기 시간 제한. 기본 Ping 간격의 여섯 배라 짧은 멈춤이나 흔들림을 상대가 사라진 것으로 보지 않는다 |
| `link.write_timeout` | 30 s | 0 이상(0은 1 ms) | 블로킹 쓰기 하나의 상한. 읽기 시간 제한과 같게 해 막힌 쓰기도 같은 무렵 끝난다 |
| `link.heartbeat_interval` | 5 s | 0 이상(실제 간격은 1 ms 이상) | 바라는 Ping 간격. 상대의 기본 읽기 시간 제한 30 s 안에 여섯 번 간다. 실제 간격은 위 "조회"의 유효값이다 |
| `link.handshake_timeout` | 10 s | 0 이상 | 메시지 1부터 ACK까지. 역할 반전 승인 대기는 빼고 센다. 서명·토큰 확인은 짧고, 느린 망에서도 몇 번의 왕복이 들어간다 |
| `link.role_proposal_timeout` | 60 s | 0 이상 | 받는 쪽이 소비자의 역할 반전 승인을 기다리는 시간. 사람이 승인 창을 보고 답할 시간이다 |
| `link.drain_cap` | 2 s | 0 이상 | writer가 reader의 끝을 기다리는 안전 상한(위 "종료 순서"). P2P에서 받는 쪽이 dialer의 종료를 기다리는 시간과, 채널 링크가 서기 전 스트림의 종료 대기도 이 기본값이다 |
| `accept.max_handshakes` | 64 | 0 이상(0이면 모든 채널을 `busy`로 거절) | 받는 쪽 하나가 동시에 돌리는 handshake 수. 넘는 채널은 `busy`(다시 걸 수 있음)로 거절한다. 인증 전의 상대가 스레드와 소켓을 끝없이 붙잡지 못하게 한다. `p2p.accept_queue_limit`의 기본과 같은 64다 |
| `accept.proposal_poll` | 50 ms | 0 이상(0은 1 ms) | 역할 반전 승인을 기다리는 동안 채널을 한 번 보는 시간. 그 사이마다 소비자의 답과 시도 취소를 본다. 승인과 상대 닫음이 사람이 느끼지 못할 만큼 늦게 보이고, 기다리는 스레드가 1초에 20번만 깬다 |
| `ssh_transport.local_connect_timeout` | 5 s | 0 이상(0은 1 ms) | 터널 로컬 포트로 여는 루프백 연결 하나의 상한. 루프백 연결은 바로 맺어지므로 이 상한은 막힌 터널에서 시도가 끝없이 기다리지 않게 하는 것뿐이다. 상한은 기다림의 상한이고, 그 뒤 이미 맺어진 연결(소켓에 상대가 있다)은 쓴다. 터널 준비 기한 `tunnel.ready_timeout`의 기본과 같다 |
| `ssh_transport.tunnel_exit_grace` | 500 ms | 0~10 s(0은 기다리지 않음, 10 s보다 길면 10 s) | 연결됐던 터널 항목의 마지막 링크가 손실(`lost`·`peer_closed`)로 끝났는데 터널 자식이 아직 살아 있을 때, 터널을 놓는 쪽이 자식의 종료를 기다리는 시간. 죽어 가는 `ssh`는 종료보다 소켓을 먼저 닫으므로, 이 안에 끝나면 항목은 `tunnel_exited`로 끝난다(위 "터널 사망의 판정"). `tunnel.verdict_grace`의 기본과 같다. 이 대기는 터널을 놓는 소비자의 스레드를 막으므로 10 s에서 자른다(코드 `LONGEST_TUNNEL_EXIT_GRACE`) |
| `ssh_transport.tunnel_exit_poll` | 10 ms | 0 이상(0은 1 ms) | 그 대기에서 자식을 보는 간격. `tunnel.stderr_drain_poll`의 기본과 같다 |

## SSH 크레이트 설정값

`tasty-net-ssh`는 [크레이트 구성](crates.md#설정값-규칙)의 규칙을 따른다. 기본값의 원천은 코드의 기본값 표 하나다(`tasty_net_ssh::settings::DEFAULTS`). 시험이 아래 표를 읽어 코드와 값·범위까지 대조한다([CI와 시험 환경](testing.md#설정값-시험)).

- 바꾸기: `SshSettings::set(키, 값)`. 모르는 키, 다른 종류의 값(초 단위 항목에 1초로 나누어떨어지지 않는 시간 포함), 범위 밖의 값은 `SettingsError`로 거절하고 아무것도 바꾸지 않는다. 설정은 `SshLauncher::with_settings(settings)`로 런처에 준다. 그 런처로 띄우는 ssh 옵션, 포트 발견, 터널, 판정 핸들이 모두 그 값을 쓴다. `Backoff::from_settings(&settings)`는 `backoff.*`를 쓴다. 설정 없는 `SshLauncher::new`·`Backoff::new()`는 기본값이다. 공개 상수 `SSH_CONNECT_TIMEOUT`·`PORT_DISCOVERY_STEP_TIMEOUT`·`PORT_DISCOVERY_TOTAL_TIMEOUT`은 해당 키의 기본값으로 남는다.
- 조회: `SshLauncher::settings().entries()`(항목마다 `{key, value, source}`, 출처 `default`·`configured`)와 `get(키)`. 글자·목록 항목(`ssh.backend`, `ssh.overrides`, `embedded.*`의 경로와 이름)은 `text_entries()`·`get_text(키)`이고 출처에 `os_default`(OS가 주는 기본값)가 더해진다. 둘을 합친 조회는 `SshConnector::inspect`의 `settings`다.
- 대상마다의 적용값: 앞의 세 키는 ssh 옵션이 된다. 대상의 `extra_options`에 같은 옵션이 있으면 ssh는 먼저 나온 값을 쓴다. 그래서 `ServerAliveInterval`·`ServerAliveCountMax`는 대상 옵션보다 앞에 넘겨 설정값이 이기고, `ConnectTimeout`은 맨 뒤에 넘긴다. ssh는 대상 옵션, `ssh.overrides`, 설정값 순서로 보고 `none`이 아닌 처음 값을 쓴다([옵션 적용 순서](ssh-backends.md#옵션-적용-순서)의 6·7·8). `SshLauncher::applied_options(&target)`가 옵션마다 `{key, option, value, source}`를 돌려준다. `source`는 `default`·`configured`(설정값이 쓰인다)나 `target`(대상이 정한 `ConnectTimeout`이 쓰인다), `override`(대상이 정하지 않았고, 곧 없거나 `none`만 있고, `ssh.overrides`가 정한 값이 쓰인다)다. `none`은 정하지 않은 것이라 뒤의 값이 정한다. 그래서 대상이 `ConnectTimeout=none`이고 `ssh.overrides`가 3초면 조회는 3초·`override`다. 이 순서(대상 → `ssh.overrides` → 런처)가 ssh가 실제로 쓰는 값이고, 조회와 연결 목록의 `applied`(transport 쪽이 싣는다)가 같은 순서를 쓴다. 포트 발견이 느린 연결 실패를 시간 초과로 분류하는 기준은 이와 따로 고른다. 대상의 값, 그다음 런처 값이고 `ssh.overrides`는 보지 않는다. 그래서 대상에 없고 `ssh.overrides`에만 `ConnectTimeout`이 있으면, 조회와 실행은 그 override 값이고 발견 분류는 런처 값이다(발견 분류를 같은 순서로 맞추는 일은 후속이다).
- 대상과 `ssh.overrides`의 `ConnectTimeout`은 이 크레이트가 조회를 위해, 대상의 것은 발견 분류를 위해서도 아래 규칙으로 읽는다. 이 규칙은 OpenSSH의 규칙과 같지 않다(그다음 항목).
  - 인자 분리: 값은 OpenSSH의 인자 분리(`argv_split`)처럼 먼저 나눈다. 작은따옴표·큰따옴표는 묶은 뒤 벗기고, 역슬래시는 따옴표·역슬래시·(따옴표 밖) 공백을 잇는다. 따옴표 밖에서 새 인자를 시작하는 `#`부터 끝까지는 주석으로 버린다(`ConnectTimeout=60 # slow link`는 60초). 그 뒤에 `none`인지, 숫자인지를 본다(`ConnectTimeout="none"`은 정하지 않은 것, `'60'`은 60초). 인자가 없거나 둘 이상이거나 따옴표가 닫히지 않으면 읽지 못하는 값이다. 값 없이 이름만 있는 항목(`ConnectTimeout`, `ConnectTimeout=`)도 건너뛰지 않고 인자가 없는 읽지 못하는 값으로 다룬다.
  - 시간 형식: 정수 시간 형식만 읽는다. 정수 뒤 단위 `s`·`m`·`h`·`d`·`w`(대소문자 무시)를 이어 붙일 수 있고(`1m30s`), 단위 없는 끝 정수는 초다. 부호는 읽지 않는다(`+5`는 읽지 못하는 값). 단위마다 많아야 한 번 쓴다. 같은 단위가 두 번 나오면(`1s2s`, 끝 정수가 초이므로 `1s2`도) 읽지 못하는 값이다. 소수(`1.5`, `1m30.5s`)도 읽지 못하는 값이다. 합은 `i32` 최댓값 초 이하다.
  - 값 선택: 같은 옵션이 여러 번 있으면 `none`을 건너뛰고 처음 나온 값을 본다. 조회는 대상 옵션 뒤에 `ssh.overrides`를 이어서 보고, 발견 분류는 대상 옵션만 본다. 그 값이 읽지 못하는 값이면 그 값이 고른 값이고, 뒤의 값은 보지 않는다. `ConnectTimeout=5` 다음 `ConnectTimeout=ten`이면 고른 값은 5다.
  - 표시와 분류: 대상과 `ssh.overrides`에 `none`만 있거나 `ConnectTimeout`이 없으면 런처 값과 그 출처(`default`·`configured`)가 보인다. 대상에 `none`만 있고 `ssh.overrides`에 값이 있으면 그 override 값이 `override`로 보인다. 고른 값이 읽지 못하는 값이면 `applied_options`에 원문 그대로 그 출처(`target`·`override`)로 보이고 연결 목록에는 그 행이 없다. 발견 분류는 대상의 값이 없거나 읽지 못하는 값이면 런처 값을 쓴다. 대상이 고른 0은 OpenSSH가 기한 없음으로 보므로 발견 분류도 걸린 시간으로 시간 초과를 정하지 않는다. 발견 분류는 `ssh.overrides`를 보지 않으므로, override만 0이면 분류는 런처 값을 기준으로 한다.
- OpenSSH의 규칙은 이와 따로 있다. 이 크레이트는 아래 규칙을 흉내 내지 않고 위 규칙대로 조회하고 분류한다.
  - `readconf.c`의 `parse_time`은 값이 아직 정해지지 않았을 때만 값을 넣고, `none`은 정하지 않음(-1)을 넣으므로 그 뒤에 오는 값이 정한다. 위의 값 선택은 이 부분을 따른다.
  - ssh는 값이 이미 정해졌어도 뒤의 옵션마다 구문을 검사한다. 하나라도 거절하면 접속을 시작하기 전에 코드 255로 끝난다. 그래서 `ConnectTimeout=5` 다음 `ConnectTimeout=ten`이면 이 크레이트는 5를 보이지만 ssh는 접속하지 않고 끝난다.
  - OpenSSH `convtime`은 버전마다 다르다. 9.7 이하는 `strtol`, 9.8~10.2는 숫자만 읽는 정수 파서, 10.3 이상은 소수 파서를 쓴다.
  - 소수 초(`1.5`, `1m30.5s`)는 OpenSSH 10.3 이상만 받아 정수 초로 자르고, 10.2 이하는 거절한다. 이 크레이트는 소수를 읽지 못하는 값으로 두므로, 그 경우 표시는 그 값을 정한 쪽의 원문과 출처(대상이면 `target`, 대상이 정하지 않았고 override면 `override`)이고 분류는 런처 값이다.
  - 같은 단위 반복은 OpenSSH 10.2 이하가 막지 않아 `1s2s`를 3초로 받는다. 10.3 이상은 초 항의 반복만 거절하고 다른 단위의 반복은 받는다(`1m2m`은 180초). 이 크레이트는 어느 단위든 반복하면 읽지 못하는 값으로 둔다.
  - 앞의 `+` 부호는 OpenSSH 9.7 이하만 받는다(`+5`는 5초). 9.8 이상은 거절하므로 ssh가 접속 전에 255로 끝난다. 이 크레이트는 부호를 읽지 못하는 값으로 둔다.
  - 그 밖에 이 크레이트가 읽지 못하지만 일부 OpenSSH가 받는 값: 9.7 이하는 수 앞의 공백(따옴표 안의 `' 5'`)과 `-0`(0, 기한 없음)을 받고, 10.3 이상은 `.5`를 받아 0초(기한 없음)로 자른다.
- 나머지 키는 런처 하나에 하나다. 대상마다 다른 값이 필요하면 소비자가 대상마다 런처를 만든다.
- 아래 표의 키 사이 관계(단계 상한이 `ConnectTimeout`보다 길다, 전체 예산이 단계 상한의 세 배보다 짧다)는 기본값을 고른 근거다. 다른 값을 설정하면 그 관계는 깨질 수 있다. 그래도 코드는 단계마다 `min(단계 상한, 남은 전체 예산)`으로 자르므로, 단계 상한이 `ConnectTimeout`보다 짧으면 ssh가 자기 기한에 닿기 전에 단계 상한이 자르고(`TimedOut`), 전체 예산이 길면 Auto의 세 단계가 각자 단계 상한까지 쓸 수 있다.
- 간격 키가 기한·상한 키보다 커도 기한과 상한이 이긴다. 모든 대기는 남은 기한으로 자르고, 터널 준비 확인은 기한이 지난 뒤 새로 접속을 시도하지 않고, 접속마다 남은 시간을 접속 기한으로 주며, 기한 안에 맺은 연결만 준비로 본다. `discovery.poll_min`이 `discovery.poll_max`보다 크면 `poll_max`에서 시작한다. `backoff.initial`이 `backoff.max_delay`보다 크면 처음 대기와 `reset` 뒤 대기도 `max_delay`다. 리스너 판정은 거절 줄의 수만 세고, 기한 안에 본 증가만 센다. 키 사이의 관계로 설정을 거절하지는 않는다.

| 키 | 기본 | 범위 | 근거 |
|---|---|---|---|
| `ssh.connect_timeout` | 10 s | 1 s ~ 1 h | ssh `ConnectTimeout`. 연결 맺기만 묶고 그 뒤 keepalive와는 관계없다. 대상의 `ConnectTimeout`이 이긴다(위) |
| `ssh.server_alive_interval` | 15 s | 1 s ~ 1 h | ssh `ServerAliveInterval`. 아래 횟수와 곱한 약 45초 안에 망이 끊긴 ssh가 스스로 끝난다. 대상 옵션보다 앞이라 이긴다 |
| `ssh.server_alive_count_max` | 3 | 1 ~ 100 | ssh `ServerAliveCountMax`. 위와 같다 |
| `discovery.step_timeout` | 20 s | 1 s ~ 1 h | 포트 발견 한 단계(생성 훅, 자식 대기, 출력 수집)의 상한. 지나면 자식을 끝내고 회수한다. 기본값은 `ConnectTimeout`(기본 10 s)으로 끝나는 연결 실패가 이 상한 전에 스스로 끝나도록 그보다 길게 골랐다. 시스템 백엔드가 실행 파일마다 처음 한 번 하는 `SessionType` 확인(`ssh -G`)의 상한이기도 하다(포트 발견은 그 단계의 상한 안, exec는 `ExecOptions.deadline`과 둘 중 먼저 오는 쪽) |
| `discovery.total_timeout` | 45 s | 1 s ~ 1 h | 한 발견 호출의 단계들이 나눠 쓰는 예산. 단계마다 단계 상한과 남은 예산 중 짧은 쪽을 받고, 다 쓰면 새 ssh를 띄우지 않는다. 기본값은 기본 단계 상한의 세 배(Auto의 세 단계)보다 짧게 골라 전체 대기가 단계 수만큼 늘지 않는다 |
| `discovery.output_limit` | 64 KiB | 1 KiB ~ 1 MiB | 발견 명령 stdout의 상한. 레코드는 작다. 넘으면 읽기를 멈추고, 자식이 `discovery.overflow_exit_grace` 안에 스스로 끝나지 않으면 끊는다. 자식이 0이 아닌 자기 종료 코드로 끝났으면 그 코드가 분류를 정하고(3이면 `RemoteInstanceExited`), 성공 종료·신호 종료·끊김이면 `PortParseFailed`다([레포 경계](repo-boundary.md) "포트 발견의 tasty 관례"). identity `max_secret_bytes`의 위 끝이 이 기본값이다([기기 키·토큰](identity.md#설정값)) |
| `discovery.stderr_limit` | 16 KiB | 1 KiB ~ 1 MiB | 진단에 남기는 stderr 앞부분. 나머지는 읽어서 버린다(ssh가 닫힌 파이프에 막히지 않게). 시스템 백엔드의 8.7 미만 판정은 이 상한 안의 stderr 원문에서 옵션 거절을 찾는다 |
| `discovery.stderr_detail_limit` | 512 | 64 ~ 65 536 | 실패 detail에 남기는 stderr 글자 수(자른 표시 `...` 포함). 시스템 백엔드 exec의 `ExitStatus::Ambiguous255`가 싣는 stderr 끝의 바이트 수이기도 하다. 8.7 미만 판정에는 쓰지 않는다 |
| `discovery.overflow_exit_grace` | 100 ms | 0 ms ~ 10 s | stdout이 상한을 넘은 자식이 스스로 끝나기를 기다리는 시간. 대개 막 닫힌 파이프에 쓰다 실패해 끝나고, 그 종료 코드(3 등)가 분류를 정한다 |
| `discovery.stderr_grace` | 500 ms | 0 ms ~ 10 s | 실패한 명령의 stderr를 종료 뒤 기다리는 시간(마감 안). stderr는 진단용이라 후손이 열어 두어도 발견을 붙잡지 않는다. 시스템 백엔드 exec가 `ssh`가 끝난 뒤 그 stdout·stderr가 닫히기를 기다리는 시간이기도 하다. 그 기다림은 자식의 끝을 본 시각 + 이 시간까지다. 다만 `ssh`가 쓴 출력을 다 읽기 전에는 끝내지 않으므로 0 ms여도 출력은 빠지지 않는다([SSH 백엔드](ssh-backends.md)의 시스템 exec 문단). 그 기다림도 exec의 기한과 취소 안이다 |
| `discovery.poll_min` | 5 ms | 1 ms ~ 1 s | 발견 자식의 종료를 보는 폴링의 첫 간격. 두 배씩 `discovery.poll_max`까지 늘린다. 보통 경로(수백 ms)의 지연이 적고 긴 대기의 깨어남이 적다. 상한을 넘은 뒤 유예 동안의 폴링 간격이기도 하다. 시스템 백엔드 exec의 자식도 같은 간격으로 본다 |
| `discovery.poll_max` | 50 ms | 1 ms ~ 1 s | 그 폴링의 가장 긴 간격. 출력을 기다리는 동안 취소를 보는 간격이기도 하다. 두 백엔드의 exec(`ExecOptions.cancel`, 시스템 백엔드는 기한도)가 취소를 보는 간격도 이 값이다. 시스템 백엔드 exec가 출력을 읽는 한 번의 제한시간이기도 하다(Unix는 소켓, Windows는 겹친 I/O 파이프의 읽기). 자식의 끝을 본 뒤 새로 시작한 한 번의 읽기가 이 시간 동안 아무것도 받지 못하면, 그 쪽은 다 읽은 것으로 쪽마다 한 번 표시한다. exec의 끝이 정해진 뒤에는 이 제한시간을 없앤다 |
| `tunnel.ready_timeout` | 5 s | 100 ms ~ 10 min | 터널의 로컬 끝이 연결을 받을 때까지 기다리는 시간(시스템 백엔드는 ssh가 포워드를 열었다고 알린 뒤의 연결만 센다, [SSH 백엔드](ssh-backends.md#터널-준비)). 준비 대기는 취소를 받지 않아, 새 터널 준비 중 취소도 이만큼 뒤에 돌아온다(위 "터널 수명과 재연결") |
| `tunnel.ready_poll` | 50 ms | 1 ms ~ 1 s | 그 확인 간격 |
| `tunnel.stderr_drain_limit` | 500 ms | 0 ms ~ 10 s | 준비 전에 끝난 ssh의 마지막 stderr(인증 거절 등)를 오류보다 먼저 넘기려고 기다리는 시간. ssh가 끝나면 파이프가 닫히지만 파이프를 물려받은 다른 프로세스(ProxyCommand 등)가 열어 둘 수 있어 상한을 둔다 |
| `tunnel.stderr_drain_poll` | 10 ms | 1 ms ~ 1 s | 그 대기 간격 |
| `tunnel.stderr_max_line` | 1 KiB | 256 B ~ 64 KiB | 터널 stderr 한 줄을 판정할 때 남기는 길이. 판정할 줄(채널 연결 거절, `ForkAfterAuthentication` 거절)은 짧다. 잘린 줄로는 옵션 거절을 판정하지 않는다 |
| `tunnel.stderr_relay_buffer` | 64 KiB | 256 B ~ 64 KiB | 터널 stderr에서 앱 stderr로 넘길 바이트가 쓰기를 기다리며 쌓이는 상한. 읽기와 줄 판정은 앱 stderr 쓰기를 기다리지 않는다(쓰기는 따로 도는 스레드가 한다). 앱 stderr가 읽히지 않아 쓰기가 막히면 상한을 넘는 바이트는 버리고, 처음 버릴 때 tracing debug를 남긴다 |
| `tunnel.verdict_grace` | 500 ms | 0 ms ~ 10 s | 채널이 응답 없이 끊긴 뒤 ssh의 거절 줄을 기다리는 시간. ssh는 거절 줄을 쓰고 로컬 연결을 닫지만, 호출자가 중계 스레드보다 먼저 실패를 볼 수 있다. 판정은 기한 안에 본 수의 증가만 센다. 마지막 잠은 남은 시간으로 잘리고, 기한 직후 한 번 보는 순간에 도착한 줄은 세지 않는다. 기록은 수 하나라 터널이 오래 살아도 크기가 같다. `open_bulk_with_cancel`(위 "시도 취소, 닫기, 회수")에서 오류가 취소보다 먼저 정해진 경우도 이 판정은 취소로 줄지 않는다. 기다림이 생기는 것은 handshake가 끊긴 연결로 끝나고, 그 채널의 판정이 연결별 기록 없이 이 수를 볼 때뿐이다. 시스템 백엔드의 채널은 늘 이 경우이고, 내장 백엔드의 채널은 연결을 지정하지 못했을 때만이다. 부모 링크가 로컬에서 먼저 닫아 끊긴 경우도 같다. 조건의 정본은 transport의 `explain`과 `ListenerVerdict::remote_listener_absent`다 |
| `tunnel.verdict_poll` | 20 ms | 1 ms ~ 1 s | 그 대기 간격 |
| `backoff.initial` | 500 ms | 1 ms ~ 1 min | `Backoff`의 처음 대기이자 `reset`이 돌아가는 값 |
| `backoff.multiplier` | 2 | 1 ~ 10 | 단계마다 대기에 곱하는 수 |
| `backoff.max_delay` | 30 s | 1 ms ~ 1 h | 대기의 상한 |
| `ssh.backend` | `auto` | `auto`·`system`·`embedded` | 연결 시도마다 고르는 백엔드([SSH 백엔드](ssh-backends.md#선택-규칙)). `auto`는 시스템 ssh 파일을 찾으면 시스템, 못 찾으면 내장(빌드에 있을 때). 빌드에 없는 백엔드 이름은 거절한다. `SshSettings::set_text`로 준다 |
| `ssh.overrides` | 빈 목록 | 지시어=값 목록, 64개까지 | `ssh -o`와 같은 뜻으로 두 백엔드에 넣는다(적용 순서 7: 대상 옵션 뒤, `ConnectTimeout` 앞). 호스트 키 확인을 끄는 값, 다른 프로그램을 실행하는 값, 내장 백엔드가 구현하지 않은 보안 지시어, 모르는 지시어는 어느 빌드에서나 거절한다. `SshSettings::set_list`로 준다 |
| `embedded.config_file` | 없음 | 경로 하나 또는 none | 내장 백엔드의 `ssh -F`. 없으면 사용자 설정과 시스템 설정을 읽고, 주면 그 파일만 읽는다 |
| `embedded.system_config_file` | OS의 시스템 설정 경로 | 경로 또는 none | 출처 `os_default`(Unix `/etc/ssh/ssh_config`, Windows `%PROGRAMDATA%\ssh\ssh_config`). 모바일에는 없다 |
| `embedded.home` | OS 홈 | 경로 | 출처 `os_default`(`HOME`, Windows `USERPROFILE`). `~` 펼침과 `%d` |
| `embedded.ssh_dir` | `<embedded.home>/.ssh` | 경로 | 내장 백엔드의 `~/.ssh`. 모바일은 바인딩 층이 앱 저장소의 `ssh/`를 넣는다 |
| `embedded.local_user` | OS 사용자 이름 | 문자열 | 출처 `os_default`(`USER`, Windows `USERNAME`). `%u`·`Match localuser`, 원격 사용자를 정하지 않았을 때의 사용자 |
| `embedded.channel_open_timeout` | 10 s | 100 ms ~ 10 min | 내장 백엔드의 채널 열기 응답 기한 |
| `embedded.prompt_timeout` | 5 min | 1 s ~ 1 h | `SshPrompt`의 답을 기다리는 시간 |
| `embedded.auth_timeout` | 2 min | 1 s ~ 1 h | 내장 백엔드가 한 호스트의 키 교환과 인증 전체에 주는 시간(배너 교환이 끝난 뒤부터, `SshPrompt` 질문 시간은 빼고). `ssh.connect_timeout`은 TCP 연결과 배너 교환까지만 묶는다 |
| `embedded.local_network_check_timeout` | 5 min | 1 s ~ 1 h | 내장 백엔드가 앱의 지역망 판정(`LocalNetworkCheck`)의 답을 기다리는 시간. 앱이 권한 대화상자를 띄우는 동안이다. `SshPrompt`처럼 이 대기는 연결 기한에 들지 않는다. 답이 없으면 거절이다 |
| `embedded.runtime.worker_threads` | 1 | 1 ~ 16 | 내장 백엔드가 소유하는 tokio 런타임의 워커 수 |
| `embedded.window_size` | 2 MiB | 32 KiB ~ 64 MiB | russh `Config::window_size` |
| `embedded.max_packet_size` | 32 KiB | 1 KiB ~ 65535 B | russh `Config::maximum_packet_size`. 65535보다 크면 russh가 경고만 찍는다 |
| `embedded.channel_buffer` | 100 | 1 ~ 10 000 | russh `Config::channel_buffer_size` |
| `embedded.rekey.bytes` | 1 GiB | 1 MiB ~ 1 GiB | russh `Limits`의 읽기·쓰기 한도. `RekeyLimit` 지시어가 이기고 1 GiB를 넘으면 자른다 |
| `embedded.rekey.time` | 1 h | 1 min ~ 24 h | russh `Limits::rekey_time_limit` |
| `embedded.gex.min_bits` | 3072 | 2048 ~ 8192 | russh `GexParams`. 세 값은 `min ≤ preferred ≤ max`여야 하고 어긋나면 `SettingsError`로 거절한다 |
| `embedded.gex.preferred_bits` | 8192 | 2048 ~ 8192 | 같다 |
| `embedded.gex.max_bits` | 8192 | 2048 ~ 8192 | 같다 |
| `exec.output_buffer` | 1 MiB | 4 KiB ~ 64 MiB | exec의 stdout·stderr마다 앱이 아직 읽지 않은 바이트의 상한. 정확히 상한까지는 담고, 넘는 첫 바이트가 오면 그 exec만 `ExecError::OutputLimitExceeded`로 끝낸다([SSH 백엔드](ssh-backends.md#출력-상한과-세션-수신-루프)) |
| `sftp.max_packet` | 256 KiB | 32 KiB ~ 256 KiB | 두 백엔드의 russh-sftp `Config::max_packet_len`(그 기본 262144). 받는 SFTP 패킷의 상한이고, 한 번의 읽기 요청은 이 값에서 패킷 머리를 뺀 만큼까지 묻는다. 서버가 `limits@openssh.com`으로 더 작은 값을 알리면 그 값이다([SSH 백엔드](ssh-backends.md#설정값)). 목록(`read_dir`) 하나는 이 값의 4분의 1개 항목과 256배 바이트(링크 대상의 답 포함)까지이고, 넘으면 세션이 끝난다 |
| `sftp.max_concurrent_reads` | 16 | 1 ~ 64 | russh-sftp `Config::max_concurrent_reads`(기본 16). 한 파일의 읽기에서 답을 기다리는 요청 수. 한 세션에서 답을 기다리는 요청은 이 값의 64배에 `sftp.max_concurrent_writes`를 더한 수까지이고, 넘으면 세션이 끝난다([SSH 백엔드](ssh-backends.md#출력-상한과-세션-수신-루프)) |
| `sftp.max_concurrent_writes` | 16 | 1 ~ 64 | russh-sftp `Config::max_concurrent_writes`(기본 16). 파일 쓰기에서 답을 기다리는 WRITE 수 |
| `sftp.max_write_packet` | 32 KiB | 4 KiB ~ 256 KiB | russh-sftp `Config::max_write_packet_len`(기본 32768). 쓰기 요청 하나의 크기 |
| `sftp.request_timeout` | 10 s | 1 s ~ 10 min | russh-sftp `Config::request_timeout_secs`(기본 10). SFTP 요청 하나가 보낸 뒤 답을 기다리는 시간이고 1초 단위다. 넘으면 그 요청이 `SftpError::Timeout`이다. 내장 백엔드는 판 협상(`SSH_FXP_INIT`)의 답도 이 안에서 기다린다. 시스템 백엔드의 협상은 `ssh`가 그 사이에 연결·인증하므로 이 상한이 없고 자식의 끝과 취소로만 끝난다. 협상 뒤 열기가 묻는 `limits@openssh.com` 요청은 두 백엔드 모두 이 상한 안이다. 시간은 russh-sftp가 요청을 다 쓴 때부터 잰다(시스템 백엔드는 자식의 stdin에 실제로 쓴 때 쓰기를 끝낸다). 판 협상 뒤 쓰기 하나가 이 시간 동안 움직이지 않으면 그 세션을 끝낸다: 그 요청은 `Timeout`이고 그 뒤 호출은 곧바로 `SessionLost`다 |
| `sessions.keep_closed` | 16 | 0 ~ 1024 | SSH 세션 목록(`SshConnector::sessions`)이 남기는 닫힌 세션 수. 넘치면 오래 닫힌 것부터 지운다. 기본은 연결 목록의 `connections.keep_closed`와 같다 |
| `sessions.event_queue_limit` | 256 | 1 ~ 65536 | SSH 세션 목록 이벤트(`SshConnector::session_events`) 가운데 읽지 않은 것의 상한. 넘치면 가장 오래된 것을 버리고 다음 읽기가 `Lagged{dropped}`를 먼저 준다. 기본은 연결 목록의 `connections.event_queue_limit`와 같다 |

- `backoff.*`와 transport의 `redial.initial`·`redial.multiplier`·`redial.max_delay`(아래 "보관 상한과 재연결 도우미")는 기본값이 같지만 원천은 따로다. `Backoff`는 소비자가 직접 쓰는 도구이고, `Redialer`는 transport 설정으로 받는다. 한쪽을 바꿔도 다른 쪽은 바뀌지 않는다.
- 설정이 아닌 값:
  - stderr 가리기 규칙의 길이 32: 토큰 같은 글자가 32자 이상 이어지면 가린다. 토큰은 hex 64자라 절반도 가려지고, 보통 낱말과 경로는 그보다 짧다. 설정으로 두면 토큰이 새는 값을 고를 수 있어 고정한다.
  - 종료 코드: ssh의 연결 실패 255, 원격 하위 명령의 "인스턴스 끝남" 3(`PORT_COMMAND_EXITED_INSTANCE_CODE`, 원격 명령과의 약속), Windows의 강제 종료 코드 1.
  - 그 밖에 형식이나 OS 한계인 값: `CREATE_NO_WINDOW`, 파이프를 한 번에 읽는 버퍼 크기(8 KiB·4 KiB, 읽는 단위일 뿐 상한이 아니다), Auto 사슬의 단계 수, 발견 폴링 간격을 늘리는 배수 2, SFTP 모드의 권한 비트 `0o7777`, 시스템 SFTP의 `-E` 로그 파일 권한 `0o600`과 이름이 겹칠 때 다시 고르는 횟수 8.
  - OpenSSH의 상한을 그대로 쓰는 메모리 키 값: 키 바이트 상한 `SSHBUF_SIZE_MAX` 128 MiB(`sshbuf_load_fd`가 키 파일을 읽는 상한), 암호 OpenSSH 키의 bcrypt 반복 상한 `MAX_KDF_ROUNDS` 2^20, 대상 하나의 메모리 키 개수 상한 `SSH_MAX_IDENTITY_FILES` 100(이식 크레이트의 같은 상수). 설정으로 두면 `ssh`가 읽지 않는 키를 받게 되어 고정한다([SSH 백엔드](ssh-backends.md#공개-api-tasty-net-ssh)의 메모리 키).
  - 목록은 `scripts/no-hidden-constants.list`의 ssh 줄에 이유와 함께 있다.

## 동기·비동기 경계

- `Transport`, `RawChannel`, `Link`, `ChannelReader`·`ChannelWriter`는 모두 동기 API다. 블로킹 호출은 호출한 스레드를 막는다.
- `tasty-net-p2p`는 `P2pEndpoint`를 만들 때 자기 tokio 런타임(멀티스레드, 작은 워커 수)을 만들어 소유한다. 동기 읽기·쓰기는 호출한 스레드에서 future를 폴링하고 폴링 사이에 그 스레드를 park하는 브리지로 QUIC 스트림을 읽고 쓴다. 브리지는 그 런타임에 들어간(`Handle::enter`) 채로 폴링하고, 타이머와 소켓은 런타임의 워커가 돌린다. `Handle::block_on`과 달리 호출 스레드가 이미 런타임 안인지 검사하지 않으므로 어떤 문맥에서도 패닉하지 않는다. 시간 제한은 `tokio::time::timeout`으로 건다. 강제 종료는 링크마다 둔 취소 신호로 막힌 대기를 깨우고 그 링크의 스트림을 닫는다.
- 런타임과 endpoint의 종료·회수는 라이브러리가 만든 블로킹 소유 스레드 하나가 한다. 마지막 `P2pEndpoint` 참조가 어디서 사라지든(비동기 작업 안 포함) drop은 그 스레드에 종료를 알리기만 하고, endpoint 닫기와 런타임 회수는 그 스레드에서 일어난다. 런타임 `Drop`이 비동기 문맥에서 기다리는 일을 막는다.
- 동기 API를 비동기 작업 안에서 부르면 안 된다. 그 작업의 워커 스레드를 막기 때문이다. P2P 크레이트는 예산이 있는 작업 안의 호출은 워커를 막지 않고 오류(`InAsyncContext`)로 거절한다. 예산이 없는 `unconstrained` 작업 안의 호출은 아래 한계대로 거절되지 않고 워커를 막는다. 어느 경우도 패닉하지 않는다. 판정은 "현재 런타임 핸들이 있는가"가 아니라 "지금 비동기 작업을 실행하는 중인가"다. `spawn_blocking` 스레드에도 런타임 핸들은 있지만 그곳에서 부르는 것은 허용한다(`block_in_place` 안도 같다). 판정은 tokio의 협력 예산으로 한다: 작업의 폴링과 `Runtime::block_on`의 본 future에는 예산이 있고, `spawn_blocking`·`block_in_place`에는 없다. 판정은 예산을 꺼냈다가 모두 되돌리고, 남은 예산이 없으면 더 묻지 않는다. 그래서 작업의 예산을 바꾸지 않고 스케줄러에 waker를 남기지 않는다(`tokio_unstable` 런타임 메트릭 빌드의 `budget_forced_yield_count` 하나는 남는다. [P2P](p2p.md#스트림과-연결-어댑터와의-경계)). 한계: `tokio::task::coop::unconstrained`로 감싼 작업에도 예산이 없고, tokio 공개 API로는 이것을 `spawn_blocking`·`block_in_place`와 패닉 없이 가를 수 없다(`tokio::task::try_id`는 셋 모두에서 값이 있다). 그래서 그 작업 안의 호출은 거절되지 않고, 다른 블로킹 호출처럼 끝날 때까지 그 워커 스레드를 막는다. 패닉하지는 않는다. 그 작업이 endpoint 자신의 런타임에서 돌고 그 런타임의 워커가 하나(`runtime.worker_threads` = 1)이면, 막힌 워커가 타이머와 소켓을 돌릴 유일한 워커라서 호출이 교착할 수 있다. tasty는 다른 곳(HTML HTTP 처리 등)에서 이미 tokio를 쓴다(`tasty:Cargo.toml`, `tasty:crates/tasty-remote/Cargo.toml`). 동기 API를 고른 근거는 attach 호출 경로가 동기 스레드 코드라는 데 있다. tokio 쪽 코드가 이 API를 부를 때는 `spawn_blocking` 같은 블로킹 경계를 거친다.
- SSH 터널의 마지막 참조를 놓는 drop(링크·채널 반쪽·요청 클라이언트·endpoint)과 `SshTransport::live_tunnels` 조회는, 그 터널의 마지막 링크가 손실로 끝났고 자식이 아직 돌면 `ssh_transport.tunnel_exit_grace`(최대 10 s)까지 그 스레드를 막는다(위 "터널 사망의 판정"). 앱의 tokio 워커에서 직접 놓거나 조회해도 같은 동기 대기가 일어나므로, 비동기 소비자는 블로킹 스레드(`spawn_blocking` 등)에서 한다.
- 비동기 소비자가 생기면 `tasty-net-p2p`에 async API를 더한다. 동기 trait는 그대로 둔다.

## 순서 계약과 채널

이 레포가 보장하는 순서는 하나다: **한 채널 안에서 한 writer가 쓴 프레임은 쓴 순서대로 상대 reader에 도착한다.** 채널 사이에는 순서가 없다. 그래서 tasty의 순서·시점 계약은 모두 그 계약에 관련된 프레임이 한 채널에 있어야 지켜진다. 아래 표는 tasty 계약 문서(`tasty:docs/dev-guide/attach-behavior.md`, `tasty:docs/features/remote-attach/index.md`)의 계약을 모은 것이다.

| # | 계약 | tasty 출처(절) | 채널 |
|---|---|---|---|
| O1 | attach 직후 snapshot은 구독 등록과 같은 lock cut에서 한 번 나가고, 그 뒤 변화는 Data delta로 온다 | attach-behavior "초기 스냅샷 + delta", remote-attach "화면 동기화" | 순서 |
| O2 | 연결의 첫 Control은 `attached_workspace`·`attached`·`attach_error` 중 하나다. 서버는 descriptor 전에 다른 Control을 보내지 않는다 | attach-behavior "workspace mux" | 순서 |
| O3 | descriptor의 `cols`/`rows`는 새 snapshot과 같은 cut의 크기다. 재attach는 그 크기로 mirror를 맞춘 뒤 새 연결의 프레임을 적용한다 | attach-behavior "리사이즈 전파 (mirror geometry)", remote-attach "화면 동기화" | 순서 |
| O4 | busy·attention·cwd의 최초 값은 descriptor 다음 Busy tick에 나간다 | attach-behavior "workspace mux" | 순서 |
| O5 | `Resize` 확정 echo는 출력과 같은 순서로 온다. client는 Data와 Resize를 도착 순서대로 적용한다 | attach-behavior "리사이즈 전파"·"크기 요청의 응답과 재시도" | 순서 |
| O6 | client→server의 Data·MeshContext·MeshInput·입력 확인 지점(`InputCheckpoint`)은 받은 순서대로 처리한다. 서버는 앞선 입력을 다 전달한 뒤 같은 sequence의 `InputProcessed`를 server→client로 보낸다. client reader는 구조 Delta의 ID 예약으로 다른 이벤트 적용이 보류돼도 유효한 확인을 바로 소비한다(소비자가 적용 큐를 나눌 때 지켜야 할 경계). 끝난 연결의 입력은 새 연결에 재생하지 않는다 | attach-behavior "입력 처리 확인과 View의 선행 배치" | 순서(양방향 각각) |
| O7 | 구조 변경은 result → delta → 새 surface snapshot/tap 순서다. ID 대응보다 raw 출력이 먼저 오지 않는다 | attach-behavior "mirror 구조 변경 forward" | 순서 |
| O8 | `Loss`는 마지막으로 보존된 데이터 뒤에 온다(알려진 경합은 tasty 문서에 적힌 대로 남는다) | attach-behavior "client 에게 공백을 알린다" | 그 손실이 난 채널. 순서 채널의 손실은 순서 채널로, bulk 전송의 손실은 그 bulk 채널로(O12) |
| O9 | 재attach는 Detach를 보내고 이전 연결의 reader 종료(위 "종료 순서" 2)를 확인한 뒤 새로 연결한다. 지금 tasty 서버는 소켓을 닫은 뒤 `Disconnected`를 메인 루프에 넣으므로, 이전 점유의 해제가 새 연결의 점유 요청보다 먼저라는 것은 전송이 보장하지 않는다. 그 선후가 필요하면 받는 쪽 소비자가 점유 처리(tasty 메인 루프)에서 같은 holder의 이전 연결 정리를 먼저 처리한다 | attach-behavior "통지를 받은 client 가 하는 일" | 순서(쓰기 반쪽 닫기 뒤 reader 종료) + 링크 경계. 점유 해제 선후는 소비자 |
| O10 | `MeshData` 청크는 한 프레임을 이루는 청크끼리 재조립된다. 손실 뒤에는 full texture부터 다시 구독한다 | attach-behavior "mesh mirror 채널" | 순서 |
| O11 | `MeshFullResendRequest`·`MeshError`는 같은 surface의 mesh 흐름과 함께 처리된다 | attach-behavior "mesh mirror 채널" | 순서 |
| O12 | bulk 전송은 한 bulk 채널 안에서 양방향으로 끝난다. 보내는 쪽은 손실 통지 선언(`ClientLossNotify`) → `BulkBegin` → Data 청크(`(transfer_id, seq)`) → `BulkCommit` 순서로 쓰고, 받는 쪽은 그 전송의 `BulkResult` 또는 `Loss`를 같은 bulk 채널로 돌려준다. 보내는 쪽은 같은 채널에서 그 응답을 읽어 결과를 정한다(`tasty:src/app/attach_client/bulk.rs`). 손실이면 결과 불명으로 끝내고 자동 재시도하지 않는다 | attach-behavior "통지를 받은 client 가 하는 일" 표, remote-attach "화면 동기화" | bulk |
| O13 | 프레임 하나는 한 버퍼로 모아 `write_all` 한 번 + `flush`로 보내고 TCP는 `TCP_NODELAY`를 켠다 | attach-behavior "프레임 전송 지연 (Nagle 금지)" | 모든 채널 |
| O14 | heartbeat Ping과 읽기 시간 제한 | attach-behavior "연결 생존 확인 (read timeout + heartbeat)" | 모든 채널(채널마다 따로) |
| O15 | HTML entry 전송은 같은 attach registration에 묶인 요청 → metadata → read credit → chunk → complete 순서다. 끊긴 registration의 응답은 새 registration에 넘기지 않고, 손실이 난 본문을 완료로 처리하지 않는다 | attach-behavior "HTML entry 전송", `tasty:docs/dev-guide/html-transfer.md` | 순서. bulk 채널이나 요청 채널로 옮기지 않는다. metadata·credit·완료의 도메인 규칙은 tasty |

- mesh는 지금처럼 순서 채널에 둔다. O6이 MeshInput을 Data·확인 지점과 한 순서로 묶기 때문이다. 나중에 대역폭 때문에 나눈다면 서버→client `MeshData`만 옮길 수 있고, MeshContext·MeshInput은 순서 채널에 남아야 하며, 손실 통지가 채널마다 따로 필요하다. 그때 이 표를 먼저 고친다.
- bulk는 지금도 별도 소켓이다(O12). bulk 채널과 순서 채널 사이에 순서 계약은 없다. bulk의 시작 선언·데이터·완료와 그 결과·손실 통지는 모두 그 bulk 채널 안에서 오간다. 지금 tasty에서는 `StreamHub`가 연결과 `bulk_workspace` 결속을 기록하고(`register_bulk`), 시작(`BulkBegin`)과 완료(`BulkCommit`) 인가는 도메인이 한다(`tasty:src/remote/server.rs`). 이 레포의 bulk 자격은 그 앞에 새로 더하는 검사이고, 도메인의 시작·완료 인가는 그대로 남는다.
- 이 레포의 시험은 "한 채널 안 순서"를 tag 종류를 섞은 프레임으로 확인한다. 정본 시험은 전송마다 그 전송을 가진 크레이트에 둔다. 메모리·루프백 TCP는 `tasty-net-transport`의 `ordered_channel_preserves_mixed_tag_order`(handshake를 마친 루프백 링크는 `tests/loopback.rs`의 `a_handshaken_link_keeps_the_order_of_mixed_tag_frames`), P2P는 `tasty-net-transport`의 `tests/`에 있는 `p2p_ordered_stream_preserves_mixed_tag_order`(어댑터 위, 실제 P2P endpoint 두 개와 프로세스 안 rendezvous 서버)다. 프레임 순서는 어댑터 위의 계약이므로 transport에 둔다. `tasty-net-p2p`는 프레임을 모르고, 자기 시험에서는 바이트 순서만 본다. O1~O11과 O15의 도메인 의미는 tasty 시험이 계속 확인한다.

## 역할

역할 네 가지를 나눈다: SSH 프로세스를 띄운 쪽, 앱 채널을 연 쪽(dialer), workspace를 제공하는 쪽, holder(workspace를 점유해 mirror로 보는 쪽). holder와 workspace 제공 쪽은 항상 서로 반대편이다.

| 경우 | SSH를 띄운 쪽 | dialer | workspace 제공 | holder | 다시 거는 쪽 |
|---|---|---|---|---|---|
| 정방향 SSH | A | A | B | A | A |
| 역방향 SSH (a) `-R` 포트 | A | B | A | B | A가 터널을, B가 앱 채널을 |
| 역방향 SSH (b) `-L` 위 역할 반전 | A | A | A | B | A |
| P2P | 없음 | 연 쪽 X | X 또는 상대 Y | handshake가 정한 쪽 | 연 쪽 X |

**역방향은 (b) 역할 반전으로 한다.** (a)는 만들지 않는다.

- (b)는 B 쪽에 새 리스너를 열지 않는다. (a)는 B의 루프백에 포트를 열어 B의 다른 OS 사용자가 접근할 수 있고, 그 포트와 토큰을 B에 따로 건네야 한다.
- (b)는 sshd의 `PermitListen`·`GatewayPorts` 설정에 영향을 받지 않는다. (a)는 서버 설정에 따라 막힌다.
- (b)는 정방향과 같은 터널 코드(`-L`)를 쓴다. SSH 크레이트에 역방향 터널을 더하지 않는다.
- (b)는 P2P와 같은 모델이다. 어느 경우든 holder를 handshake가 정하고 dialer와 묶지 않는다.
- 대가: 지금 tasty에서는 연결을 받은 서버가 workspace 제공 쪽이고(점유·snapshot을 dispatch, `tasty:src/adapters/production/tcp_ipc_server.rs` `dispatch_stream_attach`), 연결을 건 client가 holder다. (b)에서는 받은 쪽 B가 holder(mirror를 띄우는 쪽)가 되고 연 쪽 A가 workspace를 제공한다. 이 구조를 tasty에 넣는 일은 tasty 전환 단계에서 tasty가 한다.

handshake의 역할 필드는 `holder: "dialer" | "acceptor"` 하나다. 나머지 역할은 이 값과 전송 종류에서 나온다. 받는 쪽은 `holder = "acceptor"`인 요청(들어온 역방향 제안)을 소비자 콜백에 넘기고, 소비자가 수락·거절을 돌려준다. 사용자가 승인하는 동안 handshake가 기다릴 수 있도록 제안 대기 시간 `LinkTimeouts.role_proposal_timeout`을 소비자가 준다. `handshake_timeout`과의 관계와 늦은 승인의 처리는 [handshake v2](handshake.md) "역할 반전 승인의 기한"이다. 거절이면 `RoleRefused` 사유로 닫고 dialer는 다시 걸지 않는다. 포커스 정책과 수락 UI는 tasty 몫이다.

ACK 뒤 순서 채널의 첫 Control(descriptor, O2)은 언제나 workspace 제공 쪽이 보낸다. 정방향은 acceptor, 역할 반전은 dialer A다. 역할 반전에서 A는 ACK(B→A)를 받은 다음 descriptor를 보내고, B는 ACK를 보낸 뒤 descriptor를 기다린다.

자기 자신과의 연결은 역방향에서도 거절한다(`tasty:docs/dev-guide/attach-behavior.md` "Self-attach 거절 검증"). handshake가 양쪽 인스턴스 ID를 주고받고 같으면 `SelfAttach`로 거절한다. P2P에서 자기 기기 ID로 걸면 `tasty-net-p2p`가 네트워크에 보내기 전에 `P2pConnectError::SelfAttach`로 끝내고(서버도 `self`로 거절한다), 어댑터는 그것도 `SelfAttach`로 분류한다([P2P](p2p.md#endpoint와-런타임)).

## 요청 채널 (포트 기반 조회·생성·상태 확인)

지금 tasty는 포워딩 포트로 일반 JSON-RPC를 보낸다. 원격 목록은 두 층이다: 공개 메서드 `remote.workspaces`(로컬 tasty)가 포워딩 포트로 `workspace.list`를 부르고 `attach.list`의 점유 정보를 합친다(`tasty:crates/tasty-remote/src/browse.rs` `browse_via_port_bound`). workspace 생성은 `workspace.create`(`tasty:crates/tasty-remote/src/create.rs:36`), 상태 확인과 자기 인스턴스 판정은 `system.info`(`tasty:crates/tasty-remote/src/self_instance.rs:39-42`)다. 이 경로는 인증이 없고, 같은 포트가 모든 IPC 메서드를 연다([위협 모델](threat-model.md) T3).

- 이 레포는 `purpose = "request"` 채널을 준다. 받는 쪽은 검사 1~6을 통과한 요청 채널마다 도메인 콜백 `DomainPolicy::accept_request(peer)`를 부른다(기본은 수락, 거절은 `domain` 사유). handshake v2(토큰·기기 증명)를 마친 뒤 Control 프레임으로 `{id, method, params}` 요청과 `{id, result}` 또는 `{id, error}` 응답을 주고받는다. dialer 쪽 `RequestClient::call(method, params, timeout)`, 받는 쪽 `RequestHandler` trait.
- 이 레포는 메서드를 정의하지 않는다. 받는 쪽 소비자가 허용 목록을 둔다. 요청 채널로 원격에 보내는 최소 범위는 `workspace.list`, `attach.list`(점유 표시용, 또는 같은 정보를 주는 응답), `workspace.create`, `system.info`다. `remote.workspaces`는 로컬 쪽 메서드로 남아 이 요청들을 부른다. 그 밖의 메서드는 tasty가 필요할 때 목록에 더한다.
- P2P에서도 같은 요청 채널을 지원한다. 목록 조회·생성·상태 확인이 SSH와 P2P에서 같다.
- 자기 인스턴스 판정은 handshake의 인스턴스 ID 비교가 대신한다. `system.info`로 다시 물을 필요가 없다.
- 요청 채널이 생기면 tasty는 포워딩 포트의 일반 JSON-RPC를 막을 수 있다. 막는 일은 tasty 몫이다.

### 요청 클라이언트 (dialer 쪽)

위 절의 `RequestClient`와 그 오류는 이 레포가 갖는다(`crates/tasty-net-transport/src/request.rs`). 메서드와 응답의 뜻은 소비자 몫이다. 이 레포는 요청 ID로 응답을 잇는 일, 호출마다의 시간 제한, 채널 닫기, 오류 분류를 맡는다.

- 여는 길은 `dial_request(conn, config, cancel) -> Result<RequestClient, HandshakeError>`(`handshake.rs:974`)다. 호출은 `RequestClient::call(method, params, timeout)`(`request.rs:161`)이다. `timeout`은 요청을 쓴 뒤 응답을 기다리는 시간에만 걸린다. 쓰기 잠금을 잡고 요청을 쓰는 시간은 들지 않는다(`request.rs:171`–`:187`).
- 닫기: `RequestClient`를 놓으면 보내는 쪽을 닫고, 읽기 쪽이 끝나기를 drain 상한까지 기다린다. 상한을 넘으면 링크를 강제로 닫고, 읽기 스레드를 거둔다(`request.rs:244`–`:252`, `channel.rs:811`–`:824`). `closer()`는 링크 닫기 핸들(`LinkCloser`)의 복제를 돌려줄 뿐이고, 바로 닫으려면 그 핸들의 `force_close`를 부른다(`request.rs:196`–`:198`, `end.rs:303`–`:311`).
- 상대 `caps`: `dial_request`는 상대가 `net.request`를 광고했는지를 열기 조건으로 보지 않는다. 상대 `caps`는 handshake 뒤 `RequestClient::peer().caps()`(`request.rs:191`, `link.rs:170`)로 본다. 기능을 쓰기 전에 상대 `caps`를 보는 일은 소비자 몫이다([handshake v2](handshake.md) "capability").
- 오류 `RequestError`(`request.rs:34`–`:48`): `Remote`(상대의 `error` 값. 이 쪽 비밀을 가린 값이다, 위 "상대 글의 비밀 가림"), `TimedOut`(채널은 계속 쓸 수 있다), `Closed`, `Io`, `Protocol`, `ResponseTooLarge`.
- 응답 크기 상한: 응답 하나는 프레임 하나(`MAX_FRAME_LEN`, 1 MiB)에 든다. 받는 쪽 `RequestServer`는 직렬화한 응답이 그보다 길면 그 응답 대신 `{id, error: {code: "net.response_too_large"}}`로 답하고(`request.rs:309`–`:313`), dialer는 그 코드를 `ResponseTooLarge`로 바꾼다(`:213`–`:218`). 이 상한은 프레임 와이어 형식에서 나온 값이라 설정값이 아니다([크레이트 구성](crates.md#설정값-규칙)이 프레임 상한을 빼는 것과 같은 이유다).
- FFI로 무엇을 내는지는 [모바일 바인딩 층](mobile.md#android-요구의-자리) #7+에 있다.

## 연결 목록

사용자 결정(2026-11-27, 원문 "연결 자체를 위한 자동 동작은 만들어야하는데, 네트워크 장치간 어떻게 연결되어있는지 명확해야한단거야"): 라이브러리는 "지금 이 기기가 어떤 기기와, 어떤 경로로, 어떤 주소·포트 쌍으로, 어느 rendezvous 서버를 통해 소개받아 연결돼 있는지"를 조회할 수 있는 목록으로 준다.

- 자리: `tasty-net-transport`의 `ConnectionTable`이다. 세 경로(P2P, SSH 정방향, SSH 역할 반전)를 모두 담아야 하고, 세 경로를 다 아는 크레이트가 transport뿐이기 때문이다. `tasty-net-p2p`는 자기 연결 정보(`P2pConnectionInfo`, [P2P](p2p.md#연결-정보))만 내보내고, transport가 그것을 읽어 항목을 채운다. P2P 크레이트는 transport에 의존하지 않는다([크레이트 구성](crates.md#p2p-크레이트-격리)).
- 조회: `ConnectionTable::connections() -> Vec<ConnectionInfo>`(스냅샷), `ConnectionTable::events()`(전이 이벤트), `ConnectionTable::settings()`(아래 설정값의 `{key, value, source}`). `Transport`·`Listener`·handshake는 연결을 열고 받을 때 이 표에 항목을 만들고 상태를 바꾼다. 소비자가 항목을 직접 만들거나 고치는 API는 없다.

### 항목의 단위와 ID

- 물리 연결 하나 = 항목 하나 = 안정 ID 하나다. 물리 연결은 SSH를 띄운 쪽에서는 SSH 터널 하나(공유 키 하나, 위 "터널 수명과 재연결"), SSH 받는 쪽에서는 루프백으로 받은 TCP 연결 하나, P2P에서는 QUIC 연결 하나(P2P 쪽 연결 번호 `P2pConnectionInfo.id`와 한 짝이고, 항목의 `p2p_id`가 그 번호다)다. P2P 받는 쪽도 QUIC 연결 하나가 항목 하나이고, 그 위 채널(attach·bulk·요청)은 모두 그 항목 안에 있다(bulk 채널 항목의 `parent`는 SSH 받는 쪽에만 생긴다). 그 위의 링크·채널은 항목 안의 `links`로 담는다. 한 터널 위 attach 링크 여럿, bulk·요청 채널은 모두 그 터널 항목 하나 안에 있다.
- 받는 쪽 SSH는 TCP 연결마다 항목이 생긴다. 상대의 터널 하나 위에서 채널 셋(attach·bulk·요청)을 열면 받는 쪽에는 항목 셋이 생긴다. 받는 쪽은 그 셋이 한 터널인지 알 수 없기 때문이다. bulk 채널 항목은 handshake가 부모 링크를 확인한 뒤 `parent`에 부모 항목 ID를 싣는다.
- ID(`ConnectionId`)는 `ConnectionTable` 안에서 단조 증가하는 번호다. 항목이 살아 있는 동안 바뀌지 않고, 지운 항목의 번호를 다시 쓰지 않는다.
- 재연결은 새 물리 연결이므로 새 항목이다. 옛 항목은 `disconnected`로 끝나고(끝난 원인이 `last_cause`에 남는다), 새 항목은 `previous`에 옛 항목 ID를 싣고 `reconnecting` 상태로 시작한다. 그래서 주소쌍이 바뀌어도(원격 포트 재발견, 새 펀칭으로 얻은 새 주소) 이전·새 주소쌍이 각 항목에 그대로 남는다. 성립하면 `connected`다. 같은 물리 연결 안에서 일어나는 주소 변화(P2P의 관측된 원격 주소 변화)는 항목을 바꾸지 않고 `history`에만 남는다.

### 필드

| 필드 | 뜻 | SSH를 띄운 쪽(정방향·역할 반전) | SSH 받는 쪽(루프백 listener) | P2P |
|---|---|---|---|---|
| `id`, `previous`, `parent` | 위 "항목의 단위와 ID" | 터널 항목 | TCP 연결 항목. bulk면 `parent` | QUIC 연결 항목 |
| `peer` | 상대 기기 ID, 인스턴스 ID(handshake 뒤), 소비자가 준 표시 이름. `instance_verified`는 인스턴스 ID를 handshake가 확인했는지다. 인스턴스 ID는 이 끝의 비밀을 가린 표시형이다(`PeerInfo::shown_instance_id`, 발견 레코드의 값은 그 레코드의 토큰으로 가린다, 위 "상대 글의 비밀 가림"). 같은 상대 판정에는 쓰지 않는다 | handshake가 확인한 값. handshake 전에는 발견 레코드의 인스턴스 ID를 `instance_verified = false`로 싣고, handshake 전에 끝난 연결은 그 값으로 남는다 | handshake가 확인한 값 | QUIC가 확인한 기기 ID + handshake의 인스턴스 ID |
| `home` | `ConnectOptions::home(true)`로 표시한 홈 대상. 기본은 거짓이다. 기존 항목을 재연결할 때 `Redialer`가 대기 항목과 시도 옵션에 물려준다 | 공유 터널에 홈 대상이 합류하면 참 | 거짓 | 홈 대상의 등록을 붙들 때 쓴다 |
| `path` | `PathKind`(관측한 자리) | `ssh_forward` · `ssh_role_reversed`(프로필이 고른 방향. 터널 위 각 링크의 실제 방향은 `links`의 holder와 `direction`에 있다) | `ssh_inbound`(루프백으로 받은 연결. 이 쪽은 SSH인지 알 수 없고 루프백 포트가 SSH 포워딩 전용이라는 tasty의 전제를 따른다, [위협 모델](threat-model.md) T2·T3) | `p2p_udp` |
| `direction` | 항목 위 attach 링크들의 방향 요약. 링크가 하나면(또는 모두 같으면) 그 방향 `forward`(holder = dialer) · `role_reversed`(holder = acceptor), 방향이 다른 링크가 섞이면 `mixed`, attach 링크가 없으면 `none`. 엣지 값은 이 요약이 아니라 링크마다 정한다(아래 "토폴로지와의 관계") | 위 규칙 | 받는 쪽 항목은 채널 하나라 그 링크의 holder | 위 규칙 |
| `local_side` | 이 기기가 물리 연결을 열었는지 받았는지(`dialer` · `acceptor`) | `dialer` | `acceptor` | P2P `side` |
| `segments` | 주소 구간 목록. 구간마다 `{name, local, remote}` | `local_forward`: 로컬 포워딩 종단(`127.0.0.1:<포트>`) ↔ 그 포트에 연 채널들(지금 열린 채널의 로컬 소켓 주소를 `FORWARDED_SEPARATOR`로 이은 목록. 채널이 열리고 닫힐 때 바뀐다). `ssh`: 프로필의 SSH 대상(`<호스트>:<포트>`, 프로필 값 그대로. 실제 IP는 `ssh`가 정하고 이 레포는 모른다). `remote_listener`: 원격 쪽 루프백 리스너 포트(발견한 값) | `loopback`: 루프백 listener 주소 ↔ 루프백 상대 주소(sshd 쪽 포트). 이 쪽은 SSH 구간을 볼 수 없다 | `udp`: `local_bind`·`local_ip`(모르면 `unknown`)·`local_reflexive`(서버가 알린 이 기기의 반사 주소) ↔ `remote_addr`(관측된 원격 주소 변화 뒤에는 새 주소). 구간의 `local` 쪽이 이 세 값을 담는다. A(QUIC 클라이언트)는 `local_ip`가 늘 `unknown`이라 `local_bind`의 포트와 `local_reflexive`로 로컬 쪽을 보인다 |
| `via` | 소개·경유 | `ssh{target, remote_port}` | `loopback` | `rendezvous{server_addr, server_key}`와 성공 후보 종류, 양쪽 `NatMapping`. SSH 항목에는 rendezvous가 없다 |
| `state` | `connecting` · `connected` · `reconnecting` · `disconnected` | 터널 준비·handshake 중 / 링크 성립 / 재연결로 만든 항목의 성립 전 / 끝 | handshake 중 / 성립 / (받는 쪽은 재연결하지 않는다) / 끝 | `connecting`(재연결 항목이면 `reconnecting`): P2P의 `Requesting`·`Offered`·`Scheduled`·`Punching`·`Handshaking`·`RetryWait`와, P2P `Connected`(QUIC 연결이 섬) 뒤 첫 채널의 handshake v2 동안 / `connected`: 그 위에 링크나 채널이 섬 / `disconnected`: QUIC 연결이 닫힘(P2P `Closed`). P2P `Connected`를 바로 `connected`로 두지 않는 근거: SSH 열과 같은 규칙(handshake 중은 `connecting`, 링크가 서야 `connected`)이고, 첫 handshake가 실패하면 그 원인(거절 사유 등)이 `connected`에 덮이지 않고 항목의 `last_cause`에 남는다 |
| `phase` | 세부 단계 | 터널 준비, 포트 발견, handshake | handshake | P2P 상태 기계의 상태 이름과 값(`Requesting`·`Punching` 등, 값은 항목의 `attempt`). P2P `Connected` 뒤 handshake v2 동안은 `handshake` |
| `last_cause` | 마지막 전이 원인. 이 쪽이 닫아 끝나는 항목의 "마지막 링크"는 연결(P2P는 QUIC 연결, SSH는 터널)의 마지막 자리를 반납한 채널(P2P는 스트림, SSH는 터널을 지나는 채널)의 링크다(요청 채널이 마지막이었으면 그 전에 마지막으로 자리를 반납한 링크). 링크가 끝난 순서나 정리가 온 순서가 아니다. 그 링크가 아직 끝나지 않았으면 항목은 그 링크가 끝날 때 그 원인으로 끝난다. 끝난 항목의 원인은 링크의 끝과 연결(터널)의 끝 중 어느 쪽이 먼저 와도 같고, 끝 전이의 기록·이벤트도 같은 원인이다 | 터널 종료, 원격 리스너 없음, 거절 사유, heartbeat 만료 등 | 거절 사유, 상대 닫음 등 | P2P 전이 원인(종료 코드 포함). 연결이 서기 전 전이는 P2P의 원인 이름 그대로(`Cause::P2p`). 연결의 끝은 상대(또는 `tasty-net-p2p`)가 닫았으면 그 종료 코드(`p2p_closed`), 종료 코드 없이 끝났으면(idle timeout) `lost`, 이 쪽이 닫았으면 마지막 QUIC 자리를 반납한 링크의 끝 원인이다(링크의 채널이 아닌 요청 채널이 마지막이었으면 그 전에 마지막으로 자리를 반납한 링크의 원인, 그런 링크가 없으면 `ended`). 연결의 첫 handshake 중에 닫혔어도 같다(코드 0이면 `p2p_closed`의 `closed`이고 다시 연결할 수 있다). 꺼진 엔드포인트로 거는 연결은 연결 시도 오류 `P2pConnectError::Disabled`(`p2p_connect_failed`)이고 다시 연결하지 않는다. 연결 시도 오류가 아닌 P2P 오류로 끝나면(엔드포인트가 닫힘, 비동기 작업 안의 호출 등) `p2p_unavailable`이고 다시 연결하지 않는다. 이 원인은 그 `P2pError`의 갈래(`P2pFailureKind`: `Disabled`·`Settings`·`NoServer`·`EndpointInUse`·`InAsyncContext`·`Closed`·`Tls` 등, `P2pError` 변형마다 하나)와 오류의 글을 싣는다(`Cause::P2pUnavailable { kind, text }`). 시간 초과와 입출력 오류는 다시 연결할 수 있는 `connect_failed`다 |
| `history` | 전이와 주소 변화 이력 | 상태 전이 | 상태 전이 | 상태 전이, `remote_address_observed_change`(관측된 원격 주소 변화, [P2P](p2p.md#주소-바뀜-quic-경로-이동)) |
| `links` | 그 위의 링크·채널 | attach 링크(링크마다 `link_id`([handshake v2](handshake.md#bulk-자격)), holder, 연 시각, 그 링크에 적용된 `link.*` 값 `applied`), bulk·요청 채널 수 | 그 연결이 나르는 채널 하나(attach·bulk·요청 중 하나) | 같음(SSH를 띄운 쪽과 같은 모양) |
| `rtt` | 지연 | 없음(SSH는 재지 않는다) | 없음 | quinn RTT |
| `applied` | 이 연결에 적용된 설정값. 항목마다 `{key, value, source}`. 재연결 시도 번호와 다음 시도까지 남은 시간은 `redial` 필드에 있다 | 적용된 시간 값(`LinkTimeouts`, `redial.*`, `ssh_transport.*`)과 SSH 크레이트의 수·시간 설정값(`embedded.*` 제외), 각 출처(`default`·`configured`, 대상의 ssh 옵션이나 `ssh.overrides`가 이긴 `ConnectTimeout`은 `target`·`override`, 위 "전송 설정값"). 한 터널 위 링크·채널은 시간 값이 서로 다를 수 있어, 항목의 `link.*`는 항목을 처음 `connected`로 만든 채널의 값이고 링크마다의 값은 `links`의 `applied`에 있다 | 적용된 시간 값과 출처 | P2P 연결의 `applied`(출처 `server` 포함)·`attempt`를 그대로. `applied`에는 그 위 링크의 `link.*` 값도 함께 있고, `attempt`는 항목의 `attempt` 필드다 |
| `ssh` | SSH 백엔드의 선택과 해석(`transport` `ssh` feature 빌드에만). `SshEntryInfo{backend, resolved, config_notes, session_id}`([SSH 백엔드 연결 정보](ssh-backends.md#transport-연결-목록)). `session_id`는 그 커넥터의 [SSH 세션 목록](ssh-backends.md#ssh-세션-목록)(`SshTransport::connector().sessions()`)의 같은 세션 번호다 | 백엔드를 고른 직후 채운다. 고르지 못한 시도도 이유(`not_found{searched}`)가 남는다. 원인 `ssh_backend_unavailable`(프로그램 없음, 재시도함)·`ssh_config_refused`(해석 거부, 재시도하지 않음)·`target_mismatch`(포트 발견과 터널의 대상이 다름, 재시도하지 않음)·`local_network_denied`(앱의 지역망 판정이 거절, 재시도하지 않음)·`local_network_blocked`(Android가 지역망 연결을 막음, 재시도하지 않음) | `None` | `None` |

- 앱 수명의 `app_background`, `app_foreground`, `network_changed`, `network_lost`는 재시도할 수 있는 원인이다. 망 변경으로 닫는 SSH 터널은 `network_changed`, P2P 연결은 `p2p_closed`(코드 0, `closed`)로 끝난다.
- 같은 SSH 터널을 양쪽에서 보면 항목은 두 기기에 하나씩(받는 쪽은 채널마다) 생긴다. 토폴로지 엣지는 attach 링크마다 하나이고 양쪽 보고를 `link_id`로 합쳐 하나로 만든다(아래 "토폴로지와의 관계").

### 보관 상한과 재연결 도우미

- [앱 수명](mobile.md#앱-수명) 이벤트를 받으면 망이 있고, 포그라운드이거나 `lifecycle.background_redial = keep`이거나 홈 대상이면서 `lifecycle.home_background = keep`인 경우에만 다시 건다. 멈춘 동안 `next_attempt_in`은 없고 망이 없는 시간은 `give_up_after`에서 뺀다. 조건이 다시 맞거나 망이 바뀌면 즉시 한 번 시도하고 대기 간격을 처음으로 되돌린다.
- `ConnectionTableConfig`가 SSH 터널과 홈 대상 정책을, `RedialerConfig`가 백그라운드 재연결 정책을 정한다. 홈 대상 유지 정책은 연결 목록에서 끝나지 않은 `p2p_udp` 홈 항목이 있는 동안 그 표에 연결한 `P2pTransport`의 endpoint에 등록 유지를 요청한다.

- 이력 상한: 항목마다 `connections.history_limit`(기본 32)개다. 넘치면 오래된 것부터 버리고 버린 수를 센다. 근거: 재연결 몇 번 분량의 상태 전이와 주소 변화를 담는다. P2P의 `history.limit`과 같은 값이다.
- 끝난 항목: `disconnected` 항목은 `connections.keep_closed`(기본 16)개까지 최근 것만 남기고 지운다. 근거: 끊긴 이유를 사용자가 볼 수 있게 하되 목록이 끝없이 자라지 않게 한다. 재연결 사슬(`previous`)이 지워진 항목을 가리키면 조회에 `previous_dropped`로 보인다.
- 이벤트 큐: `connections.event_queue_limit`(기본 256). 넘치면 가장 오래된 것을 버리고 `Lagged{dropped}` 하나를 남긴다. 근거: P2P의 `events.queue_limit`과 같다. 이벤트를 읽지 않는 소비자 때문에 메모리가 늘지 않게 한다.
- 재연결 도우미 `Redialer`: 소비자가 고르는 선택지다. `reconnecting` 항목을 만들고 아래 값으로 backoff를 한다. 거절 사유의 `is_retryable()`이 false면 멈춘다. 끊김의 원인은 `Redialer::redial`에 소비자가 본 원인(항목의 마지막 전이 이벤트의 원인)으로 넘기고, 그 원인이나 항목에 남은 원인의 `Cause::is_retryable()`이 false면 첫 시도 전에 `NotRedialed`로 끝낸다. 그래서 `connections.keep_closed`가 옛 항목을 이미 지웠어도 다시 걸지 않을 끊김은 다시 걸지 않는다. `redial.initial`·`redial.max_delay`·`redial.give_up_after`가 지금 시각에 더할 수 없을 만큼 크면 `Redialer::new`가 거절한다. 시도마다 처음에 항목은 `Redialer`의 값과 옛 항목의 경로·방향·`via`로 돌아가고, 앞 시도의 전송이 실은 것(SSH 행과 `ssh` 필드, P2P 경로와 P2P 필드, 찾거나 확인한 `peer`의 기기 ID·인스턴스 ID)은 지운다. `peer`는 소비자가 준 표시 이름만 남는다. 공유 터널에 합류해 handshake가 성립한 재연결 항목은 그 handshake가 확인한 `peer`를 싣고 `shared_tunnel`로 끝난다. 포기 판정은 다음 대기가 끝날 때와 시도 직전 실제 경과 시간을 함께 본다. n번째 대기는 `min(max_delay, initial × multiplier^(n−1))`에 `1 + u`(u는 `[−jitter, +jitter]`의 균등 난수)를 곱한 뒤 `[0, max_delay]`로 자른 값이다. 소비자가 `Redialer`를 쓰지 않고 직접 다시 걸 때도 새 연결은 `previous`를 줄 수 있다(`Transport::connect_with`에 `ConnectOptions::after(previous)`를 준다. `connect`의 서명은 그대로다). "언제 다시 거는지는 소비자가 정한다"(위 "터널 수명과 재연결")는 규칙은 그대로이고, `Redialer`는 그 결정을 설정값으로 맡길 수 있게 한다.

| 키 | 기본 | 근거 |
|---|---|---|
| `connections.history_limit` | 32 | 위 |
| `connections.keep_closed` | 16 | 위 |
| `connections.event_queue_limit` | 256 | 위 |
| `lifecycle.ssh_on_network_change` | `reconnect` | 범위 `reconnect`·`keep`. SSH 터널은 TCP라 로컬 주소가 바뀌면 이어지지 않는다. keepalive가 끊김을 볼 때까지(`ssh.server_alive_interval × ssh.server_alive_count_max`) 기다리지 않는다 |
| `lifecycle.home_background` | `pause` | 범위 `pause`·`keep`. OS 허가가 앱 몫이라 기본은 다른 대상과 같다 |
| `redial.initial` | 500 ms | `tasty-net-ssh` `Backoff::new()`의 처음 간격과 같다. 지금 tasty 자동 재attach가 그 `Backoff`를 쓴다 |
| `redial.multiplier` | 2 | 같은 `Backoff`의 배수 |
| `redial.max_delay` | 30 s | 같은 `Backoff`의 상한. 상대 기기가 돌아온 뒤 30초 안에 다시 붙는다 |
| `redial.jitter` | 0.2 | 지금 tasty가 backoff 간격에 0.8~1.2배를 곱하는 것과 같은 폭. 같은 때 끊긴 링크들이 같은 때 다시 걸지 않게 |
| `redial.give_up_after` | 300 s | 끊김을 판정한 때부터 다시 거는 시간. 지금 tasty 설정 "재연결 시도 시간"의 기본 300과 같다. 0이면 자동 재연결을 하지 않는다. 지나면 `disconnected{cause: redial_exhausted}` |
| `redial.max_attempts` | 0(횟수 상한 없음, 위 시간으로만 끝냄) | 상한을 주면 그 횟수 뒤 같은 원인으로 끝낸다 |
| `lifecycle.background_redial` | `pause` | 범위 `pause`·`keep`. 실행이 멈출 앱에서 backoff 시도를 쓰지 않고, 복귀 때 바로 시도한다 |

- backoff는 새 항목이 `connected`가 되면 처음 간격으로 돌아간다(`Backoff::reset`과 같다). 다시 거는 대상이 아닌 끊김(사용자가 끊음, 상대가 강제로 끊음, `is_retryable()`이 false)에는 `Redialer`가 움직이지 않는다.
- 조회: 위 값은 `ConnectionTable::settings()`와 `Redialer::settings()`가 `{key, value, source}`로 돌려준다. 바꾸기는 `ConnectionTableConfig`·`RedialerConfig`로 준다. 이 값들은 [크레이트 구성](crates.md#설정값-규칙)의 규칙을 처음부터 따른다. transport의 다른 시간·횟수·상한은 위 "전송 설정값"이다.
- 항목의 `applied`에서 `LinkTimeouts` 값의 키는 `link.*`이고, 출처와 유효 Ping 간격은 위 "전송 설정값"을 따른다.

### 토폴로지와의 관계

- topology의 자기 엣지 보고(`LocalLink`)는 이 목록의 attach 링크에서 만든다. 엣지는 attach 링크 하나에 하나이고 그 링크의 `link_id`를 싣는다. 항목 하나에 attach 링크가 여럿이면 엣지도 여럿이다.
- 엣지의 `transport` 값은 링크마다 그 링크의 holder와 경로 종류로 정한다: SSH는 holder = dialer → `ssh_forward`, holder = acceptor → `ssh_role_reversed`, P2P는 `p2p_udp`. 항목의 `direction`(요약, `mixed`일 수 있다)은 쓰지 않는다. 그래서 한 터널 위에 정방향 링크와 역할 반전 링크가 함께 있어도 링크마다 양 끝의 `transport`가 같다. 받는 쪽의 `ssh_inbound` 항목도 같은 규칙으로 값을 낸다. `ssh_inbound`는 이 목록의 `path`에만 있고 엣지 값으로 쓰지 않는다.
- 링크별 엣지 값은 항목의 `links` 행마다 있는 `LinkInfo.transport`(`EdgeTransport`: `ssh_forward`·`ssh_role_reversed`·`p2p_udp`)다. 같은 행의 `local_side`가 그 링크의 방향(이 기기가 링크를 열었는지 받았는지)이고, 항목의 `local_side`(물리 연결의 방향)와 따로 읽는다.
- `rtt`가 `rtt_ms`가 된다([토폴로지](topology.md#엣지-목록-입력)). 주소·서버 필드는 원격 응답에 싣지 않는다.
