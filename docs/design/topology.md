# 토폴로지

크레이트는 `tasty-net-topology`다. 사용자 결정: 토폴로지는 두 방식이다. (1) 기기마다 둔 정의 파일의 상태 표시(오프라인 기기 포함), (2) 기준 머신에서 depth를 정해 살아 있는 연결을 탐색. 이 레포는 (2)의 형식·알고리즘과 (1)이 쓰는 노드 상태 타입을 맡는다. 정의 파일과 화면은 tasty 몫이다.

## 모델

| 타입 | 필드 |
|---|---|
| `Node` | `device_id`(모르면 빈 값), `display_name`(선택), `status: NodeStatus`, `reason`(선택, 예: `route_broken`. 응답이 온전히 오지 않았으면 `incomplete`), `reported_by`(이 노드 상태를 만든 기기, 선택), `peer_hint`(소비자가 준 표시 이름, 선택), `explored_at`(응답 받은 시각, Unix ms, 표시용. 마감 판정에 쓰지 않는다) |
| `NodeStatus` | `online` · `offline`(정의 파일 방식에서만) · `auth_rejected`(인증 단계에서 연결이 거절됨. 인증을 못 하는 구버전 포함) · `no_capability`(연결은 되지만 상대 `caps`에 `net.topology`가 없음) · `timed_out` · `sharing_off`(공개 꺼짐) |
| `Edge` | `link_id`(attach 링크 식별자, [handshake v2](handshake.md#bulk-자격)), `dialer: DeviceId`, `acceptor: DeviceId`, `holder: dialer \| acceptor`, `transport: TransportKind`, `rtt_ms`(선택), `connected_at`(Unix ms), `workspace`(선택, `WorkspaceRef{id, name}` — 공개 범위에 따라 빠짐) |
| `TransportKind` | `ssh_forward` · `ssh_role_reversed` · `p2p_udp` |

- 엣지는 연결 방향(dialer → acceptor)과 holder를 따로 담는다. 역할 반전과 P2P에서 둘이 다르기 때문이다([전송 추상화](transport.md) "역할").
- 엣지는 attach 링크 하나에 하나다. 합치기 키는 `link_id` 하나다. 같은 두 기기 사이 attach가 여럿이면(같은 workspace의 다른 surface에 병렬로 붙은 경우 포함) `link_id`가 달라 엣지도 여럿이다. 같은 링크를 양 끝이 보고하면 `link_id`가 같아 하나로 합친다.
- 합칠 때 두 보고의 `dialer`·`acceptor`·`holder`·`transport`는 handshake가 양 끝에 같은 값을 정해 주므로 같다. 같은 `link_id`인데 이 네 필드가 다른 보고는 그 링크의 보고가 아니므로 합치지 않고 버린다. 그래서 먼저 온 보고가 남는다(요청자 자기 링크의 `link_id`는 아래 "공개 범위"의 로컬 사본 규칙이 먼저다). 그 밖의 필드: `workspace`는 두 보고 중 하나라도 실었으면 그 값을 쓴다. 두 보고가 같은 필드(`id`·`name`)에 다른 값을 실었으면 필드마다 workspace를 가진 쪽(holder) 기기가 보낸 보고의 값을 쓰고, 그것으로 가를 수 없으면(둘 다 holder의 보고이거나 둘 다 아님) 문자열로 작은 값을 쓴다. 그래서 도착 순서와 상관없이 같은 값이 남는다. 각 보고는 이미 보고한 기기의 공개 범위를 거쳤으므로 합쳐서 새로 드러나는 것은 없다. `rtt_ms`는 있는 값 중 작은 쪽, `connected_at`은 이른 쪽이다.
- `TransportKind`는 링크의 경로와 attach 방향을 함께 나타낸다. 값은 링크마다 그 링크의 holder와 경로 종류에서 나온다([전송 추상화](transport.md#토폴로지와의-관계)). 연결 목록 항목의 `direction` 요약은 쓰지 않는다. `p2p_udp`는 펀칭된 직접 UDP 경로의 QUIC 연결이다. 중계 경로가 없으므로 iroh 설계의 `p2p_direct`·`p2p_relay` 구분은 없앤다.
- SSH 포워딩으로 들어온 루프백 연결을 받은 쪽은 연결 목록에 `path = ssh_inbound` 항목을 둔다. 그래도 엣지 값으로는 handshake가 확인한 holder로 `ssh_forward`(holder = dialer)나 `ssh_role_reversed`(holder = acceptor)를 낸다. 그래서 SSH를 띄운 쪽과 받은 쪽의 보고가 같은 엣지 하나로 합쳐진다. `ssh_inbound`는 엣지 값이 아니다.
- P2P 엣지의 `rtt_ms`는 P2P 연결의 RTT(`P2pConnection::rtt`)에서 온다. SSH 엣지는 `rtt_ms`가 없다.
- 옛 값(`p2p_direct`·`p2p_relay`)은 와이어에서 읽지 않는다(마이그레이션 미지원). 와이어 모양이 바뀌어도 capability 이름은 그대로다(아래 "질의와 결과 메시지", [버전·호환](versioning.md#와이어-버전과-크레이트-버전)).
- SSH 엣지의 `transport`는 링크의 holder에서 온다. transport `peer()`의 전송 종류가 `Ssh`·`Tcp`이고 holder가 dialer면 `ssh_forward`, acceptor면 `ssh_role_reversed`다(위 "역할" 표). 메모리 전송 링크는 시험용이라 엣지가 아니다. 대응표는 `tasty_net_topology::TransportKind` 문서 주석에 있다.
- 기기가 자기 자신에 대해 답한 노드는 `reported_by`가 없다. 다른 기기에 대해 보고한 노드(실패 관측, `no_capability`, 경로 중단의 `origin`)에는 보고한 기기가 들어 있다.

## 엣지 목록 입력

엣지의 데이터 원천은 transport의 연결 목록이다([전송 추상화](transport.md#연결-목록)). 연결 목록의 `connected` 항목과 그 위 attach 링크가 `LocalLink`의 `link_id`·`peer`·`local_side`·`holder`·`transport`(링크의 holder와 경로 종류로 정한 값)·`rtt`·`connected_at`을 준다. workspace처럼 도메인 값과 점유 정보를 붙이는 일은 tasty가 한다(점유 레지스트리). topology는 transport에 의존하지 않으므로 변환은 소비자나 transport 쪽 도우미가 한다. 이 레포는 입력 형식 `LocalLink{link_id, peer, local_side, holder, transport, rtt, connected_at, workspace, kind}`와 집계 함수를 준다.

- `local_side`(`dialer` · `acceptor`)는 이 기기가 그 링크를 열었는지 받았는지다. 집계는 이 값으로 엣지의 `dialer`·`acceptor`를 채운다.
- `kind`가 `attach`인 인증된 링크만 엣지가 된다. bulk·요청 채널, debug echo 연결은 넣지 않는다.
- surface 단위 attach도 엣지다(`workspace`에는 그 surface가 속한 workspace).
- 재연결로 링크가 바뀌면 소비자가 이전 링크를 입력에서 뺀다. 집계는 입력 스냅샷만 본다.

연결 실패 관측은 엣지와 별개 입력이다: `ConnectFailure{peer_hint, device_id, kind, observed_at}`. 거절된 접속은 인증된 링크가 아니라 `LocalLink`에 들어가지 않기 때문이다.

- 만드는 쪽은 그 상대에게 연결을 시도한 기기의 소비자다. tasty는 dialer로서 받은 실패(handshake 거절 사유, `PeerTooOld`, 시간 초과)를 원격 프로필마다 마지막 하나만 넣는다.
- `kind`는 `auth_rejected`(`PeerTooOld`, `legacy_protocol`, 토큰·서명·TOFU 거절처럼 인증 단계의 거절), `timed_out`(연결·handshake 시간 초과)이다. 받는 쪽에서 거절한 접속은 상대 이름을 알 수 없으므로 넣지 않는다.
- `device_id`는 아는 경우만 싣는다(TOFU 기록의 기대값). `peer_hint`는 소비자가 정한 표시 이름(tasty는 프로필 이름)이다.
- 같은 상대에 대해 엣지와 실패가 둘 다 있으면 엣지(살아 있는 연결)가 이긴다.
- `local_view(me, links, failures, now)`·`remote_answer(me, links, failures, sharing, now)`는 엣지와 실패를 함께 받는다(`me`는 자기 기기 ID와 표시 이름, `now`는 노드에 찍는 Unix ms). 실패는 `reported_by` = 자기 기기로 노드가 된다.

## 질의와 결과 메시지

질의는 인증된 attach 링크의 순서 채널로만 오간다. tasty Control 밖 raw JSON `event` 태그 확장(`tasty:docs/dev-guide/attach-behavior.md` "커스텀 이벤트 확장") 자리에 싣는다.

| 메시지 | `event` 값 | 필드 |
|---|---|---|
| 질의 | `net.topology.query` | `request_id`, `requester`(질의를 처음 보낸 기기), `origin`(기준 머신), `route`(요청한 기기에서 기준 머신까지 거칠 기기 ID 목록, 요청자가 기준 머신이면 빈 목록. 길이 상한 `max_route_hops`, 아래 "전달 hop 상한"), `path`(기준 머신부터 이 질의가 지나온 기기 ID 목록), `depth`(남은 depth), `remaining_ms`(보낼 때의 남은 시간, 받는 쪽이 자기 `max_query_time`으로 자른다), `branch`(이 전달 한 건의 식별자. 전달하는 기기가 전달마다 새로 만드는 128비트 난수의 hex. 요청자가 처음 보내는 질의에도 붙인다) |
| 결과 | `net.topology.result` | `request_id`, `branch`(이 응답을 부른 질의의 `branch`), `from`(이 조각을 만든 기기), `return_path`(결과를 되돌려 보낼 기기 ID 목록), `part`, `last`(bool, 이 `branch`에 대한 `from`의 자기 조각이 끝남), `nodes`, `edges` |
| 억제 | `net.topology.suppressed` | `request_id`, `branch`, `from`, `return_path`. 같은 질의를 이미 같거나 큰 남은 depth로 답했다는 뜻 |
| 분기 완료 | `net.topology.done` | `request_id`, `branch`, `from`, `return_path`, `timed_out`(`from`이 이 `branch`에서 기다리다 포기한 이웃 기기 ID 목록), `final`(bool. 이 `done`으로 질의 전체가 끝남. 기준 머신, 또는 `route` 전달을 중간에서 멈춘 hop만 `true`로 보낸다), `more`(bool, 없으면 `false`. `true`면 같은 `branch`·`from`의 `done`이 `timed_out` 나머지를 싣고 더 온다. `more`가 없는 마지막 것만 분기를 끝낸다), `part`(정수, 없으면 0. 같은 `branch`·`from`의 `done` 중 몇 번째인지, 0부터), `incomplete`(선택, 기기 ID 목록. `from`이 이 `branch`에서 응답을 온전히 중계하지 못한 기기. `timed_out`과 함께 `more`로 나눈다) |

- 상대가 `caps`에 `net.topology`를 알리지 않았으면 질의를 보내지 않고 그 노드를 `no_capability`로 둔다. 첫 태그 전에 바뀐 엣지 모양(`link_id` 필수, `transport` 세 값)은 같은 이름으로 낸다(예외, [버전·호환](versioning.md#와이어-버전과-크레이트-버전)). 그래서 이 이름은 이 레포의 같은 판끼리만 맞는다고 본다. tasty는 모르는 event를 조용히 버리므로(`tasty:crates/tasty-ipc/src/stream_hub.rs` `collect_other_control`) 보내 봐야 답이 오지 않는다.
- 결과 프레임 하나의 JSON은 `MAX_FRAME_LEN / 2` 이하다(tasty 원격 읽기 결과 규칙, `tasty:docs/dev-guide/attach-behavior.md` "mirror 터미널 읽기"). 넘으면 `part`로 나누고 마지막 조각에 `last: true`. 조각은 `(branch, from, part)`로 구별한다. 그래서 여러 기기가 같은 `request_id`로 보내도, 한 기기가 더 큰 남은 depth로 다시 방문돼 두 번 답해도 섞이지 않는다. 전달한 기기는 자기가 보낸 `branch`마다 `done`·`suppressed`를 기다리므로 같은 이웃에게 보낸 두 전달을 구별한다. `branch`는 전달 추적용이고, 노드 상태와 엣지의 합치기는 계속 요청자가 노드·엣지 기준으로 한다.
- 모든 메시지가 `MAX_FRAME_LEN / 2` 이하다. 받는 쪽은 그보다 긴 JSON을 읽기 전에 거절한다(`MessageError::TooLarge`). `done`의 `timed_out`이 한 메시지에 들어가지 않으면 `more`로 나눈다(`split_done`). 헤더(`return_path` 등)만으로 넘는 결과·`done`은 보내지 않는다. 한 응답(`(branch, from)`)의 결과 조각 수와 `done` 수는 각각 `max_parts`(기본 1024, 아래 "설정값") 이하다. `part`가 읽는 쪽 `max_parts` 이상인 결과·`done`은 형식 오류(`MessageError::Malformed`)로 버리고, 그보다 많은 조각이 필요한 응답은 보내지 않는다(`TooLarge`). 받은 조각 수는 32비트 대상에서도 넘치지 않게 센다.
- 항목 하나(노드나 엣지)가 혼자서도 한 메시지에 들어가지 않으면 그 항목을 빼고 보내되, 자기 노드를 `timed_out` + 사유 `incomplete`로 바꿔 싣는다. 요청자는 그런 노드가 있으면 `final` `done`을 받아도 탐색 상태를 `Finished`가 아니라 `Incomplete`로 둔다.
- 조각 송신이나 중계가 실패하면 그 기기는 그 응답의 뒤 조각과 `done`을 보내지 않는다(그 분기는 실패로 끝나고, 보낸 쪽은 그 분기의 이웃 응답도 기다리지 않는다). 요청자는 `(branch, from)`마다 받은 `part`와 `last`를 세어, 그 `done`이 왔거나 탐색이 끝났을 때 빠진 조각이 있으면 그 기기를 `timed_out` + `incomplete`로 바꾸고 탐색 상태를 `Incomplete`로 둔다. 조각을 하나도 받지 못한 `(branch, from)`의 `done`이 와도 같다. `done`도 `(branch, from)`마다 `part`를 세어(`more`가 없는 것이 마지막), 마지막 `done`이 왔거나 탐색이 끝났을 때 빠진 것이 있으면 같게 표시한다. 결과는 왔는데 그 `(branch, from)`의 `done`이 하나도 오지 않은 채 탐색이 끝나도(`final` 또는 요청자 마감) 같다. 기준 머신의 `done`이 빠지거나 `route` hop에서 중계되지 못한 경우가 여기에 든다(그것을 대신 알릴 부모가 없다). 요청자 마감으로 끝날 때 빠진 조각을 찾았거나 `incomplete` 노드가 이미 있으면 탐색 상태는 `TimedOut`이 아니라 `Incomplete`다.
- 첫 조각 송신이 실패한 응답자는 이웃에게 질의를 하나도 보내지 않았을 때만 그 질의의 응답 기록을 되돌린다. 같은 질의가 다시 오면 억제하지 않고 다시 답한다. 이웃에게 보낸 뒤에는 되돌리지 않는다. 다시 답하면 그 이웃이 억제로 답해, 이 기기가 버린 이웃 응답이 결과에서 말없이 빠지기 때문이다. 중계가 실패한 기기는 그 링크의 이웃을 기다리는 자기 분기마다 응답 주인 `from`을 `done`의 `incomplete`에 싣는다. 그 응답이 그 이웃이 이 분기에 보낸 자기 응답이면 그 이웃을 더 기다리지 않는다(사유 없는 `timed_out`이 되지 않는다). 요청자는 `incomplete`의 기기를 직접 응답이 왔어도 `timed_out` + `incomplete`로 두고, `reported_by`를 그 `done`을 보낸 기기로 바꾼다(그 응답의 일부가 빠졌다). 요청자는 incomplete로 알게 된 기기(부모 `done`의 `incomplete`, 조각 없이 `done`만 온 `(branch, from)`, 빠진 조각을 찾은 기기)를 노드 상태와 따로 모은다. 그리고 직접 조각을 합친 뒤와 `final`·마감 판정 때 다시 적용한다. 다시 적용할 때도 노드의 `reported_by`와 `explored_at`은 처음 그 보고를 받은(또는 누락을 찾은) 때의 보고자와 시각이다. 같은 기기를 부모가 다시 보고하면(같은 부모든 다른 부모든) 그 보고의 보고자와 시각으로 바뀐다. 그래서 보고와 직접 응답의 도착 순서와 상관없이 같은 결과다.

## 탐색 규칙

- 기준 머신까지의 경로(`route`)는 요청한 기기가 정한다. 요청자가 이미 아는 연결(자기 이웃 또는 앞선 탐색 결과)에서 고른 경로다. 각 hop은 `route`의 다음 기기와 인증된 attach 링크가 있을 때만 전달한다. 전달하지 못하면 기다리지 않고 바로 요청자에게 `origin` 노드 상태 `timed_out`과 사유를 담은 결과를 돌려주고, 이어서 `done`(`final: true`)을 보낸다. 사유는 `route_broken`(다음 hop과 링크가 없음), `route_no_capability`(다음 hop과 링크는 있지만 그 상대 `caps`에 `net.topology`가 없음), `route_sharing_off`(이 hop의 공개가 꺼져 있음, 아래 "공개 범위"), `route_invalid`(아래 "전달 hop 상한") 중 하나다. 이때 결과의 `return_path`는 `route`에서 자기 앞의 hop들을 거꾸로 놓고 끝에 `requester`를 붙인 목록이다. `timed_out`은 "응답을 받지 못했다"는 상태이고, 사유가 그 이유를 가른다. 탐색 이웃의 첫 조각이 오지 않았으면 `incomplete`다. 질의를 보냈는데 시간 제한까지 첫 조각이 오지 않은 경우와, 이웃에게 질의를 보내지 못한 경우(`Outbox::send`가 `NoLink`·`Failed`)가 둘 다 `done`의 `timed_out` 목록을 거쳐 여기에 든다(아래 "이웃마다 응답 시간 제한"). `route` hop이 전달하지 못했으면 위 네 사유 중 하나다. 사유 없는 `timed_out`은 두 가지뿐이다. 하나는 기준 머신이다: 요청자 마감까지 아무 답도 없었거나, 남은 시간이 0이라 `route` hop이 전달하지 않았다. 다른 하나는 연결 실패 관측의 연결·handshake 시간 초과다(위 "엣지 목록 입력"의 `timed_out`, 실패 노드). 전달 hop은 depth에 세지 않는다. 남은 시간이 0이면 남은 hop은 전달하지 않는다.
- 전달 hop 상한: `route` 길이는 `max_route_hops`(기본 16, 아래 "설정값") 이하이고, 같은 기기 ID가 두 번 나오지 않고, 요청자와 `origin`을 담지 않아야 한다. 요청자가 기준 머신이면 `route`는 비어 있어야 한다. 요청자는 질의를 만들 때 검사해 어기면 보내지 않고 로컬 오류 `TopologyError::InvalidRoute`를 돌려준다. 각 `route` hop도 받을 때 질의의 `requester`·`origin`으로 같은 검사를 하고, 어기면 전달하지 않고 사유 `route_invalid`로 위처럼 끝낸다. 그보다 먼저 각 hop은 질의를 받은 링크의 상대가 바로 앞 기기인지(첫 hop은 `requester`, 그다음은 `route`의 앞 hop), 그리고 자기가 `route`에 있는지 본다. 어긋나면 돌아갈 경로를 믿을 수 없으므로 답하지 않고 버린다(debug 기록, 송신 0). `route_invalid` 답은 링크 상대를 확인한 질의의 구조 위반에만 보낸다. 시험은 `tasty-net-topology`의 `route_over_hop_limit_is_rejected`, `route_with_repeated_device_is_rejected`다.
- 마감은 각 기기의 단조 시계로 판정한다. 질의를 받은 기기는 받은 때의 단조 시각 + `min(remaining_ms, max_query_time)`을 자기 마감으로 두고, 전달할 때 그때의 남은 시간을 `remaining_ms`에 넣는다. 전달할 때는 자기 남은 시간에서 여유분(`hop_reserve`)을 빼고 넣어, 다음 기기가 자기보다 먼저 끝나 `done`이 제때 돌아오게 한다. `max_query_time`의 기본은 30 s다. 요청자는 자기 단조 시계로 전체 상한을 지킨다. 기기 사이의 벽시계 차이는 판정에 들어가지 않는다.
- 결과는 질의가 온 길을 거꾸로 돌아간다. 기준 머신부터의 결과는 `path`를 거꾸로, 그다음 `route`를 거꾸로, 마지막에 `requester`로 간다. 중간 기기는 결과를 합치지 않고 그대로 넘긴다. 합치기(같은 노드의 중복 제거, 상태 고르기)는 요청자 한 곳에서만 한다.
- 기준 머신부터는 hop마다 depth를 1 줄인다. depth 0인 노드는 자기 엣지만 답하고 더 전달하지 않는다.
- 들어오는 링크와 나가는 링크를 모두 따라간다.
- 순환 차단은 경로별이다. 질의를 받은 기기는 `path`에 이미 있는 기기에는 다시 보내지 않는다. 그래서 A↔B 순환이 끝난다. 질의 전체가 공유하는 방문 집합은 두지 않는다(그러면 아래 "더 짧은 경로로 같은 노드에 다시 닿아 남은 depth가 더 크면" 항목의 이어 탐색을 막는다).
- 중복 응답 억제는 기기별 기록으로 한다. 각 기기는 `request_id`마다 지금까지 답한 가장 큰 남은 depth를 잠시(자기 마감까지) 기억한다. 같은 `request_id`가 더 작거나 같은 남은 depth로 다시 오면 노드·엣지를 다시 싣지 않고 `net.topology.suppressed`만 보낸다. 전달한 쪽은 이것을 정상 응답으로 보고 그 이웃을 `timed_out`으로 두지 않는다. 더 큰 남은 depth로 오면 다시 답하고 그 depth로 전달한다.
- 더 짧은 경로로 같은 노드에 다시 닿아 남은 depth가 더 크면, 위 기록 규칙에 따라 그 남은 depth로 그 노드부터 이어 탐색한다(다이아몬드에서 긴 경로가 먼저 닿은 경우).
- 이웃마다 응답 시간 제한을 둔다(`hop_timeout`, 전달한 뒤 그 이웃의 첫 결과 조각이나 `suppressed`가 올 때까지). 넘으면 그 노드를 `timed_out`으로 두고 탐색은 계속한다. 질의 송신이 `NoLink`·`Failed`로 실패한 이웃도 기다리지 않고 같게 둔다(`no_capability`는 아래 "원격 ID를 확인할 수 없는 상태의 노드"처럼 따로다). 요청자는 `done`의 `timed_out` 목록에 있는 기기를 사유 `incomplete`로 둔다. 그래서 그런 노드가 있으면 탐색은 `Finished`가 아니라 `Incomplete`로 끝난다(위 "탐색 규칙"의 상태 규칙). 다른 경로로 온 그 기기의 직접 응답은 이 보고보다 우선한다. 같은 `timed_out`인 사유 없는 관측(예: 연결 시간 초과 관측)보다는 이 보고가 우선한다. 첫 조각이 온 이웃은 자기 마감까지 마지막 `done`을 기다리고, 마감이 지나면 `timed_out`이 아니라 `incomplete` 목록에 넣는다(직접 응답은 왔지만 `done`이 오지 않았다. 마지막 `done`의 송신이 실패한 경우다).
- `route` hop은 질의를 전달하고 돌아오는 결과를 그대로 넘길 뿐 자기 `done`을 보내지 않는다. 기준 머신의 `done`(`final: true`)이 요청자에게 간다. 남은 시간에서 여유분을 빼면 0인 `route` hop은 전달하지 않고 사유 없는 `origin` `timed_out`과 `done`(`final: true`)으로 끝낸다.
- 분기 완료: 각 기기는 자기 조각을 다 보내고, 전달한 모든 이웃에게서 `done` 또는 `suppressed`를 받았거나 그 이웃을 시간 제한으로 포기했을 때 `net.topology.done`을 보낸다. 질의를 보내지 못했거나 첫 조각을 받지 못하고 포기한 이웃은 `timed_out` 목록에, 첫 조각은 받았지만 마지막 `done`을 받지 못한 이웃은 `incomplete` 목록에 싣는다. 전체 완료는 요청자가 `final: true`인 `done`(기준 머신의 분기 완료, 또는 `route`를 중간에서 멈춘 hop의 종료)을 받았을 때, 또는 요청자 자신의 마감이 지났을 때다.
- 같은 노드에 대한 합치기(요청자): 그 노드가 직접 만든(`from` = 그 노드) 조각이 하나라도 있으면 그 조각의 자기 노드 상태(`online` 또는 `sharing_off`)를 쓴다. 직접 응답은 다른 경로의 실패 관측보다 우선한다(예외: 위 "탐색 규칙"에서 incomplete로 알려진 기기는 직접 응답이 와도 `timed_out` + `incomplete`다). 다른 경로의 전달자가 그 노드를 `timed_out`으로 보고했어도 상태를 바꾸지 않는다. 그 경로로는 응답을 못 받았다는 뜻일 뿐이다. 어느 경로로도 직접 조각이 없을 때만 보고된 상태(`timed_out`·`auth_rejected`·`no_capability`)를 쓴다.
- 원격 ID를 확인할 수 없는 상태의 노드: `auth_rejected`·`timed_out`·`no_capability` 노드는 그 상대와 연결을 시도한 이웃이 만든다(`auth_rejected`와 사유 없는 `timed_out`은 위 "엣지 목록 입력"의 연결 실패 관측에서 나온다. 탐색 이웃으로서 답하지 않은 `timed_out`은 이것과 달리 `done`의 `timed_out` 목록에서 나오고 사유 `incomplete`다). 노드 식별자는 그 이웃이 아는 상대 기기 ID(링크의 `peer()`, 또는 TOFU 기록에 있는 기대값)다. 기기 ID를 모르면(인증 전에 거절돼 ID를 받지 못함) `device_id`가 비고 `reported_by`와 `peer_hint`로 구분한다. 요청자는 `device_id`가 있으면 그것으로, 없으면 `(reported_by, peer_hint)`로 합친다. `offline`은 정의 파일 방식에서 tasty만 만든다.
- 결과는 도착하는 대로 점진적으로 낸다. 노드에는 응답 시각을 붙인다.
- 탐색은 "이웃에게 질의를 보내는 함수"를 주입받는 상태 기계다. 그래서 전송 없이 가짜 이웃으로 시험한다. 크레이트에서는 기기마다 `Agent` 하나이고, 주입하는 함수는 `Outbox::send`다. `send`는 링크가 없으면 `SendError::NoLink`, 상대 `caps`에 `net.topology`가 없으면 보내지 않고 `SendError::NoCapability`를 돌려준다. 소비자는 받은 토폴로지 메시지를 `Agent::on_message`에 넘기고 `Agent::next_deadline` 때 `Agent::poll`을 부른다. 시험은 `crates/tasty-net-topology/tests/explore.rs`다.
- 링크로 나가는 조각은 누가 질의했든 언제나 `remote_answer`로 만든다(공개 꺼짐 말단 처리와 workspace 공개 범위를 적용). 요청자가 탐색 중 이웃으로서 질의를 받으면(기준 머신이 다른 기기일 때) 그 조각도 돌아오는 길의 다른 기기를 거치기 때문이다. 요청자 자기 화면에는 자기 `local_view`를 탐색 결과에 바로 합치고, 링크로 돌아온 자기 조각은 합치지 않는다(부모의 대기 추적을 위해 조각은 그대로 보낸다). 요청자가 기준 머신이면 자기 조각은 링크로 나가지 않으므로 공개 꺼짐이어도 자기 탐색을 이웃에게 전달한다.
- 링크 대조: 기준 머신은 링크 상대가 `route`의 마지막 hop(없으면 `requester`)인지, 기준 머신을 지난 기기는 링크 상대가 `path`의 마지막 기기이고 `path`가 `origin`에서 시작하고 같은 기기가 두 번 없고 자기를 담지 않는지 본다. 어긋난 질의는 답하지 않고 버린다. 응답(결과·억제·완료)은 링크 상대가 그 `request_id`에서 기다리는 상대(전달한 이웃, `route` hop이 전달한 다음 hop, 자기 탐색의 첫 hop)일 때만 중계·합치기·완료 처리를 하고, 아니면 버린다. 자기가 전달한 분기의 `branch`를 단 응답은 중계·합치기 전에 그 분기의 이웃이 그 이웃의 링크로 같은 `request_id`에 보낸 것인지 본다. 요청자는 `origin`이나 `route` hop이 보낸 `final`만, 그것도 끝이 올 수 있는 링크(자기 탐색의 첫 hop, 자기가 기준 머신이면 자기 자신)로 온 것만 탐색 끝으로 본다. 첫 hop(자기가 기준 머신이면 자기 자신)이 만든 `final`은 요청자가 보낸 질의의 `branch`를 달고 있어야 한다. 요청자는 그 `branch`를 탐색마다 보관한다. `route` hop도 전달한 다음 hop의 링크로 온 `final`을, 그것을 만든 기기가 자기 뒤의 `route` hop이나 `origin`일 때만 중계한다. 다음 hop 자신이 만든 것이면 자기가 전달한 질의의 `branch`일 때만이다. 맞지 않는 `final`은 버리고, 전달 기록은 맞는 `final`을 중계한 뒤에만 지운다.
- 늦은 응답: 받은 메시지를 처리하기 전에 지난 마감을 먼저 적용한다(`Agent::on_message`가 `poll`을 먼저 부른다). 그래서 요청자 전체 마감, 분기 마감, 이웃 첫 응답 마감이 지난 뒤 온 응답은 합치거나 중계하지 않는다. `poll`은 요청자 전체 마감을 자기 분기 완료보다 먼저 처리한다.
- 알려진 한계: 받는 쪽 상한이 없다. 링크는 인증된 자기 기기 사이뿐이라는 전제로, 받는 `depth`, 한 기기가 동시에 기억하는 질의 수(`request_id`별 응답 기록·대기 분기), 요청자 탐색 하나가 모으는 노드·엣지 수에 상한을 두지 않는다. 메시지 하나의 크기(`MAX_MESSAGE_JSON`), 한 응답의 조각 수(`max_parts`), 시간(`max_query_time`)만 막는다. 상한 값은 tasty 배선과 실제 망 크기를 보고 정한다.
- 알려진 한계: 늦은 응답 거르기가 링크 단위다. 같은 `request_id`로 같은 이웃을 기다리는 대기(`Wait`)가 둘이면, 한 대기가 시간 제한으로 포기한 분기의 응답도 다른 대기가 그 링크를 기다리는 동안은 링크 대조를 통과해 요청자 결과에 합쳐질 수 있다.
- 알려진 한계: `Agent::on_message`가 메시지마다 `poll` 전체(모든 대기·이웃의 마감 확인)를 돈다. 이웃이 N개인 분기 하나에서 응답 N개를 받으면 O(N²)이다.
- 알려진 한계: `route` hop이 탐색 중 다시 방문돼 `route`의 다음 기기가 그 hop의 탐색 자식이기도 하면 두 기록이 함께 있다. 그 자식 분기에 `final`이 잘못 붙은 `done`이 오면 `route` 대조를 거치지 않고 `route` 전달 기록이 지워질 수 있다. 그러면 진짜 `route` 완료가 와도 기다리는 링크가 아니어서 버려진다. 자식 분기의 `done`에 `final`을 붙이는 기기는 없으므로 정상 구현끼리는 생기지 않는다.
- 알려진 한계: 원격 기준 머신 탐색에서 요청자 자기 엣지의 로컬 사본은 탐색을 시작할 때의 `local_view`이고, 같은 `link_id`의 원격 보고에만 적용된다. 요청자를 다시 방문하지 않는 탐색에서는(자기 `local_view`가 합쳐지기 전에도) 탐색 중 같은 링크의 `rtt_ms`가 바뀌어도 결과는 시작 때 값이다. 요청자가 다시 방문되면 그때의 `local_view`가 들어간다. 재연결은 새 링크라 `link_id`가 새로 생긴다. 요청자를 다시 방문하지 않는 탐색에서 그 새 링크는 시작 때 사본에 없으므로 원격 보고의 값으로 표시되고, 끊긴 옛 링크의 시작 때 사본도 원격 보고가 와 있으면 함께 남을 수 있다. 다시 탐색하면 풀린다.
- 알려진 한계: 결과는 있고 `done`이 없는 응답을 요청자 마감에서도 누락으로 보므로, 마감으로 끝난 탐색은 대부분 `TimedOut`이 아니라 `Incomplete`다. 마감 때 `done`을 기다리던 부모(자기 응답은 온전함)도 `incomplete`가 되기 때문이다. `TimedOut`은 전체 마감 때 불완전으로 판정된 응답이 하나도 없을 때만 남는다. 결과를 받았어도 그럴 수 있다. 예를 들어 `hop_reserve`가 0이고 응답하지 않는 이웃의 첫 응답 마감이 요청자 전체 마감과 같으면, `poll`은 전체 마감을 먼저 처리한다. 그 시점에 받은 응답이 모두 온전하고 미응답 보고는 아직 없으므로 받은 결과를 둔 채 `TimedOut`으로 끝난다. tasty 화면 문구를 정할 때 알아 둘 점이다.
- 알려진 한계: 같은 부모가 같은 기기를 다시 보고하면(예: 한 부모의 두 분기가 둘 다 그 기기의 응답을 중계하지 못함) 그 노드의 `explored_at`이 뒤 보고의 시각으로 바뀐다. 보고자는 같고 도착 순서와 상관없는 결과라는 점도 그대로다.

## 설정값

[크레이트 구성](crates.md#설정값-규칙)의 규칙을 따른다. 기본값의 원천은 코드의 기본값 표 하나다(`tasty_net_topology::settings::DEFAULTS`). 시험이 이 표를 읽어 코드와 값·범위까지 대조한다([CI와 시험 환경](testing.md#설정값-시험)).

- 바꾸기: `TopologySettings::set(키, 값)`. 모르는 키, 다른 종류의 값, 범위 밖의 값은 `SettingsError`로 거절하고 아무것도 바꾸지 않는다. `Agent::new(me, settings)`가 설정을 받는다.
- 조회: `Agent::settings()`가 그 기기가 쓰는 값이고, `entries()`가 항목마다 `{key, value, source}`(출처 `default`·`configured`)를 돌려준다.
- 질의를 만드는 쪽과 받는 쪽이 같은 값을 쓴다. `Agent`는 자기가 보내는 질의·응답을 만들 때와 받은 질의를 검사할 때 같은 설정을 쓴다. 메시지 함수(`Message::from_json`, `split_result`, `split_done`, `validate_route`)도 설정을 인자로 받는다. 소비자는 받은 메시지를 그 기기 `Agent`의 설정(`Agent::settings()`)으로 읽는다.
- 메시지 하나의 크기 상한 `MAX_MESSAGE_JSON`(`MAX_FRAME_LEN / 2`)은 프레임 와이어 형식에서 나온 값이라 설정이 아니다.

| 키 | 기본 | 범위 | 근거 | 다른 값을 준 기기와 |
|---|---|---|---|---|
| `hop_timeout` | 5 s | 0 ms 이상 | 이웃의 첫 결과 조각은 링크 왕복 한 번과 그 이웃의 답 만들기면 온다. 긴 값은 분기 마감에서 잘리므로 위 끝을 두지 않는다 | 자기 기다림만 바뀐다. 다른 기기는 이 값을 모른다 |
| `hop_reserve` | 250 ms | 0 ms 이상 | 다음 기기의 `done`이 마감 전에 돌아올 시간. 남은 시간에서 포화 뺄셈으로 빼므로 위 끝을 두지 않는다 | 자기가 보내는 `remaining_ms`만 줄어든다 |
| `max_query_time` | 30 s | 1 ms ~ 1 h | 사람이 화면에서 기다리는 탐색 한 번. 위 끝은 단조 시각에 더해도 넘치지 않게 둔 값이다 | 받는 기기는 `remaining_ms`를 자기 값으로 자른다. 요청자보다 작으면 그 기기 아래 분기가 먼저 끝나고, 크면 요청자 쪽 남은 시간이 정한다 |
| `max_route_hops` | 16 | 0 ~ 1024 | 사람이 고르는 경유 기기 수의 넉넉한 위. 위 끝은 기기 ID 1024개(약 67 KiB)가 반 프레임 안에 드는 값이다 | 자기 값보다 긴 `route`를 받은 `route` hop은 사유 `route_invalid`로 끝낸다. 기준 머신과 그 뒤 기기는 그런 질의를 답 없이 버린다(위 "탐색 규칙"). 보낸 쪽에서는 답이 오지 않은 이웃이 되어 위 "탐색 규칙"의 시간 제한으로 끝난다 |
| `max_parts` | 1024 | 1 ~ 65536 | 반 프레임(512 KiB) 1024개면 응답 하나가 512 MiB까지 간다. 위 끝은 받은 조각 번호를 세는 표가 커지지 않게 둔 값이다 | 읽는 기기의 값 이상인 조각 번호는 형식 오류로 버려진다. 그래서 그 응답은 조각이나 `done`이 빠진 응답으로 보여 `incomplete`가 된다. 보내는 기기는 자기 값보다 많은 조각이 필요한 응답을 보내지 않는다 |

## 공개 범위

사용자 결정: 공개 범위는 기기 단위 설정 하나다. 설정이 없으면 제공한다. 끄면 질의에 자기 자신만 답하는 말단 노드가 된다.

- 원격 질의 응답: 공개 꺼짐이면 자기 노드 하나(`sharing_off`)만 답하고 전달하지 않는다. `route`의 중간 hop이어도 같다. 공개 꺼짐이 중계보다 우선하므로, 자기 노드를 답한 뒤 사유 `route_sharing_off`로 위 "탐색 규칙"처럼 끝낸다(`done`, `final: true`). 공개 켜짐이어도 `workspace` 메타데이터는 소비자가 정한 범위(이름·ID 중 무엇을 내보내는가)만 싣는다.
- 로컬 조회(자기 화면): 공개 설정과 관계없이 자기 엣지를 모두 보여 준다. 요청자의 탐색 결과에서 자기 엣지는 `local_view` 사본이 이긴다. 자기 `local_view`를 합칠 때 먼저 와 있던 원격 사본(다른 기기가 보낸, 자기에 닿는 엣지)을 지우고, 그 뒤에 오는 원격 사본은 합치지 않는다. 도착 순서와 상관없이 같은 결과다. 원격 기준 머신 탐색이 요청자를 다시 방문하지 않아도 같다. 요청자는 원격 탐색을 시작할 때의 자기 `local_view` 엣지를 보관해 두고, 같은 `link_id`의 원격 사본이 오면 그 로컬 사본으로 합친다. 원격 보고가 다른 양 끝(자기에 닿지 않는 엣지 포함)을 적었어도 `link_id`가 자기 링크의 것이면 그 로컬 사본만 남는다. 자기 `local_view`를 합칠 때는 자기에 닿는 엣지와 함께 시작 때 보관한 엣지·`local_view` 엣지의 `link_id`를 가진 엣지를 지우고, 그 뒤에는 그런 원격 보고를 합치지 않는다. 같은 탐색에서 요청자가 다시 방문되면 뒤의 `local_view` 사본이 앞의 것을 통째로 바꾼다(가장 나중의 로컬 관측을 쓴다). 같은 `link_id`의 로컬 사본이 없으면(탐색 시작 뒤 생긴 링크 등) 원격 사본을 그대로 둔다. 그래서 탐색 중이든 끝난 뒤든 결과를 조회하면, 자기 엣지 가운데 탐색 시작 때 로컬에 있던 링크의 것은 로컬 사본이다.
- 두 범위를 함수로 나눈다: `local_view`와 `remote_answer`(인자는 위 "엣지 목록 입력"). `Sharing`이 없으면(`Sharing::default()`) 공개 켜짐이고 workspace 필드는 하나도 싣지 않는다. 무엇을 실을지(`WorkspaceExposure`)는 tasty가 정한다. 설정을 저장하는 일은 tasty 몫이다.
- 응답 측 공통 함수 `answer_query`(`Agent::answer_query`)가 질의를 받아 자기 엣지를 답하고 다음 hop으로 전달한다. GUI·headless 배선은 tasty가 한다.
