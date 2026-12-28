# 모바일 (Android·iOS)

이 레포의 크레이트가 Android와 iOS에서 빌드되고 동작하는 데 필요한 경계를 정한다. 다루는 것은 대상 target, 크레이트마다의 판정, 다른 프로그램 실행 금지 범위, 모바일에서 쓰는 SSH 조합, 앱 수명, 바인딩 층, 모바일 cross check다. SSH 백엔드 자체(선택 규칙, 내장 백엔드, OpenSSH 해석 이식, exec·SFTP)는 [SSH 백엔드](ssh-backends.md)가 정본이다. 크레이트 이름과 의존 방향의 정본은 [크레이트 구성](crates.md)이다.

## 사용자 결정

| 날짜 | 원문 또는 결정 | 이 문서의 결과 |
|---|---|---|
| 2026-11-27 | "tasty 전환과 함께, 안드로이드에도 구현이 같이 들어가야해 안드로이드나 ios 등에서도 동작 가능한 형태로 만들 수 있는 형태의 베이스가 만들어지는거 맞나?" | 이 문서 전체 |
| 2026-11-27 | iOS 범위 "구조만 iOS 가능하게" | iOS는 빌드 검사와 Swift 바인딩 생성 검사까지. iOS 앱은 만들지 않는다 |
| 2026-11-27 | SSH 폴백("설치된 openssh가 없다면 자체 ssh 모듈로"), 설정값으로 받기, OpenSSH와 같은 방식으로 파일 읽기, 추가 결정 4(russh + OpenSSH 해석 이식) | [SSH 백엔드](ssh-backends.md#사용자-결정). 모바일은 `system-ssh` 없이 빌드하므로 내장 백엔드로 간다 |
| 2026-11-27 | tasty-android는 원격 파일을 SFTP로, Git 정보를 원격 git 명령(exec 채널)으로 가져오고, UniFFI로 Rust를 공유한다 | [바인딩 층](#바인딩-층), [SSH 백엔드의 터널·exec·SFTP](ssh-backends.md#터널execsftp) |
| 2026-11-27 | 바인딩 크레이트는 tasty-network 안 `tasty-net-ffi`, Kotlin·Swift 생성은 앱 레포에서 한다(추천) | [바인딩 층](#바인딩-층)의 위치와 경계 |

## 대상 target

| target | 종류 | 최소 OS·툴체인 | 근거·확인 상태 |
|---|---|---|---|
| `aarch64-linux-android` | 실제 기기 | NDK API 수준 29 | tasty-android 앱의 `minSdk = 29`(`tasty-android` 레포 `app/build.gradle.kts`)에 맞춘다. 앱보다 낮은 수준으로 빌드할 까닭이 없다. NDK 판은 CI 작업이 고정하고 [CI](../dev-guide/ci.md)에 근거를 적는다. 보조 머신 확인은 NDK 30.0.16248370으로 했다(아래 판정 표) |
| `x86_64-linux-android` | 에뮬레이터 | NDK API 수준 29 | 위와 같다 |
| `aarch64-apple-ios` | 실제 기기 | iOS 배포 대상: rustc 1.96.0 기본값 10.0을 그대로 둔다 | `rustc --print deployment-target --target aarch64-apple-ios` = `IPHONEOS_DEPLOYMENT_TARGET=10.0`(2026-11-27 확인). 의존(tokio·quinn·ring·russh)이 그보다 높은 판을 요구하는지는 확인하지 않음. iOS 앱을 만들지 않으므로 앱의 배포 대상은 없다 |
| `aarch64-apple-ios-sim` | 시뮬레이터 | rustc 기본값 14.0 | 같은 명령으로 `IPHONEOS_DEPLOYMENT_TARGET=14.0`(2026-11-27 확인) |

- 툴체인은 레포의 `rust-toolchain.toml`(1.96.0)이다. 네 target 모두 그 판의 std를 `rustup target add`로 받는다.
- Android target은 C 코드를 빌드하는 의존(`ring`)이 있어 NDK가 필요하다. 환경 변수는 NDK의 `toolchains/llvm/prebuilt/<호스트>/bin/` 아래를 가리킨다.

  | 변수 | 값 |
  |---|---|
  | `CC_<target>` | `<target><API 수준>-clang`(예: `aarch64-linux-android29-clang`. Windows 호스트는 `.cmd`) |
  | `AR_<target>` | `llvm-ar`(아카이브를 만드는 도구다. clang이 아니다) |
  | `CARGO_TARGET_<TARGET>_LINKER` | `CC_<target>`과 같은 clang |

- iOS target은 macOS의 Xcode 툴체인이 필요하다.
- 32비트 Android(`armv7-linux-androideabi`, `i686-linux-android`)는 대상이 아니다. 요청의 네 target에 없다.

## 크레이트별 판정

develop b103e90을 `aarch64-linux-android`로 두 번 확인했다.

- 원격 빌드 환경: 모바일 target은 `aarch64-linux-android` 하나만 설치돼 있었고 NDK가 없었다. 설치된 target은 `aarch64-linux-android`, `x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`다.
- 보조 머신 확인(2026-11-27): NDK 30.0.16248370, `CC_aarch64_linux_android=<NDK>/toolchains/llvm/prebuilt/<호스트>/bin/aarch64-linux-android26-clang`. 여섯 크레이트(frame·identity·rendezvous·ssh·topology·transport)가 모두 성공했고 error 0이다. demo는 뺐고 p2p는 develop에 없다.

나머지 세 target은 "확인하지 않음"이다. 설치는 하지 않았다.

| 크레이트 | 모바일 대상 | `aarch64-linux-android` `cargo check` (b103e90) | 막거나 주의할 것 (근거) |
|---|---|---|---|
| `tasty-net-frame` | 대상 | 통과(원격·보조 머신) | 없음. 외부 의존 없이 std만 쓴다 |
| `tasty-net-identity` | 대상 | 통과(원격·보조 머신) | 파일 잠금 `File::lock`(`crates/tasty-net-identity/src/secret_file.rs:281`), `O_NOFOLLOW`·`geteuid`(`src/secret_file/unix.rs:175`, `:239`). Android·iOS 모두 `cfg(unix)` 경로를 탄다. `File::lock`이 두 OS에서 실제로 잠그는지(`Unsupported`를 돌려주지 않는지)는 확인하지 않음. 키 디렉터리는 소비자가 준다([기기 키·토큰](identity.md#저장-위치)). 앱은 자기 전용 폴더(Android `filesDir`, iOS Application Support)를 준다. `std::process::id()`(`src/secret_file.rs:172`)는 임시 파일 이름용이고 다른 프로그램을 실행하지 않는다 |
| `tasty-net-topology` | 대상 | 통과(원격·보조 머신) | 없음 |
| `tasty-net-ssh` | 대상(내장 백엔드 작업 뒤 `--no-default-features --features embedded-ssh`만) | 통과(원격·보조 머신). 시스템 백엔드 소스가 컴파일된 결과다. 내장 조합 `--no-default-features --features embedded-ssh`: 통과(원격 `scripts/check.sh mobile-check`, 2026-11-28, `aarch64-linux-android`·`x86_64-linux-android`, NDK r30) | 시스템 `ssh` 실행 코드: `src/system/spawn.rs:7`(`std::process::{Child, Command}`)·`:14`(`SpawnFn`)·`:158`(`Command::new`)·`:172`(`std::os::windows::process::CommandExt`), `src/system/discovery.rs:9`, `src/system/tunnel.rs:7`·`:114`(`std::process::Command`을 돌려주는 함수), `src/system/cancel.rs:5`(`std::process::Child`). `src/system/` 밖에서는 `src/lib.rs`의 시험 코드 세 곳에만 있다: `:418`–`:435`(`#[cfg(all(test, unix))] fn write_test_script`), `:439`–`:721`(`#[cfg(test)] mod test_helper`), `:723`–`:863`(`#[cfg(test)] mod tests`의 `std::process::Child`(`:735`)·`std::process::Stdio::null()`(`:744`)). std에 `std::process`가 있으므로 모바일 target에서도 컴파일된다. 그래서 빌드 통과는 금지 범위를 지킨다는 증거가 아니다(아래 "다른 프로그램 실행 금지"). 이 코드는 transport ssh feature 분리(1단계)에서 `system-ssh` feature의 `src/system/`으로 옮겼다(앞의 파일 경로는 옮긴 뒤의 자리다) |
| `tasty-net-ssh-config` | 대상 | 통과(원격 `scripts/check.sh mobile-check`, 2026-11-28, `aarch64-linux-android`·`x86_64-linux-android`, feature 인자 없음) | 다른 프로그램을 실행하지 않는다([SSH 백엔드](ssh-backends.md#openssh-해석-이식-크레이트)). 일반 의존은 `sha1`·`hmac`·`base64`(`alloc`)와 그 하위 크레이트다(`cargo tree --target aarch64-linux-android -e normal`): RustCrypto의 `digest`·`block-buffer`·`crypto-common`·`hybrid-array`·`ctutils`·`cmov`·`cpufeatures`, 그리고 `typenum`·`cfg-if`와 `cpufeatures`가 쓰는 `libc`(C 라이브러리 바인딩). 빌드하는 C 코드는 없다. 의존 쪽 검사(`check-mobile-deps.sh`)도 통과했다 |
| `tasty-net-transport` | 대상(`--no-default-features`(SSH 없음). 내장 백엔드 작업 뒤에는 `--no-default-features --features embedded-ssh`도) | 통과(원격·보조 머신). 내장 조합: 통과(원격 `scripts/check.sh mobile-check`, 2026-11-28, 두 target, NDK r30) | 라이브러리 `src/`에 `std::process` 없음. 통합 시험 `tests/ssh.rs`에는 있다. 소켓 깨우기 `shutdown(Both)`(`src/wake.rs:15`)는 Unix 경로를 탄다. `tasty-net-ssh`에는 내부 feature `ssh`가 켜질 때만 의존한다(`Cargo.toml`의 `optional = true`). 지금 `ssh`를 켜는 것은 기본 feature `system-ssh`이고, `--no-default-features`에는 `tasty-net-ssh`가 없다(`scripts/check.sh transport-no-ssh`). `ssh`가 켜지면 터널 채널의 로컬 소켓을 연결 전에 묶는 `socket2`(p2p와 같은 0.6)도 든다. 모바일 조합 `--no-default-features`(·`--features embedded-ssh`)에는 P2P가 없다(feature `p2p`는 기본 꺼짐, [전송 추상화](transport.md#feature-p2p)). P2P는 ffi가 transport에 `p2p`를 켜서 들인다 |
| `tasty-net-rendezvous` 라이브러리 | 대상(p2p가 쓰는 형식·코덱·TLS 설정). 서버 본체도 같은 라이브러리라 함께 컴파일된다 | 통과(보조 머신, `ring` 0.17.14가 NDK 30 clang으로 컴파일). 원격은 NDK가 없어 `ring` 빌드 스크립트가 `aarch64-linux-android-clang`을 찾지 못했다(`ToolNotFound`). 원격 실패는 NDK가 없어서였다 | `ring`(C, `quinn`·`rustls` 경유). tokio `signal` feature(`Cargo.toml`)는 실행 파일용이다. `std::process`는 실행 파일 `src/bin/tasty-rendezvous.rs`에만 있다(라이브러리 쪽 0건). 보내기 오류 번호는 `cfg(unix)`의 `EMSGSIZE`(`src/packet_io.rs:244`) |
| `tasty-net-rendezvous` 실행 파일 `tasty-rendezvous` | 대상 아님 | 해당 없음 | 서버다. 모바일 기기에서 띄우지 않는다. 모바일 cross check는 `--lib`로 본다 |
| `tasty-net-p2p` | 대상 | 확인하지 않음(develop에 없다. 코드 근거는 커밋 c11f671) | `ring`(위와 같다). 키 디렉터리의 잠금 파일 `p2p.lock`을 `try_lock`으로 잡는다(`crates/tasty-net-p2p/src/endpoint.rs:494`–`:498`@c11f671). identity와 같은 `File::lock` 확인이 필요하다. `socket2`로 `IPV6_V6ONLY` 끄기·버퍼 크기(`src/socket.rs:122`–`:130`@c11f671). 소유 런타임은 멀티스레드 tokio(`src/runtime.rs:113`@c11f671, 워커 수는 설정값). 라이브러리 `src/`에 `std::process` 0건. 예제의 `std::process`는 `ExitCode`·`exit`(`examples/p2p_peer.rs:22`·`:239`, `examples/punch_probe.rs:26`)이고 시험 `tests/lifecycle.rs:1123`은 `id()`라 금지 대상이 아니다. `Command`·`Child`는 시험 `tests/two_process.rs:7`·`:32`에만 있다. 예제와 시험은 금지 범위 밖이다 |
| `tasty-net-pairing` | 대상 | 이 표의 확인 뒤에 생겼다. 모바일 cross check가 본다 | 없음. 소켓·파일·런타임이 없고 OS 난수(`getrandom`)만 쓴다 |
| `tasty-net-demo` | 대상 아님 | 해당 없음 | 예제 바이너리와 두 프로세스 시험, sshd를 띄운다 |
| `tasty-net-ffi`(아래 "바인딩 층") | 대상 | 있음. `scripts/check.sh mobile-check`가 모바일 target을, `scripts/check.sh ffi-bindgen`·`ffi-swift`(macOS)가 생성 Kotlin·Swift를 본다 | 위 대상 크레이트만 의존한다 |

- 보조 머신 확인은 API 수준 26 clang으로 했다. 이 문서의 대상 수준 29로 C 코드를 컴파일한 확인은 모바일 cross check가 처음 했다: 원격 빌드 환경의 `scripts/check.sh mobile-check`(2026-11-28, NDK r30 30.0.16248370)에서 `aarch64-linux-android`·`x86_64-linux-android` 두 target 모두 아래 cross check 목록의 여섯 조합(p2p 포함)이 통과했고 `ring`이 API 29 clang으로 컴파일됐다. 같은 날 `tasty-net-ssh-config`를 목록에 더한 일곱 조합도 두 target에서 통과했다.
- 판정의 정본은 모바일 cross check(아래)다. 이 표는 그 단계가 생기기 전의 확인 기록이고, 그 단계가 처음 성공하면 "확인하지 않음" 칸을 그 실행으로 고친다.

## 다른 프로그램 실행 금지

모바일 target에서 컴파일되는 라이브러리 코드는 다른 프로그램을 실행하지 않는다. iOS는 앱이 자식 프로세스를 만들 수 없고, Android도 앱 안에 `ssh` 같은 실행 파일이 없다.

- 금지 대상: `std::process`의 `Command`·`Child`·`Stdio`·`ChildStdin`·`ChildStdout`·`ChildStderr`·`ExitStatus`, `std::os::<os>::process::CommandExt`, `tokio::process`, 그리고 이것들을 쓰는 의존(예: `russh-config`의 `ProxyCommand` 실행). `std::process::id()`·`exit()`·`abort()`는 다른 프로그램을 실행하지 않으므로 해당하지 않는다.
- 경계:

  | 자리 | 다른 프로그램 실행 |
  |---|---|
  | `tasty-net-ssh`의 `src/system/`(`system-ssh` feature) | 허용. 모바일 빌드는 이 feature를 켜지 않는다 |
  | 금지 크레이트의 라이브러리 target 코드: frame, identity, topology, ssh(`src/system/` 밖), ssh-config, transport, p2p, rendezvous 라이브러리, ffi | 금지 |
  | 실행 파일(`src/bin/`, `src/main.rs`), `tests/`, `examples/`, `benches/`, 빌드 스크립트(`build.rs`), `tasty-net-demo` 전체, 라이브러리 안의 시험 항목(아래) | 허용. 모바일 기기에서 컴파일되지 않거나 기기 밖(호스트)에서 돈다 |

### 정적 검사 `no-process-spawn`

`scripts/check.sh no-process-spawn`(`scripts/check-no-process-spawn.sh`. 판정 자체 시험을 먼저 돈다).

1. 보는 파일: 금지 크레이트의 `src/**/*.rs`에서 `src/bin/**`와 `src/main.rs`를 뺀 것.
2. `tasty-net-ssh`의 `src/system/**`는 빼고 본다. 이 제외는 그 파일들이 `#[cfg(feature = "system-ssh")]`가 붙은 모듈 선언으로만 들어올 때만 정당하다. 그래서 `src/lib.rs`의 제품 코드에 `mod system` 선언이 꼭 하나이고 그것이 그 속성이 붙은 파일 모듈 선언(`mod system;`)이어야 한다. 속성이 없으면 실패, 선언이 둘 이상이거나 인라인(`mod system { … }`, 안의 선언이 `src/system/` 아래를 가리킨다)이면 판정 불가다. 금지 크레이트의 제품 코드에 `#[path]` 속성이나 안 어디에든 `path = …`가 든 `#[cfg_attr(…)]`(겹친 것 포함, 조건은 따지지 않는다)가 있으면 판정 불가다(모듈 파일을 폴더 규칙 밖에서 고르면 `src/system/` 제외와 시험 모듈 파일 판정이 실제로 컴파일되는 파일과 맞는지 말할 수 없다). 시험 cfg가 붙은 `#[path]` 시험 모듈 선언은 시험 항목이라 해당하지 않는다. 같은 까닭으로 제품 코드의 `include!(…)`(`std::include!` 포함)와, `std`·`core`(`::std`·`::core`) 아래에서 마지막 조각이 `include`인 `use` 항목(`use std::include as inc;`·`use core::{include as inc};`처럼 별칭이 있든 없든. 별칭으로 들이면 `inc!(…)`로 불러 이름으로 찾지 못한다)도 판정 불가다(들이는 파일이 `src/system/` 아래나 시험 모듈 파일인지 말할 수 없다). `include_str!`·`include_bytes!`는 코드를 들이지 않으므로 해당하지 않는다.
3. 시험 항목을 지운 뒤 본다.
   - `#[cfg(test)]`와 `#[cfg(all(test, …))]`가 붙은 항목(그 뒤의 `mod`·`fn`·`use`·`impl` 블록, 중괄호 짝으로 끝을 찾는다)을 지운다.
   - 그런 속성이 붙은 파일 모듈 선언(`#[cfg(test)] mod tests;`)이 가리키는 파일(`<이름>.rs`, `<이름>/mod.rs`, 그 아래 폴더)은 보지 않는다. 지금 해당하는 것은 identity의 `src/device_key/tests.rs`(`device_key.rs:319`–`:321`이 선언)와 `src/record/tests.rs`(`record.rs:467`–`:469`)다.
   - 항목이 아닌 자리(구조체 필드, enum 변형, 문장, 식, 인자)에 붙은 시험 cfg는 그 속성이 꾸미는 것까지만 지운다. `{` 블록, 인라인 `const { … }`, `if`·`match`·`while`·`for`·`loop` 식(이름표 `'a:`가 붙은 것 포함)은 그 블록까지(`if`는 `else` 사슬까지), `이름! { … }`·`경로::이름! { … }`은 그 블록까지, 그 밖은 같은 괄호 깊이의 다음 `,`나 `;`, 또는 닫는 괄호 바로 앞까지다. 끝을 확실히 정할 수 없는 모양은 더 지우지 않고 판정 불가(2)다: `match` 갈래 `패턴 => 식`에 붙은 시험 cfg, 꺾쇠 `<`가 열린 채 나온 같은 깊이의 쉼표(`HashMap<u8, u16>`의 제네릭 쉼표인지 `a < b, c > d`의 비교 뒤 쉼표인지 가르지 않는다)와 닫는 괄호, 반복·블록이 아닌 이름표 문장, 블록 식의 블록을 찾다가 둘러싼 닫는 괄호나 `;`를 먼저 만난 경우(`if false }`), 닫히지 않은 괄호(세 종류를 함께 세어 안쪽에서 종류가 다른 닫는 괄호가 나온 경우 포함), 끝(`;`·블록)을 찾지 못한 항목, 항목 끝을 찾다가 괄호 깊이가 음수가 되는 경우. 파일의 남은 부분을 시험 항목으로 잘못 지워 통과하지 않게 하려는 것이다.
   - `#[cfg(any(test, …))]`는 지우지 않는다. 시험 밖에서도 컴파일되기 때문이다.
   - 매크로 호출의 인자(`이름!(…)`·`이름![…]`·`이름!{…}`)와 `macro_rules!` 정의의 본문 안에 있는 `#[cfg(test)]` 모양은 지우지 않는다. 그 토큰은 매크로가 마음대로 읽는 토큰 나무라 속성이 아닐 수 있다(`(#[cfg(test)] $e:expr) => { $e }`처럼 표지로 읽고 식을 그대로 내보낸다). 그래서 그 안은 모두 제품 코드로 본다. 매크로 이름을 포함한 식별자는 Rust처럼 Unicode 글자(XID)를 받으므로 `검사!(…)` 같은 이름도 같다.
   - 시험 항목 지우기와 시험 모듈 파일 찾기는 `no-hidden-constants`와 같은 함수(`scripts/lib/rust_scan.py`의 `strip_cfg_test`·`test_module_files`)다. 이 단계를 위해 그 함수가 `#[cfg(test)]`에 더해 직접 인자에 `test`가 있는 `#[cfg(all(…))]`도 지우게 넓혔고, `no-hidden-constants`도 같은 규칙을 따른다.
4. 남은 코드의 `use` 선언을 나무로 펼친다. 묶음(`use std::{io, process::{Command, id}};`), 중첩 중괄호, 별칭(`as`), `self`(`use std::process::{self};`), 여러 줄에 걸친 선언, 앞의 `::`를 모두 풀어 `가져온 경로 → 지역 이름` 목록을 만든다.
   - 모듈 자체를 가져오는 것은 별칭과 관계없이 실패다: `std::process`(예: `use std::process;`, `use std::process as proc;`, `use std::{process as proc};`, `use std::process::{self as p};`)와 `tokio::process`(같은 모양들). 모듈을 지역 이름으로 들이면 그 뒤 `proc::Command`를 이름만으로는 가를 수 없기 때문이다. `std::process` 아래에서 가져와도 되는 것은 이름을 적은 `id`·`exit`·`abort`·`ExitCode`뿐이다. 글롭(`use std::process::*;`)도 실패다.
   - 금지 모듈의 윗 경로를 지역 이름으로 들이는 것도 별칭과 관계없이 실패다: 크레이트 루트 `std`·`::std`·`tokio`·`::tokio`(`use std as s;`, `use ::std as s;`, `use std::{self as s};`, `use tokio as t;`), `std::os`와 `std::os::<os>`(`use std::os::unix as u;`, `use std::os::{self as o};`). edition 2018부터는 `extern crate` 없이 `use`만으로 크레이트에 별칭을 줄 수 있어서, 이것을 두면 `s::process::Command`·`u::process::CommandExt`를 경로 문자열로 찾지 못하기 때문이다. 규칙을 한 줄로 쓰면: 펼친 `use` 항목의 가져온 경로가 금지 경로(`std::process`, `tokio::process`, `std::os::<os>::process`)와 같거나 그 앞부분이면, 그리고 이름을 적은 `id`·`exit`·`abort`·`ExitCode`가 아니면 실패다. 별칭 없이 `use std::os::unix;`처럼 윗 경로를 그대로 들이는 것도 같다. `std::os::<os>::prelude`에서의 글롭도 실패다.
   - 금지 경로의 윗 경로(크레이트 루트 포함)에서의 글롭도 실패다: `use std::*;`, `use ::std::*;`, `use std::os::*;`, `use std::os::unix::*;`, `use std::{os::*};`, `use tokio::*;`. 글롭은 그 경로 아래의 공개 모듈을 지역 이름으로 들이므로(`use std::*;` 뒤의 `process::Command`, `use std::os::*;` 뒤의 `unix::process::CommandExt`) 경로 문자열로 찾지 못한다. 펼친 항목이 `<경로>::*`이면 `<경로>`를 가져온 경로로 보고 위 한 줄 규칙을 적용한다(`<경로>`가 금지 경로와 같거나 그 앞부분이면 실패).
   - 금지 이름을 직접 가져오는 것은 별칭과 관계없이 실패다(`use std::process::Command as Cmd;`, `use std::os::unix::process::CommandExt as _;`).
   - `use` 없이 적은 경로도 찾는다: `std::process::`·`::std::process::`·`tokio::process::` 뒤의 금지 이름, `std::os::<os>::process::CommandExt`. `extern crate std as s;`·`extern crate tokio as t;`처럼 크레이트에 별칭을 주는 선언은 실패다(별칭 경로를 다시 찾지 않아도 되게). 별칭 없는 `extern crate std;`·`extern crate tokio;`도 실패다. 그 선언은 그 모듈 안에 `std`라는 이름을 두어 `self::std::process::Command`가 표준 라이브러리를 가리키게 하기 때문이다.
   - `crate::`·`self::`·`super::`·`$crate::`로 시작하는 경로의 `std`·`tokio`는 이 크레이트 안의 항목이라 표준 라이브러리 경로로 보지 않는다(검사 밖). `use` 선언 안의 경로(`use crate::std::…;`, 매크로 본문의 `use $crate::std::…;`)도 같다. 근거: 그 이름이 표준 라이브러리를 가리키게 하는 방법은 `use std;`·`use std as x;`·`use ::std::{self};`(가져온 경로가 금지 경로의 앞부분이라 실패)와 `extern crate std;`(위)뿐이고 모두 그 선언에서 실패한다. 그 밖이면 그 이름은 이 크레이트가 선언한 모듈이고, 그 모듈의 코드는 인라인이면 같은 파일에서, 파일이면 그 파일에서 따로 본다(`#[path]`·`cfg_attr` 안의 `path`·`include!`로 다른 파일을 고르면 판정 불가, 위 2번).
   - 경로의 앞 조각을 가를 때 Rust 키워드는 경로 조각이 아니다. `return std::process::Command::new(…)`, `&mut ::std::process::Command::new(…)`, `for x in std::process::…`, `match` 갈래의 `if ::std::process::…`에서 경로는 키워드 뒤에서 시작한다. raw 식별자(`r#std`, `r#process`, `r#Command`)는 그 이름으로 읽는다(`use r#std::r#process::r#Command as Cmd;`는 실패).
   - `impl Trait + use<'a>`의 `use<…>`(정밀 캡처)는 `use` 선언이 아니다. raw 문자열(`r#"…"#`, raw 바이트 `br##"…"##`, raw C `cr#"…"#` 등)은 여는 쪽과 같은 수의 `#`로 닫히는 데까지를, C 문자열 `c"…"`는 바이트 문자열과 같게 문자열로 지운다.
   - 하나라도 있으면 파일:줄과 펼친 경로를 찍고 실패한다. 펼치기는 `rustc`를 부르지 않는 스크립트 안의 작은 파서다. 문자열·주석 안의 글자는 먼저 지운다. 파서가 모르는 모양(닫히지 않은 괄호·문자열·raw 문자열·블록 주석, 위의 시험 cfg 끝을 정할 수 없는 모양, `use` 나무를 펼칠 수 없는 모양, 읽을 수 없는 파일)을 만나면 통과로 넘기지 않고 파일을 찍고 판정 불가(2)로 끝난다.
5. 검사 자체의 시험을 둔다(`no-hidden-constants`와 같은 방식). 실패해야 하는 입력: `std::process::Command::new`, `use std::process::Command;`, `use std::process as p;`, `use std::{process as proc};`, `use std::{io, process::{self, id}};`, `use tokio::{process as p};`, `use tokio::process::Command as C;`, `use std::process::*;`, `extern crate std as s;`, `use std as s;`, `use ::std as s;`, `use std::{self as s};`, `use tokio as t;`, `use std::os::unix as u;`, `use std::os::unix;`, `use std::os::unix::prelude::*;`, `use std::*;`, `use ::std::*;`, `use std::os::*;`, `use std::os::unix::*;`, `use std::{os::*};`, `use tokio::*;`, 여러 줄로 나눈 묶음 선언, `mod system;`의 feature 속성을 뺀 입력. 통과해야 하는 입력: `use std::process::{id, exit};`, `use std::os::unix::fs::PermissionsExt;`, `use std::io;`, `std::process::abort()`, `cfg(test)`·`cfg(all(test, unix))` 안에만 둔 금지 경로, `src/system/` 안에만 둔 금지 경로, 주석·문자열 안의 `std::process::Command`.
6. 알려진 한계: 토큰을 이어 붙여 경로를 만드는 `macro_rules!`는 찾지 못한다. 예를 들어 `macro_rules! run { ($a:ident, $b:ident) => { $a::$b::Command::new("x") } }`를 `run!(std, process)`로 부르면 금지 경로가 매크로 정의와 호출 어디에도 한 덩어리로 적혀 있지 않다. 이것을 찾으려면 매크로를 펼쳐야 하고(`rustc`/`cargo expand`), 이 검사는 `rustc`를 부르지 않는 정적 검사로 둔다. `#[$…]` 속성과 `$조각!` 호출로 만든 `#[path]`·`include!`도 같다(예: `($($a:tt)*) => { #[$($a)*] mod s; }`를 `m!(path = "system/spawn.rs")`로, `($i:ident) => { $i!("system/spawn.rs"); }`를 `m!(include)`로 부르면 위 2번의 판정 불가 대상이 매크로 정의와 호출 어디에도 그 모양으로 적혀 있지 않다). 이 자리는 의존 쪽 검사가 막지 못하는 경로이므로 리뷰가 본다. 금지 크레이트에 그런 매크로가 들어오면 이 문서와 검사를 함께 고친다. 지금 금지 크레이트의 제품 코드에 있는 `macro_rules!`는 p2p `src/pairing.rs`의 `pairing_message!` 하나이고, 받은 조각(`$name`)을 구조체 이름으로만 쓰며 `$조각::` 경로에 쓰지 않는다.

### 의존 쪽 검사

모바일 cross check의 각 조합 그대로 feature가 보이는 `cargo tree`로 본다.

```text
cargo tree --locked --target <t> -p <크레이트> <그 조합의 feature 인자> -e normal -f '{p}|{f}' --prefix none
```

- `-f '{p}|{f}'`가 패키지마다 켜진 feature 목록을 찍는다(`|`는 패키지 출처의 공백과 feature를 가르는 구분자다). `-e normal`은 일반 의존만 따른다(빌드 의존은 호스트에서 돌므로 빼고, dev 의존은 시험용이라 뺀다).
- 실패 조건: `tokio` 줄의 feature에 `process`가 있다, `russh-config` 줄이 있다, `tasty-net-ssh` 줄의 feature에 `system-ssh`가 있다.
- russh 0.65.4의 일반 의존 tokio feature는 `io-util`·`sync`·`time`과 비 wasm `io-util`·`rt-multi-thread`·`time`·`net`이고 `process`는 dev 의존에만 있다. russh-sftp 4.0.0은 `io-util`·`rt`·`sync`·`time`·`macros`다. 그래서 지금 판에서는 이 검사가 통과해야 한다.
- 빌드 성공만으로 판정하지 않는 근거: std의 `std::process`는 Android·iOS target에서도 컴파일된다(위 표의 ssh 행이 지금 통과한다).
- 앱의 최종 의존 그래프(android 요구 #15): 같은 기준을 앱 작업 공간에서도 돌릴 수 있게 이 절을 공개 기준으로 둔다. 대상 target은 `aarch64-linux-android`·`x86_64-linux-android`이고, 명령은 앱 작업 공간에서 앱 cdylib 크레이트를 `-p`로 준 같은 `cargo tree`다(앱의 배포 빌드 feature 인자를 붙인다). 실패 조건 가운데 `russh-config` 줄과 `tasty-net-ssh`의 `system-ssh`는 그대로다. `tokio`의 `process`는 앱 자신이 켤 수 있으므로(다른 프로그램 실행 금지는 앱 코드에 적용되지 않는다, 아래 "바인딩 층") 그 줄만으로 실패로 보지 않는다. 같은 앱 패키지·target·배포 feature 인자·일반 의존 범위로 거꾸로 본 `cargo tree --locked --target <t> -p <앱 cdylib 크레이트> <배포 feature 인자> -e normal,features -i tokio@<판> --no-dedupe --prefix depth -f '{p}'`(feature를 켠 쪽을 거꾸로 보인다. `--no-dedupe`는 이미 보인 노드의 경로를 `(*)`로 접지 않게 한다)에서 `process`를 켠 경로에 `tasty-net-*` 크레이트가 있을 때만 실패다. `process`가 켜진 tokio 판마다 따로 본다. `-e features`만 주면 Cargo가 빌드·dev 의존도 함께 보이므로 `normal`을 같이 준다([cargo tree](https://doc.rust-lang.org/cargo/commands/cargo-tree.html) `--edges`).
- 이 검사를 하는 스크립트는 `scripts/check-mobile-deps.sh` 한 파일이고 이 레포 밖에서도 같은 조건으로 돈다. 인자는 `--manifest-path <Cargo.toml>`, `--app`(앱 그래프 기준, 없으면 이 레포 기준), `--target <t>`(여러 번), `-p <크레이트>`, `--` 뒤의 feature 인자다. 앱에서 쓰는 예와 출력, 종료 코드는 [CI](../dev-guide/ci.md#앱-작업-공간에서-의존-쪽-검사)에 있다.

## 모바일의 SSH

- 모바일 조합은 `tasty-net-transport --no-default-features --features embedded-ssh`다. `ssh.backend`의 기본 `auto`가 `system_not_built`로 내장 백엔드를 고른다([선택 규칙](ssh-backends.md#선택-규칙)).
- 사용자의 SSH 파일은 앱 저장소의 `ssh/` 폴더에 둔다. 바인딩 층이 그 경로를 `embedded.ssh_dir`로 넣는다(tasty 설정으로 덮어쓸 수 있다, [내장 백엔드가 읽는 파일](ssh-backends.md#내장-백엔드가-읽는-파일)).
- 모바일에는 보통 ssh-agent가 없다. 키 passphrase·비밀번호·호스트 키 확인은 앱이 구현한 `SshPrompt`가 묻는다(아래 "바인딩 층").
- exec와 SFTP는 내장 백엔드의 같은 세션 위 채널이다([터널·exec·SFTP](ssh-backends.md#터널execsftp)).

### 직접 LAN 연결 (Android 지역망 권한)

Android 17(API 37)부터 SDK 37 이상을 대상으로 하는 앱은 지역망 주소로 TCP 연결을 맺을 때 런타임 권한 `ACCESS_LOCAL_NETWORK`이 필요하다. 제한은 네트워크 스택에서 걸리므로 Rust 소켓에도 적용되고, `.local` 이름 풀이에도 권한이 필요하다. 권한이 없으면 TCP는 보통 시간 초과로 끝난다([Android 지역망 권한](https://developer.android.com/privacy-and-security/local-network-permission), 2026-11-27 확인). android 요구 #14를 받는 자리다.

- 경계: 권한 확인·요청·설정 화면 안내는 앱(Kotlin) 몫이다. 이 레포는 판정 결과를 받는 콜백과 두 오류 갈래만 둔다(아래 "경계" 표).
- 판정: 내장 백엔드가 첫 SSH 홉(`ProxyJump`가 있으면 첫 점프 호스트)의 소켓을 열기 전에 한다. 뒤의 홉은 첫 홉의 SSH 안으로 가므로 기기의 소켓이 닿는 곳은 첫 홉뿐이다. 유효 이름이 `.local`로 끝나면 이름 풀이 전에, 아니면 풀이한 주소가 지역망 주소일 때 앱의 지역망 판정 콜백을 부른다. 콜백은 그 홉의 이름과 (있으면) 주소를 받고 허용·거절을 돌려준다. 들어간 모양: 코어는 `tasty-net-ssh`의 `LocalNetworkCheck::allow(host, addr: Option<IpAddr>) -> bool`이고 `SshConnector::with_local_network_check`로 받는다. 판정은 새 세션마다 한 번, 첫 홉의 유효 `HostName`에 한다. `.local`(대소문자 무관, 끝의 점 허용)이면 이름 풀이 전에 `addr` 없이 묻고 풀이한 주소로 다시 묻지 않는다. 아니면 풀이한 주소(`AddressFamily`로 거른 뒤) 가운데 처음 나온 지역망 주소로 한 번 묻는다. 콜백은 `SshPrompt`처럼 연결을 연 호출이 기다리는 동안 내장 백엔드 런타임의 blocking 작업자에서 불리고, 답을 `embedded.local_network_check_timeout`까지 기다린다. 그 대기는 연결 기한과 포트 발견 예산에 들지 않고, 답이 없으면 거절이다. 답의 유효 규칙: 그 연결 시도가 살아 있는 동안 시작해서 살아 있는 동안 끝난 허용만 유효하다. 시도의 생사는 시도마다 상태 하나가 정한다. 취소, 판정 기한, 커넥터 drop 가운데 하나라도 오면 끝나고, 한 번 끝나면 되돌리지 않는다. 이 상태는 세 자리에서 본다. 판정의 첫머리(자리를 잡기 전, 연결 기한이 지났는지도 함께 본다)에서 보고, blocking 작업이 큐에서 꺼내져 콜백을 부르기 직전에 보고, 콜백이 돌아온 때 본다. 끝난 시도는 콜백을 부르지 않고, 끝난 뒤 돌아온 허용은 버린다. 그래서 답과 판정 기한이 함께 준비돼도 기다리는 쪽이 어느 것을 먼저 보든 결과가 같다. 아직 시작하지 않은 콜백 작업은 대기가 그만둘 때 버리고(abort), 답을 읽을 때 취소돼 있으면 소켓을 열지 않는다. 시험은 `embedded/session.rs`의 `attempt_life_tests` 네 개다. transport 터널 열기도 그 연결 시도의 취소를 콜백 대기 중에 본다. 한 커넥터에서 동시에 기다리는 판정에는 상한이 있고, 넘으면 콜백을 부르지 않고 거절이다([`embedded.local_network_check_timeout`](ssh-backends.md) 행). 콜백을 주지 않으면 묻지 않고 연결한다. 시스템 백엔드는 묻지 않는다(`ssh`가 소켓을 연다).
- 지역망 주소 범위: IPv4 사설 주소(RFC 1918의 10/8·172.16/12·192.168/16), 링크 로컬(169.254/16, fe80::/10), IPv6 ULA(fc00::/7)다. 루프백(127/8, ::1)과 통신사 NAT 공유 주소(100.64/10)는 넣지 않는다. IPv4 사상 IPv6 주소는 그 IPv4 주소로 판정한다(시험 `tasty-net-ssh` `local_network.rs`의 `the_local_ranges_are_local_and_their_neighbours_are_not`). 이 범위가 Android가 지역망으로 보는 범위와 같은지는 확인하지 않았다(확인 필요). 다르면 콜백을 부르지 않은 주소가 Android에서 막힐 수 있고, 그때는 (b)가 그 실패를 알린다.
- (a) 콜백이 거절하면 소켓을 열지 않고 `LocalNetworkDenied`로 끝난다. 재시도하지 않는다. 코어 오류는 `SshBackendError::LocalNetworkDenied { host }`이고 exec(`ExecError::Backend`)·SFTP(`SftpError::Backend`)·터널(`TunnelError::Backend`)·포트 발견(`PortDiscoveryError::local_network`)에 그대로 실린다. transport는 포트 발견·터널의 이 오류를 `ConnectError::Backend`로 내고 연결 목록 원인은 `local_network_denied`, 재시도하지 않는다(시험 `connector/embedded_tests/local_network.rs`, transport `ssh.rs`의 `a_local_network_error_is_a_backend_error_with_its_own_cause_and_no_retry`).
- (b) 허용했는데 소켓 연결이 실패하면, 그 소켓을 가진 내장 백엔드가 닫기 전에 NDK `android_getnetworkblockedreason(sockfd)`(`android/multinetwork.h`, 그 소켓에 기록된 차단 사유를 돌려주고 지운다)를 부른다. `ANDROID_NETWORK_BLOCKED_REASON_LNP`이면 `LocalNetworkBlocked`로, 아니면 원래 연결 오류로 끝난다([NDK 네트워킹 참조](https://developer.android.com/ndk/reference/group/networking)). FFI 오류로 바뀐 뒤에는 그 FD가 없으므로 앱이 나중에 읽을 수 없다. 들어간 모양: tokio `TcpSocket::connect`는 실패하면 소켓을 닫으므로(tokio 1.54.1 `src/net/tcp/socket.rs`), 내장 백엔드는 연결 전에 소켓의 FD를 하나 더 복제해 두고 연결 실패나 `ConnectTimeout` 뒤 그 복제로 사유를 읽는다. 값은 NDK r30 헤더의 `ANDROID_NETWORK_BLOCKED_REASON_LNP`(1)와 비교한다. `LocalNetworkBlocked`이면 남은 주소와 `ConnectionAttempts` 회차를 더 걸지 않는다. 코어 오류는 `SshBackendError::LocalNetworkBlocked { host, addr }`이고 (a)와 같은 자리에 실리며 연결 목록 원인은 `local_network_blocked`, 재시도하지 않는다. 복제한 FD로 읽어도 원래 FD와 같은 사유가 나오는지(사유가 소켓에 기록되는지 FD에 기록되는지)는 확인하지 않았다(확인 필요, Android 기기에서 시험하기 전).
- API 29 빌드를 유지하는 호출 경계: 이 함수는 API 37에서 생겼다(NDK r30 `sysroot/usr/include/android/multinetwork.h`의 `int32_t android_getnetworkblockedreason(int sockfd) __INTRODUCED_IN(37);`, [NDK r30 헤더](https://android.googlesource.com/toolchain/prebuilts/ndk-darwin/r30/+/refs/heads/androidx-coordinatorlayout-release/toolchains/llvm/prebuilt/darwin-x86_64/sysroot/usr/include/android/multinetwork.h), 2026-11-27 확인. NDK 참조 문서 쪽에는 판이 적혀 있지 않다). 그래서 API 29 빌드에서는 직접 링크하지 않고 실행 중에 심벌을 찾아 있을 때만 부른다. 없으면 (b)를 판정하지 않고 원래 연결 오류다. 찾는 방법: `dlopen("libandroid.so", RTLD_NOW)`으로 연 핸들에서 `dlsym`으로 찾는다(NDK r30의 API 37 stub이 이 심벌을 `libandroid.so`에 둔다). 전역 조회(`RTLD_DEFAULT`)는 쓰지 않는다. 핸들은 프로세스가 끝날 때까지 닫지 않으므로 라이브러리가 내려가지 않고, 찾은 함수 포인터는 그동안 유효하다. 결과는 프로세스에 한 번만 찾는다. 호출은 `libc` 0.2.191의 `dlopen`·`dlsym`·`RTLD_NOW`로 한다(Android target의 `embedded-ssh` 의존). 대상 수준은 위 "대상 target"의 29 그대로다. 이 OS 호출은 `tasty-net-ssh`의 `cfg(target_os = "android")` 모듈 하나가 갖는다([크레이트 구성](crates.md#unsafe-규칙)).
- FFI(들어갔다, 2단계 뒷부분): 앱은 `LocalNetworkCheck` 콜백(`allow(host, addr: Option<String>)`, `addr`는 IPv4 점 표기·IPv6 압축 표기)을 `TastyNet::new_with_ssh`의 다섯째 인자 `local_network_check`로 준다. 기본은 없음이고, 없으면 묻지 않고 연결한다. 두 사유는 `SshFailure::LocalNetworkDenied { host }`·`LocalNetworkBlocked { host, addr }`와 연결 목록 원인 `CauseKind::LocalNetworkDenied`·`LocalNetworkBlocked`다. SSH 세션 목록의 닫힌 사유로는 오지 않는다(세션 전에 끝난 열기는 항목이 되지 않는다). 콜백은 아래 "API 원칙"의 연결 처리 안 콜백이다. 앱이 지킬 것:
  - 동시 상한은 커넥터마다라 한 `TastyNet`에서 기다리는 판정은 4개까지이고, 다섯째는 콜백을 부르지 않고 곧바로 거절이다. 자리는 콜백이 돌아올 때까지 쥐므로 돌아오지 않는 콜백은 자리를 잡고 있는다. 앱은 대화가 닫히면 반드시 돌아오고, 동시에 온 콜백은 대화 하나로 묶어 모두에 답하는 것이 좋다.
  - 기한 `embedded.local_network_check_timeout`은 판정을 시작한 때부터 센다. blocking 큐에서 기다린 시간도 든다.
  - 콜백 구현은 그 `TastyNet`을 약한 참조로 쥔다. 강하게 쥐면 `TastyNet` → 커넥터 → 콜백 → `TastyNet`이 돌아 어느 쪽도 풀리지 않는다.
  - 생성 Kotlin의 콜백 래퍼는 `kotlin.Exception`만 잡는다. 앱은 `allow` 안에서 `Throwable`을 다 잡아 `false`를 돌려준다. `Exception`이 아닌 `Throwable`이 빠져나간 뒤의 동작은 확인하지 않았다(확인 필요).
  - iOS 앱도 같은 콜백을 받고 자기 지역망 권한 흐름에 쓸 수 있다. `LocalNetworkBlocked`는 Android에서만 온다.
  - 시험은 아래 "바인딩 API (2단계, SSH)"의 지역망 판정 행에 있다.

## 앱 수명

모바일 OS는 앱이 백그라운드에 들어가면 곧 실행을 멈추고 소켓을 끊을 수 있고, Wi-Fi와 셀룰러가 바뀌면 로컬 주소가 바뀐다. 라이브러리는 OS 이벤트를 직접 듣지 않는다(플랫폼 API가 앱 쪽에 있다). 앱이 이벤트를 라이브러리에 알린다.

### 앱이 알리는 API

```text
enum AppEvent { Foreground, Background, NetworkChanged, NetworkLost }

P2pEndpoint::app_event(AppEvent)      // tasty-net-p2p
ConnectionTable::app_event(AppEvent)  // tasty-net-transport (SSH 터널, Redialer)
TastyNet::app_event(AppEvent)         // tasty-net-ffi: 위 둘에 차례로 넘긴다
```

- `AppEvent`는 `tasty-net-p2p`가 정의하고 transport가 feature `p2p`일 때 다시 내보낸다(`P2pCloseReason`과 같은 방식, [크레이트 구성](crates.md#p2p-크레이트-격리)).
- 이벤트는 연결 목록과 P2P 상태 기계의 전이 원인(`app_background`, `app_foreground`, `network_changed`, `network_lost`, 붙들기의 `background_hold`·`background_hold_released`, 설정 바뀜의 `setting_changed`)으로 기록된다.
- 데스크톱 소비자는 부르지 않아도 된다. 부르지 않으면 지금의 동작 그대로다.
- 이 API의 구현은 후속 작업이다. P2P 상태 기계에 아래 `Paused` 상태와 전이를 더하는 일, [P2P](p2p.md#상태-기계) 표를 고치는 일도 그 작업이 한다.

### 이벤트 처리 규칙

- 이벤트는 들어온 순서대로 두 값을 바꾼다: 앞·뒤(`Foreground`·`Background`), 망 있음·없음(`NetworkChanged`는 있음, `NetworkLost`는 없음). 처음 값은 앞·망 있음이다. 같은 값이 다시 오면 값은 그대로이고, `NetworkChanged`만은 값이 같아도 "망 바뀜" 처리를 한다.
- endpoint는 이벤트마다 두 값과 붙들기 값 하나로 목표를 다시 계산한다. 목표가 "등록"인 조건은 `망 있음 && (앞 || lifecycle.background_registration = keep || 붙들기)`이고, 아니면 "멈춤"이다. 늦게 온 `NetworkChanged`가 백그라운드에서 등록을 다시 켜지 않는 것은 이 규칙 때문이다.
- 붙들기 값은 transport가 준다. p2p는 어느 대상이 `home`인지 모르기 때문이다(`home`은 transport의 연결 옵션이다). transport는 `home` 표시가 있는 P2P 대상이 하나라도 있고 `lifecycle.home_background = keep`일 때 `P2pEndpoint::hold_background_registration(true)`를, 그 조건이 풀리면 `false`를 부른다. 처음 값은 `false`다. 이 호출도 이벤트처럼 목표를 다시 계산하고, 전이 원인은 `background_hold`(켜짐)·`background_hold_released`(꺼짐)다.
- 전이는 목표로 정한다. 아래 표의 원인은 모두 "그 이벤트 뒤 다시 계산한 목표"로 걸러진다: 목표가 "멈춤"인 동안에는 어떤 원인으로도 `Connecting`·`Backoff`로 가지 않고(재시도할 오류도 `Paused`로 간다), 목표가 "등록"인 동안에는 `Paused`로 가지 않는다. 실행 중에 `lifecycle.background_registration`이 어느 방향으로 바뀌든 목표를 다시 계산하고 그 목표의 기존 행을 따른다(원인 `setting_changed`).
- 예정된 닫기: `Registered`에서 목표가 "멈춤"이 되면(`app_background`, `background_hold_released`, `setting_changed`) 바로 닫지 않고 `lifecycle.background_grace` 뒤로 닫기를 예약한다(`network_lost`는 예약 없이 바로 `Paused`). 예약이 끝나기 전에 목표가 다시 "등록"이 되면(`app_foreground`, `background_hold`, 설정 바뀜) 예약을 취소한다. endpoint는 `Registered` 그대로이고 이력에는 취소한 원인만 남는다. 예약이 끝나는 때에 목표를 한 번 더 보고, 그때도 "멈춤"일 때만 닫는다.

### endpoint 상태 (p2p.md에 더할 것)

| 전이 | 원인(그 뒤 목표) |
|---|---|
| `Registered` → `Paused` | 예약한 닫기가 끝남(목표 "멈춤", 서버 연결을 코드 0으로 닫음), `network_lost`(바로) |
| `Registered`(닫기 예약 중, 목표 "멈춤") → `Paused` | 조정 연결이 예약보다 먼저 끊김(`idle_timeout`, `io` 등 P2P 정본이 `Backoff`로 보내는 원인). 목표가 "멈춤"이므로 `Backoff`로 가지 않는다. 예약을 지우고 backoff 대기도 만들지 않는다. 원인은 끊긴 원인 그대로 남긴다. `Stopped`로 가는 재시도하지 않는 원인(`superseded`·`access_denied` 등)은 P2P 정본 그대로 `Stopped`다 |
| `Registered`(닫기 예약 중, 목표 "멈춤") → `Paused` | `network_changed`. 옛 망의 조정 연결을 예약 끝까지 둘 까닭이 없으므로 예약을 지우고 바로 코드 0으로 닫는다. 다시 등록은 목표가 "등록"이 될 때(`Paused → Connecting`)다 |
| `Connecting`·`Backoff` → `Paused` | `app_background`, `background_hold_released`, `setting_changed`, `network_lost`(모두 목표 "멈춤"일 때, 바로). 하던 시도와 backoff 대기를 멈춘다 |
| `Paused` → `Connecting` | `app_foreground`, `background_hold`, `network_changed`, `setting_changed`(목표 "등록"일 때). backoff 시도 번호를 1로 되돌린다. `network_lost` 뒤 망이 없으면 `app_foreground`로도 나가지 않는다 |
| `Backoff` → `Connecting` | `network_changed`(목표 "등록"일 때, 대기를 끝내고 바로, 시도 번호 1). 목표가 "멈춤"이면 위 `Paused` 행이다 |
| `Registered` → `Connecting` | `network_changed`(목표 "등록"일 때, 아래 "망 바뀜") |

- `Paused`가 싣는 값: 원인, 멈춘 시각. 소켓 `L`은 닫지 않는다(P2P를 끄는 것이 아니다).

### 망 바뀜 (`NetworkChanged`)

P2P 정본의 흐름 번호([P2P 흐름](p2p.md#흐름))로 적는다.

| 상태 | 하는 일 |
|---|---|
| `Registered` | 목표가 "등록"이면 조정 연결(서버와의 QUIC 연결)을 코드 0(`closed`)으로 닫고 backoff 없이 흐름 1~4(흐름 14와 같다, 시도 번호 1)를 한다. 옛 연결은 로컬에서 먼저 닫고 퇴역시킨다. 옛 경로가 이미 죽어 CLOSE가 서버에 가지 않으면 서버는 새 등록 때 옛 연결에 `superseded`(코드 2)를 보낼 수 있다([rendezvous](rendezvous.md#메시지-표)). 퇴역한 조정 연결에서 오는 종료는 원인과 관계없이 endpoint 전이에 반영하지 않으므로, 그 `superseded`가 endpoint를 `Stopped`로 보내지 않는다. 서버는 등록 제거를 연결로 가려서 하므로 새 등록은 지워지지 않는다. 조정 연결이 새 망에서 살아 있는지 판정하지 않고 늘 다시 맺는다. 근거: rendezvous 프로토콜에는 등록 뒤 서버가 답하는 요청이 없어(흐름 4 `nat_report`도 응답이 없다) 새 망으로 보낸 것이 전달됐다는 증거를 받을 수 없다. quinn `Connection`에는 ping API가 없고, `Connection::stats()`의 `udp_rx.datagrams`는 패킷 인증 전에 늘고 같은 연결의 아무 패킷이나 세므로 증거가 아니다. 흐름 3(STUN)은 조정 연결 밖이다. 다시 맺는 비용은 QUIC handshake와 `hello`·`welcome` 한 번이고 망 바뀜은 드물다 목표가 "멈춤"(닫기 예약 중)이면 위 전이 표의 `network_changed` → `Paused` 행대로 바로 닫고 다시 맺지 않는다 |
| `Connecting` | 하던 시도를 그대로 둔다(새 망에서 흐름 1부터 하고 있다) |
| `Backoff`·`Paused` | 위 전이 표대로 흐름 1~4를 한다 |

- 소켓 `L`은 다시 열지 않는다. wildcard 바인딩이면 새 망에서도 같은 소켓으로 보낼 수 있다. 보내기가 io 오류로 실패하면 기존 `Registered → Backoff`(`io`) 규칙을 탄다.
- 진행 중인 펀칭(`Requesting`~`Handshaking`)은 원인 `network_changed`로 끝낸다. A는 남은 시도가 있으면 `RetryWait`, B는 `Closed`다. 옛 망의 후보로 프로브를 보내지 않기 위해서다.
- 새 펀칭(흐름 6)은 새 망의 흐름 4(`nat_report`)가 끝난 뒤에만 시작한다. 그 전에 온 연결 요청은 흐름 4가 끝날 때까지 기다린다.
- `Connected` P2P 연결은 `lifecycle.p2p_on_network_change`를 따른다. `reconnect`(기본)면 원인 `network_changed`로 닫고 transport가 위 조건(새 `nat_report` 뒤)에서 새 펀칭으로 다시 맺는다. `keep`이면 [주소 바뀜](p2p.md#주소-바뀜-quic-경로-이동) 규칙에 맡긴다.
- 그 규칙과의 관계: 그 규칙은 OS 알림이 없을 때의 동작이다(A 쪽 재매핑은 QUIC 경로 이동, B 쪽 재매핑은 idle timeout 뒤 새 펀칭). 모바일에서 망이 바뀌면 NAT 매핑도 바뀌고, 상대 NAT의 필터가 새 주소를 막으면 경로 이동도 실패한다. 그래서 OS가 알려 준 망 바뀜에는 idle timeout(기본 45 s)을 기다리지 않고 바로 다시 맺는 것을 기본으로 둔다.

### SSH 터널과 `Redialer`

| 이벤트 | 동작 |
|---|---|
| `Background` | 아래 재연결 조건이 거짓이 된 대상의 대기 중인 재연결을 멈춘다. 열린 터널은 그대로 둔다 |
| `Foreground` | 재연결 조건이 참이 된 대상의 멈춘 재연결을 바로 한 번 시도하고 backoff를 처음 간격으로 되돌린다(망이 없으면 시도하지 않는다) |
| `NetworkChanged` | `lifecycle.ssh_on_network_change = reconnect`(기본)면 SSH 터널(내장 세션 포함)을 원인 `network_changed`로 닫는다. 재연결 조건이 참인 대상만 `Redialer`가 바로 다시 걸고, 거짓인 대상은 조건이 참이 될 때(`Foreground` 등)까지 기다린다. `keep`이면 keepalive가 끊김을 본다 |
| `NetworkLost` | 재연결 대기를 멈추고 `give_up_after` 시계도 멈춘다. 다음 `NetworkChanged`에서 다시 시작한다 |

- 재연결 조건: `Redialer`는 대상마다 `망 있음 && (앞 || lifecycle.background_redial = keep || (그 대상이 home && lifecycle.home_background = keep))`일 때만 시도한다. 두 값(앞·뒤, 망 있음·없음)은 위 "이벤트 처리 규칙"의 값과 같다. 그래서 P2P 등록과 SSH 재연결이 같은 이벤트에 같은 방향으로 움직이고, `home` 대상만 다르게 남길 수 있다.
- 홈 서버 연결: 앱이 늘 붙어 있으려는 대상(보통 사용자의 데스크톱 tasty)을 연결 옵션 `ConnectOptions::home(true)`로 표시한다. `lifecycle.home_background = keep`이면 백그라운드에서도 그 대상의 재연결을 이어 가고(위 조건), 그 대상이 P2P면 transport가 붙들기(`hold_background_registration(true)`)로 P2P 등록도 유지한다. 실제로 이어지는지는 OS가 앱 실행을 허락하는지(Android 포그라운드 서비스 등)에 달렸고, 그 허가는 앱의 몫이다. 기본 `pause`는 다른 대상과 같다.

### 수명 설정값

[크레이트 구성](crates.md#설정값-규칙)을 따른다. p2p 쪽 키는 `P2pSettings`, transport 쪽 키는 `ConnectionTableConfig`·`RedialerConfig`로 받고 같은 방식으로 조회된다. 키마다 한 크레이트만 갖는다. 구현 작업이 [P2P](p2p.md#설정값)·[전송 추상화](transport.md#보관-상한과-재연결-도우미) 표로 옮긴다(그 전에는 이 표가 정본이다).

| 키 | 크레이트 | 기본 | 범위 | 근거 |
|---|---|---|---|---|
| `lifecycle.background_registration` | p2p | `pause` | `pause`·`keep` | 백그라운드 앱은 곧 멈추므로 등록을 붙들어 둘 수 없다. 멈춘 기기의 등록은 서버 `idle_timeout`(기본 45 s)까지 남고, 그동안 이 기기로 온 펀칭은 서버 `offer_timeout` 뒤 `not_found`로 끝난다([rendezvous](rendezvous.md#서버-상태)). 코드 0(`closed`, 기기가 P2P를 끔)으로 먼저 닫으면 등록이 바로 지워지고 원인이 연결 정보에 남는다 |
| `lifecycle.background_grace` | p2p | 10 s | 0 s ~ 10 min | 앱 전환처럼 곧 돌아오는 경우에 등록을 다시 하지 않게 한다. OS가 백그라운드 앱에 실행을 허락하는 시간이 얼마인지는 확인하지 않음. 그보다 짧게 두어야 닫기가 실제로 나간다. 펀칭 실험(P1) 때 기기에서 다시 본다 |
| `lifecycle.p2p_on_network_change` | p2p | `reconnect` | `reconnect`·`keep` | 위 "망 바뀜" |
| `lifecycle.ssh_on_network_change` | transport | `reconnect` | `reconnect`·`keep` | SSH 터널은 TCP라 로컬 주소가 바뀌면 이어지지 않는다. keepalive가 끊김을 볼 때까지(`ssh.server_alive_interval × ssh.server_alive_count_max`) 기다리지 않는다 |
| `lifecycle.background_redial` | transport | `pause` | `pause`·`keep` | 실행이 멈출 앱에서 backoff 시도를 쓰지 않고, 복귀 때 바로 시도한다 |
| `lifecycle.home_background` | transport | `pause` | `pause`·`keep` | OS 허가가 앱 몫이라 기본은 다른 대상과 같다 |

## 바인딩 층

### 위치: tasty-network 안의 `tasty-net-ffi`

바인딩 크레이트는 이 레포 안 `tasty-net-ffi`에 두고 Kotlin·Swift 생성(`uniffi-bindgen` 실행과 생성물)은 앱 레포(tasty-android 등)에서 한다. 링크 방식은 tasty-android의 요구에 맞춰 정했다.

- 앱은 자기 cdylib(`tasty-mobile-core`) 하나에 `tasty-net-ffi`를 rlib으로 링크해 `.so` 하나로 싣는다. `tasty-net-ffi`를 따로 cdylib으로 싣지 않는다.
- Kotlin 생성은 앱 레포의 Gradle 작업이 그 최종 `.so`를 입력으로 라이브러리 모드로 한다. 그래서 한 번의 생성으로 앱의 UniFFI export와 `tasty-net-ffi`의 export가 함께 나온다.
- 판정 기준: 앱·네트워크 양쪽 export가 최종 `.so`에 남아 생성 Kotlin에서 호출된다, 모든 UniFFI 크레이트와 생성기가 같은 판, 모든 tasty-network 의존이 같은 rev, 최종 Android 의존 그래프에서 `system-ssh`가 꺼져 있다. 다른 프로그램 실행 금지는 tasty-network 크레이트에만 적용되고 앱 자신의 코드(로컬 터미널 PTY 등)는 대상이 아니다.

근거:

1. FFI 레코드와 오류 enum은 코어 크레이트의 공개 타입을 옮긴 것이다. 같은 workspace에 있으면 코어 API가 바뀌는 커밋에서 FFI 변환도 함께 고쳐지고, 고치지 않으면 이 레포의 clippy·test가 바로 막는다. 앱 레포에 두면 그 깨짐을 앱 레포가 다음에 판을 올릴 때에야 안다.
2. 모바일 cross check와 `no-process-spawn`이 ffi를 포함한 의존 그래프 전체를 이 레포의 CI에서 본다. ffi가 다른 레포에 있으면 ffi가 켜는 feature 조합(`embedded-ssh`만)을 이 레포가 검사할 수 없다.
3. `uniffi` 판은 Rust 쪽 scaffolding(이 레포)과 생성기(앱 레포), 그리고 앱의 cdylib에 함께 링크되는 다른 UniFFI 크레이트가 모두 같아야 한다. 두 레포가 같은 판을 쓰고, 이 레포가 그 판을 정확히 고정해 기록한다. 판은 앱과 같은 판이다(아래 "크레이트"의 UniFFI 판).
4. 생성물(Kotlin·Swift 소스)과 그것을 묶는 빌드(Gradle의 cargo-ndk, AAR, Xcode)는 앱의 빌드 체계에 붙어 있다. 앱 레포가 생성하면 앱 빌드가 쓰는 판과 생성물이 늘 같다.
5. 이 레포는 공개 레포이고 앱 쪽 구성은 이 레포의 범위가 아니다.

추천과 다르게 볼 근거로 확인한 것:

- 생성을 앱 레포만 하면, 이 레포의 변경이 UniFFI 생성 단계에서만 드러나는 오류(이름 충돌, 지원하지 않는 타입, Kotlin 예약어)를 앱 레포가 판을 올릴 때에야 본다. 그래서 이 레포도 생성 검사를 갖는다. 생성은 하되 결과는 버리고 커밋하지 않는다(아래 표의 "생성 검사"). 위치를 바꿀 근거는 아니고 검사를 하나 더하는 근거다.
- iOS 앱 레포가 없다(사용자 결정 "구조만"). Swift 생성물을 쓸 곳이 없으므로 Swift는 이 레포의 생성 검사까지만 한다.
- 앱 레포가 둘 이상(tasty-android, 나중의 iOS)이면 각자 생성한다. 생성 명령과 판이 같으므로 결과도 같다.

### 경계

| 이 레포(tasty-network)가 갖는 것 | 앱 레포(tasty-android 등)가 갖는 것 |
|---|---|
| `crates/tasty-net-ffi`: proc-macro 정의(`uniffi::setup_scaffolding!`, `#[uniffi::export]`, `#[derive(uniffi::Record, uniffi::Enum, uniffi::Error, uniffi::Object)]`). UDL 파일은 두지 않는다 | `uniffi-bindgen generate` 실행과 생성된 Kotlin·Swift 소스(생성물을 앱 레포에 커밋할지는 앱 레포가 정한다) |
| `uniffi` 정확한 판 고정과 기록, `uniffi.toml`(Kotlin 패키지 이름, Swift 모듈 이름) | 그 판의 생성기를 쓰는 Gradle 작업(라이브러리 모드, 앱 cdylib의 `.so`를 입력으로), 앱 쪽 UniFFI 크레이트를 같은 판으로 맞추기 |
| FFI 레코드·오류 enum·객체와 코어 타입 사이 변환, Rust 쪽 FFI 시험 | Rust 라이브러리 빌드(cargo-ndk 등, target별 `.so`), AAR·APK 묶기, 앱 서명 |
| `crate-type = ["lib", "cdylib", "staticlib"]`. `lib`는 앱의 cdylib에 rlib으로 링크되는 정식 경로다(아래 "rlib 링크 계약"). `cdylib`·`staticlib`은 이 레포의 생성 검사와 앱 없이 쓰는 경우용 | 앱 cdylib(`tasty-mobile-core`)이 `tasty-net-ffi`에 의존하고 링크하는 일, 앱 수명 이벤트를 `TastyNet::app_event`로 넘기는 코드, `SshPrompt`·`PeerKeyStore`·지역망 판정 콜백 구현(권한 확인·요청), 포그라운드 서비스 |
| 모바일 cross check의 ffi 행, `no-process-spawn`, 생성 검사(호스트 라이브러리를 빌드해 Kotlin·Swift를 임시 폴더에 생성하고 성공만 본다) | 앱 저장소의 기기 키 디렉터리를 `TastyNetConfig.key_dir`로, SSH 폴더를 `TastyNet::new_with_ssh`의 `SshSetup.home`(필수)·`ssh_dir`(선택)로 주는 일 |
| 바인딩 API 문서(생성되는 문서 주석) | 앱의 라이선스 고지(OpenSSH, MPL-2.0 UniFFI 런타임) |

### 크레이트

- 의존(`Cargo.toml`), 1단계(2026-11-28):
  - `tasty-net-transport = { path, default-features = false }`(SSH 없음)
  - `tasty-net-p2p`, `tasty-net-identity`, `tasty-net-frame`(프레임 tag·읽기 실패 분류를 옮긴다)
  - `uniffi = { version = "=0.32.2", default-features = false }`. 기본 feature `cargo-metadata`는 생성기 몫이고 `cargo_metadata`(다른 프로그램으로 `cargo`를 부른다)를 들이므로 끈다. 이 조합의 UniFFI 런타임 의존은 `uniffi_core`·`anyhow`·`static_assertions`이고 나머지(`uniffi_macros`·`uniffi_meta`·`uniffi_pipeline` 등)는 proc-macro 쪽이다
  - 2단계 앞부분(SSH 바인딩)이 더했다: `tasty-net-transport`의 `features = ["embedded-ssh"]`, `tasty-net-ssh = { path, default-features = false, features = ["embedded-ssh"] }`(`SshConnector`·`SshSettings`·`SshTarget`·`SshPrompt`·exec·SFTP 타입). 토폴로지 바인딩 때 `tasty-net-topology`를 더한다
  - transport feature `p2p` 분리(2026-12-01)가 transport 줄에 `"p2p"`를 더했다. 지금 줄은 `tasty-net-transport = { path, default-features = false, features = ["embedded-ssh", "p2p"] }`다(P2P 어댑터가 바인딩의 attach 경로다)

  ffi 자신은 feature가 없다. 모바일 cross check가 ffi를 `-p tasty-net-ffi`로 빌드하면 resolver 3이 이 크레이트가 켠 feature만 쓰므로 `system-ssh`는 들어오지 않는다(의존 쪽 검사가 확인한다).
- 순서: 1단계는 내장 백엔드(M4)보다 먼저, develop에 Rust API가 있는 만큼만 낸다. SSH 쪽 표면은 아래 "바인딩 API (2단계, SSH)"다. 1단계 표면은 SSH가 더해져도 바뀌지 않게 잡았다: attach·request를 여는 객체(`AttachLink`·`RequestChannel`)와 오류 enum(`HandshakeFailure`)은 경로와 무관하고, SSH 경로는 여는 메서드와 오류 변형을 더하는 것으로 들어온다.
- 다른 크레이트는 UniFFI에 의존하지 않는다. FFI용 타입은 이 크레이트가 따로 정의하고 코어 타입에서 옮긴다(코어 크레이트의 공개 API가 FFI 제약을 따르지 않게 한다).
- unsafe: [크레이트 구성](crates.md#unsafe-규칙)의 `deny(unsafe_code)` 분류다. UniFFI 0.32.2 매크로가 만드는 `#[unsafe(no_mangle)] extern "C"` 함수는 그 규칙에 걸리지 않아 허용 자리를 두지 않았다(`cargo check`·clippy에서 확인, 2026-11-28). 손으로 쓴 `unsafe`는 0건이다.
- UniFFI 판: `=0.32.2`로 고정한다(2026-11-28). 근거: 앱과 같은 판을 쓴다(앱은 0.32). 같은 날 crates.io 판 목록은 0.33.0(2026-11-25 게시, 게시 3일)과 0.32.2(2026-09-23 게시, 66일)이고 둘 다 yank되지 않았다. 0.33.0은 게시 2주가 지나지 않아 [게시 2주 규칙](versioning.md#새-판-게시-2주-규칙)에 걸리므로(2026-12-09에 2주) 0.32의 마지막 판을 고른다. 라이선스 MPL-2.0(`deny.toml` 허용), `rust-version`은 선언하지 않아 workspace 최솟값(1.89)을 바꾸지 않는다. 판을 0.33으로 올리면 앱과 함께 올린다. 생성 명령(0.32.2 `uniffi-bindgen generate`): 입력이 라이브러리 파일이면 라이브러리 모드로 읽고 `--library` 플래그는 deprecated다(`uniffi` 0.32.2 `src/cli/uniffi_bindgen.rs`). 이 레포의 생성 검사는 `generate --language kotlin --language swift --no-format --out-dir <임시 폴더> <라이브러리>`다. `--no-format`은 생성기가 `ktlint`를 다른 프로그램으로 부르지 않게 한다.
- Kotlin 패키지 이름(android 요구 #12): `uniffi.tasty_net`으로 정해 `crates/tasty-net-ffi/uniffi.toml`의 `[bindings.kotlin] package_name`에 적는다. UniFFI 0.32.2의 기본값(`uniffi.<네임스페이스>`, `uniffi_bindgen` 0.32.2 `src/bindings/kotlin/mod.rs:94`–`:96`)과 같은 값을 명시해 네임스페이스가 바뀌어도 패키지가 따라 바뀌지 않게 한다. Swift 모듈 이름도 같은 이유로 기본값(네임스페이스, `src/bindings/swift/mod.rs:221`–`:223`)과 같은 `tasty_net`을 `[bindings.swift] module_name`에 적는다. 라이브러리 모드는 크레이트마다 `cargo metadata`로 찾은 그 크레이트 루트의 `uniffi.toml`을 읽으므로(`src/cargo_metadata.rs:34`, `src/bindgen_paths.rs:83`–`:86`) 앱은 덮어쓸 필요가 없다. 앱이 바꾸고 싶으면 생성 명령의 `--config <파일>`에 `[crates.tasty_net_ffi]` 표를 두면 크레이트의 `uniffi.toml`보다 이긴다(`src/global_config.rs:101`–`:118`). 이 레포의 생성 검사가 패키지 줄(`package uniffi.tasty_net`)을 본다.
- 그 `uniffi.toml`에 `cdylib_name`은 두지 않는다. 병합된 Kotlin 설정(앱 `--config`의 `[defaults]`, 이 레포의 `uniffi.toml`, 앱 `--config`의 `[crates.<크레이트>]` 순으로 뒤가 이긴다)에 `cdylib_name`이 없으면 라이브러리 모드는 입력으로 준 라이브러리 파일 이름(앞의 `lib`를 뗀 이름, 앱의 `tasty_mobile_core`)을 생성 Kotlin이 싣는 이름으로 쓴다(0.32.2 `src/bindings/kotlin/mod.rs:31`·`:97`–`:101`, `src/loader.rs:247`–`:272`). 어느 층이든 값을 넣으면 그 값이 쓰이고, 그 값이 앱 라이브러리 이름과 같을 때만 같은 라이브러리를 싣는다. 앱 설정으로 넣는 것은 앱의 몫이다. 이 레포의 생성 검사가 두 네임스페이스의 Kotlin이 모두 입력 라이브러리 이름을 싣는지 본다.

### rlib 링크 계약

`tasty-net-ffi`는 다른 크레이트의 cdylib에 rlib으로 링크돼도 그대로 동작해야 한다.

- 네임스페이스: `uniffi::setup_scaffolding!("tasty_net")`처럼 네임스페이스를 이름으로 준다. 앱 크레이트는 자기 네임스페이스를 쓴다. UniFFI가 만드는 C 심벌은 크레이트 이름이 들어간 이름(`uniffi_<크레이트>_fn_…`)이라 같은 `.so` 안에서 겹치지 않는다. 앱 쪽 크레이트 이름이나 네임스페이스가 `tasty_net`과 같으면 안 된다는 것을 앱 레포에 알린다.
- 전역 상태: `tasty-net-ffi`는 프로세스 전역 초기화(전역 로거 설치, 전역 tokio 런타임, `#[no_mangle]` 진입점 손수 정의)를 하지 않는다. 런타임은 `TastyNet` 객체가 소유하고, SFTP 업로드의 스레드는 `SftpWriter` 객체가 소유한다. 그래서 한 `.so` 안의 다른 크레이트와 전역을 두고 다투지 않는다.
- 링크 유지: 앱 크레이트가 `tasty-net-ffi`의 항목을 하나도 쓰지 않으면 rlib이 링크되지 않아 export가 빠진다(2018 판부터 소스에서 쓰지 않은 `--extern` 크레이트는 싣지 않는다). 앱은 크레이트 루트에 `use tasty_net_ffi as _;` 한 줄을 둔다. 이 레포의 시험 cdylib이 같은 줄로 두 크레이트의 export를 함께 싣는다. 그 줄이 없을 때 export가 빠지는지는 시험하지 않았다.
- 쓰이지 않는 사본: `crate-type`에 `cdylib`이 있어 앱이 `tasty-net-ffi`를 rlib으로 링크해도 cargo가 이 크레이트의 cdylib(`libtasty_net_ffi-<해시>.so`)을 따로 만든다. 앱의 `.so`는 그 파일을 쓰지 않는다. Android에서는 cargo-ndk가 그 파일을 `-o` 출력 폴더에도 놓는다. 그래서 앱의 패키징이 그 출력 폴더를 통째로 실으면 쓰이지 않는 사본이 APK·AAR에 함께 들어간다. 앱은 자기 cdylib 하나만 싣도록 거른다.
- 시험: 시험용 cdylib 크레이트 `tasty-net-ffi-link-test`(`crates/tasty-net-ffi/link-test`, `publish = false`, 네임스페이스 `tasty_link_test`의 export 하나, 고정판 생성기 바이너리 `uniffi-bindgen`)가 `tasty-net-ffi`를 rlib으로 링크한다. 검사 단계 `ffi-bindgen`(`scripts/check.sh ffi-bindgen`, `scripts/check-ffi-bindgen.sh`)이 그 라이브러리 하나에서 라이브러리 모드로 Kotlin·Swift를 만들고, 두 네임스페이스의 파일이 모두 생기는지, 두 Kotlin이 모두 입력 라이브러리 이름을 싣는지, `P2pSetup`의 Kotlin `toString()`이 Rust `Debug`를 부르는지, 라이브러리의 동적 심벌 표에 두 크레이트의 export(`uniffi_tasty_net_ffi_fn_…`, `uniffi_tasty_net_ffi_link_test_fn_…`)가 정의되어 있는지 본다. `nm`으로 정의된 동적 심벌만 읽고(Linux `nm -D --defined-only`, macOS `nm -gU`), 접두 뒤가 소문자·숫자·밑줄인 함수 심벌(`T`)만 센다. 이름 일부만 맞는 줄과 미정의 참조는 세지 않고, 크레이트마다 정해 둔 심벌이 꼭 있어야 한다(목록은 `scripts/check-ffi-bindgen.sh`). `nm`이 없으면 건너뛰지 않고 실패한다. 생성 검사와 같은 단계다. 같은 단계가 생성 Kotlin을 고정 판 kotlinc로 컴파일하고, macOS 전용 단계 `ffi-swift`가 생성 Swift를 `swiftc -typecheck`한다. 그래서 변형·필드 이름이 Kotlin·Swift 내장 이름과 부딪치면 앱 빌드 전에 이 레포의 검사에서 실패한다([CI](../dev-guide/ci.md#바인딩-생성-검사)). 앱 쪽 크레이트 이름이나 네임스페이스가 `tasty_net`·`tasty_net_ffi`와 같으면 심벌과 Kotlin 패키지가 겹친다.

### API 원칙

- 동기 API: 코어 API가 동기이므로 FFI 함수도 동기로 내보낸다. 막히는 호출(연결, 읽기, exec 대기, SFTP 읽기·쓰기)은 앱이 UI 스레드가 아닌 스레드에서 부른다. 생성된 문서 주석에 적는다. UniFFI의 async 내보내기는 쓰지 않는다(코어에 async API가 생기면 다시 본다).
- FFI가 띄우는 스레드: SFTP 업로드마다 하나다. 코어 `upload`는 부른 스레드에서 `Read`를 끝까지 읽는데 앱은 그런 스트림을 넘길 수 없어, `SftpWriter`가 업로드를 자기 스레드에서 돌리고 앱의 조각을 하나씩 건넨다. 조각을 쌓아 두지 않는다. 스레드는 `finish`·`abort`·실패나 그 세션의 `SftpSession::force_close()`로 끝나고, 그 전에 객체를 놓으면 취소돼 끝난다.
- 이벤트 전달: 끌어오기 방식이다. `EventStream::next(timeout) -> Option<Event>`(막히는 호출)를 앱이 자기 스레드에서 돌린다. 코어의 `events()` 큐와 `Lagged{dropped}` 규칙을 그대로 쓴다. 앱이 부른 연결 시도가 시작하지 않은 콜백은 없다(콜백은 앱이 부른 연결 시도가 연다). 이벤트를 알리려고 앱 코드를 부르는 콜백은 두지 않는다(앱 런타임 스레드 규칙과 재진입 문제를 피한다).
- 콜백이 필요한 세 곳: 모두 앱이 부른 연결 시도 안에서만 불린다. 라이브러리 스레드가 앞의 호출과 무관하게 앱 코드를 부르는 일은 없다.
  - 연결 도중 사용자 답이 필요한 `SshPrompt`(passphrase, 비밀번호, keyboard-interactive, `StrictHostKeyChecking ask`)는 UniFFI의 callback interface로 받는다. 내장 런타임의 blocking 스레드(라이브러리 스레드)에서 불리고, 그동안 여는 호출은 보통 막혀 있다. 앱은 UI 스레드로 넘겨 답을 받는다. 답을 기다리는 시간은 `embedded.prompt_timeout`이다([SSH 설정값](ssh-backends.md#설정값)). 여는 호출이 취소·`prompt_timeout`·exec 기한으로 먼저 돌아와도 이미 불린 콜백은 앱이 돌아올 때까지 남는다. 늦은 답은 버려지고, 앱에 "질문이 끝났다"를 알리는 길은 없다(알려진 한계). 취소가 듣는 범위는 단계마다 다르다(아래 "바인딩 API (2단계, SSH)"의 취소 표).
  - 상대 기기 키 신뢰 저장소 `PeerKeyStore`(아래 "android 요구의 자리" #7b).
  - 지역망 판정 `LocalNetworkCheck`(위 [직접 LAN 연결](#직접-lan-연결-android-지역망-권한), #14). `SshPrompt`처럼 내장 런타임의 blocking 작업자(라이브러리 스레드)에서 불리고, 그동안 여는 호출은 막혀 있다. 앱은 UI 스레드로 넘겨 권한 대화를 띄우고 답을 돌려준다. 답을 기다리는 시간은 `embedded.local_network_check_timeout`이고([SSH 설정값](ssh-backends.md#설정값)), 넘으면 거절이다. 여는 호출이 취소·기한으로 먼저 돌아오거나 `TastyNet`이 풀려도 이미 불린 콜백은 앱이 돌아올 때까지 남는다. 늦은 답은 버려진다. 앱이 던진 예외는 거절이 되고, 그 글은 FFI의 공개 오류·레코드와 라이브러리 로그에 싣지 않는다. 앱에 "판정이 끝났다"를 알리는 길은 없다(`SshPrompt`와 같은 알려진 한계).
- 오류 변환: 코어 오류 enum마다 같은 변형을 가진 FFI 오류 enum(`#[derive(uniffi::Error)]`)으로 옮긴다. 변형 이름이 앱의 i18n 키 분기에 쓰이고, 메시지는 코어의 영어 `Display`다([크레이트 구성](crates.md#오류-규칙)). 문자열 비교로 분기하는 일이 없게 한다.
  - 표시 문구: FFI 오류의 `Display`는 그 오류가 온 코어 오류의 영어 문장이고, 원문 I/O 오류의 글을 덧붙이지 않는다. 코어 문장이 고정이고 I/O 오류가 그 원인일 뿐이면(`HandshakeError::Io`, `ConnectError::Io`, `HandshakeError::Store`, `RequestError::Io`, P2P 경로의 I/O) FFI 문장도 그 고정 문장이고, I/O 글은 `detail` 필드에만 남는다. `open_attach`·`open_request`의 P2P 실패(`P2pConnect`·`P2pTimedOut`·`P2pIo`·`P2pUnavailable`)는 모두 코어 `ConnectError::P2p`에서 오므로 문장은 그 고정 문장(`the P2P connection could not be made`) 하나이고, 갈래와 상세는 변형마다 다음 필드에 남는다: `P2pConnect`는 `failure`(`P2pConnectFailure`)와 `detail`(안쪽 `P2pConnectError`의 문장), `P2pTimedOut`은 필드 없이 변형 자체, `P2pIo`는 `detail`(I/O 오류의 글), `P2pUnavailable`은 `kind`(`P2pFailureKind`)와 `detail`(코어 `P2pError`의 문장 전체). 시험이 이 오류들의 FFI 문장을 코어 문장과 대조한다(P2P는 만들 수 있는 `P2pError` 변형과 `P2pConnectError` 변형 모두).
  - Kotlin에서 이 문장은 예외의 `toString()`이다(각 오류 enum의 `#[uniffi::export(Display)]`. UniFFI 0.32.2 `uniffi_bindgen` `src/bindings/kotlin/templates/macros.kt:188`–`:195`의 `uniffi_trait_impls`가 `toString()`을 Rust `Display`로 만든다). 예외의 `message`는 다르다. 0.32.2의 Kotlin 오류 템플릿(`src/bindings/kotlin/templates/ErrorTemplate.kt:37`–`:38`)은 필드가 있는 변형의 `message`를 `필드=값` 나열로 만들고, 필드가 없는 변형(`ResponseTooLarge` 등)의 `message`는 빈 문자열이다. `Display`를 export해도 `message`는 바뀌지 않는다. 그래서 앱은 사용자에게 보일 문구로 `toString()`(또는 변형별 i18n 문구)을 쓰고 `message`를 보이지 않는다. `message`와 그것을 찍는 로그에는 필드의 상세값(I/O 글, 상대가 보낸 글)이 나갈 수 있으므로 연결 토큰과 bulk 자격은 코어가 값을 만들 때 가린다(아래 "바인딩 API (1단계)"의 토큰 항목). Swift에서는 같은 문장이 `description`이다(0.32.2 `src/bindings/swift/templates/macros.swift:210`–`:221`, 오류 템플릿 `ErrorTemplate.swift:29`가 그 매크로를 부른다). Swift의 `localizedDescription`이 무엇을 보이는지는 확인하지 않았다(확인 필요). `is_retryable()`은 FFI 메서드로 함께 낸다. 코어 enum이 `#[non_exhaustive]`라서 FFI enum에는 `Other { detail }` 변형을 하나 둔다(`message`는 Kotlin 예외의 `message`와 겹친다).

### 바인딩 API (1단계)

1단계(2026-11-28)가 구현한 표면이다. 이름은 Rust 쪽 이름이고, 생성 Kotlin·Swift는 UniFFI 규칙으로 바꾼다(메서드는 camelCase, 오류 enum은 Kotlin 예외). 메서드 이름 `close`는 쓰지 않는다. 생성 Kotlin 객체가 이미 `close()`(객체 해제, `AutoCloseable`)를 갖기 때문이다. 그래서 닫기는 `force_close`·`finish`·`shutdown`이다. 막히는 호출은 모두 부른 스레드를 막는다.

| 영역 | FFI 표면 | 코어 쪽 정본 |
|---|---|---|
| 시작(#9) | `TastyNet::new(TastyNetConfig { key_dir, instance_id, caps, p2p: Option<P2pSetup { server_addr, server_key, paired_devices }>, settings: Vec<DurationSetting { key, value }> }, peer_store: Option<PeerKeyStore>)`. 키 디렉터리에서 `DeviceKey::load_or_create`로 기기 키를 만들거나 읽고, `p2p`가 있으면 P2P endpoint를 연다(키 디렉터리를 `P2pConfig::key_dir`로 준다). `device_id()`만 내고 비밀키는 내지 않는다. `shutdown()`은 P2P endpoint를 닫는다 | [기기 키·토큰](identity.md), [P2P](p2p.md#endpoint와-런타임) |
| 연결 목록(#8) | `connections() -> Vec<ConnectionRecord>`, `connection(id)`. `ConnectionRecord`는 `ConnectionInfo`의 필드를 모두 옮긴다. P2P 시도 정보는 `attempt: Option<AttemptRecord>`(시도 번호, 재시도·전체 상한·창 끝·handshake 기한까지 남은 시간, 상대 후보, handshake 주소 쌍), `Via::Rendezvous`의 NAT 판정은 `nat: Option<NatRecord { local, peer, mode }>`(`NatMappingKind`·`PunchModeKind`, 모르는 값은 `Other { code }`)다. 사유는 `ConnectionCause { kind: CauseKind, code, text, retryable }`: 앱은 `kind`로 가르고 `text`(코어 영어 `Display`)를 보이고, `retryable`은 코어 `Cause::is_retryable()`의 답이다. 쓸 수 없는 P2P endpoint의 원인은 `CauseKind::P2pUnavailable { kind: P2pFailureKind }`로 코어 `Cause::P2pUnavailable`의 갈래를 싣는다(같은 오류의 `HandshakeFailure::P2pUnavailable`과 같은 값) | [연결 목록](transport.md#연결-목록) |
| 이벤트(#8) | `events() -> EventStream`(한 `TastyNet`에 하나), `EventStream::next(timeout) -> Option<NetEvent>`. `NetEvent`는 `Changed { id, transition }`·`Removed { id }`·`Lagged { dropped }`·`Other`. 코어 `ConnectionTable::events()`는 기다리지 않고 비우는 호출이라 `next`는 `events.poll_interval`(아래 "FFI 설정값") 간격으로 다시 보며 `timeout`까지 기다린다. 기다린 시간은 호출 시작부터 세므로 시각으로 나타낼 수 없을 만큼 큰 `timeout`(`Duration::MAX` 등)도 상한을 잃지 않는다. 시험은 기다리지 않는 시계를 넣어(내부 `Clock`, 공개 API는 그대로) `Duration::MAX`에서도 남은 시간이 기다린 만큼 줄어 0에서 끝나는지 본다. 2단계 뒷부분에서 `NetEvent`에 `SshSession { event }`가 더해졌다(아래 "바인딩 API (2단계, SSH)"의 SSH 세션 목록 행) | 같다 |
| attach(#7) | `open_attach(peer_device_id, AttachOptions { holder, ext, name, peer_name }, cancel: Option<CancelHandle>) -> AttachLink`. 1단계의 경로는 P2P(`P2pTransport`) 하나다. `AttachLink`: `ordered() -> FrameChannel`, `open_bulk(ext) -> BulkChannel`, `peer() -> PeerRecord`(기기 ID, 인스턴스 ID, holder, `caps`, 전송 종류. 인스턴스 ID와 `caps`는 이 끝의 비밀을 가린 표시형이다), `has_cap(name)`(상대가 보낸 그대로의 이름으로 본다), `link_id()`, `client_id()`, `ext()`(코어 `Link::shown_ext`, 이 끝의 비밀을 가린 표시형), `force_close()`. `FrameChannel`: `read_frame() -> Frame { tag: FrameTag, payload }`, `write_frame(tag, payload)`, `half_close()`, `finish_reading()`, `finish() -> FinishResult`, `force_close()`. 읽기와 쓰기는 두 스레드에서 함께 할 수 있다. 프레임 내용은 해석하지 않는다. 수명: `AttachLink`, 그 ordered `FrameChannel`, 그 아래 `BulkChannel`과 그 `FrameChannel`이 모두 코어 링크를 함께 든다. 그래서 앱이 `AttachLink`를 먼저 놓아도(Swift는 `try net.openAttach(...).ordered()` 한 줄에서 바로 놓고, Kotlin은 수거 때 놓는다) 쓰는 채널은 끊기지 않는다. 시험은 ordered `FrameChannel`만 남긴 경우(한 줄 체인, 그리고 bulk를 연 뒤 링크·bulk 객체를 버린 경우)와 bulk의 `FrameChannel`만 남긴 경우를 따로 왕복으로 본다. 링크는 그 객체가 모두 풀리거나 `finish()`·`force_close()`가 불릴 때 끝난다. 읽기 끝: 앱이 끝으로 읽은 프레임(`Detach`, 또는 끝으로 해석한 `Control`) 뒤에 더 읽지 않으면 `finish_reading()`(코어 `ChannelReader::finish`)으로 읽기 쪽 끝을 표시한다. 그 뒤 `finish()`는 drain 상한을 기다리지 않는다. 표시한 뒤의 읽기는 `AlreadyClosed`다. `CancelHandle::cancel()`이 다른 스레드에서 여는 중인 시도를 끝낸다 | [handshake v2](handshake.md), [전송 추상화](transport.md) |
| 요청(#7+) | `open_request(peer_device_id, RequestOptions { name, peer_name }, cancel) -> RequestChannel`. `call(method, params_json, timeout) -> String`(결과 값의 JSON 문자열), `caps()`, `has_cap(name)`, `peer()`, `finish()`. 상대 `caps`는 attach 링크 쪽에도 `AttachLink::peer().caps`·`has_cap`으로 낸다. `dial_request`가 `net.request`를 열기 조건으로 보지 않으므로 첫 호출 전 확인은 앱이 한다. `finish()`: 뒤에 시작하는 호출은 `AlreadyClosed`다. 진행 중인 호출이 없으면 정상 끝(보내는 쪽을 닫고 drain 상한까지 상대 끝을 기다림)이고, 다른 스레드에서 진행 중인 호출이 있으면 채널을 바로 양방향으로 닫는다. 그 호출은 자기 timeout을 기다리지 않고 `Closed`로 돌아오고(답을 기다리던 호출도, 상대 수신 창이 차서 요청을 쓰던 중인 호출도 같다. 쓰던 중이면 코어는 쓰기 `Io`를 내지만 FFI는 `finish()` 뒤의 쓰기 실패를 `Closed { end: Other }`로 낸다), `finish()`가 돌아온 뒤에는 채널에 아무것도 보내지 않는다. 시험은 두 갈래를 잠자기 없이 맞춘다: 답 대기는 상대 처리기가 요청을 받았다는 신호 뒤에, 쓰기 대기는 P2P에서 받는 쪽 스트림 창(`quic.stream_receive_window`)을 요청보다 작게 두고 받는 쪽이 읽지 않게 한 채 호출이 채널을 잡은 뒤에 닫는다 | [요청 클라이언트](transport.md#요청-클라이언트-dialer-쪽) |
| 신뢰 저장소(#7b) | 앱이 구현하는 `PeerKeyStore`(`get(peer)`·`pin_if_absent(peer, device_id) -> PinResult`·`replace(peer, device_id)`, 실패는 `PeerStoreError::Failed { reason }`). 피어 이름은 `peer_name`, 없으면 기기 ID다. 재등록은 `TastyNet::reregister_peer(peer, device_id)`(코어 `reregister` → `replace`)뿐이다 | [기기 키·토큰](identity.md) |
| 설정 | `settings() -> Vec<SettingEntry { key, value, source }>`: 이 크레이트의 값, 연결 목록(`connections.*`), P2P endpoint의 값. 쓰기는 `TastyNetConfig.settings`로 이 크레이트의 시간 값만 받는다. 이 크레이트의 시간 값은 준 정밀도를 잃지 않게 보인다(밀리초로 나누어떨어지면 `50 ms`, 아니면 `1500 µs`나 `1000000001 ns`). 범위 밖 거절의 글도 준 값을 자르지 않고 같은 방식으로 적는다 | 각 크레이트의 설정값 표 |

오류 enum(코어 enum마다 하나, 변형 이름이 i18n 키, `Display`는 코어 영어 문장, 토큰을 싣는 변형 없음):

| FFI 오류 | 코어 | 갈래 |
|---|---|---|
| `HandshakeFailure` | `HandshakeError`와 그것이 싸는 `ConnectError`·`P2pError`를 한 enum으로 편다 | `Rejected { reason: Rejection, peer_text, ext }`, `Refused { reason }`, `PeerTooOld { evidence: TooOld }`(포트 발견의 `ConnectError::PeerTooOld`, handshake의 `PeerTooOld`, `Connect`에 싸인 앞의 것 모두), `PeerKeyMismatch { expected, got }`, `Store { detail }`(앱 저장소 오류의 원문), `Closed { reason: P2pClose }`, `P2pConnect { failure: P2pConnectFailure, detail }`(punch 취소는 `PunchCancelled { reason: PunchCancelReason }`로 서버 사유를 값으로 둔다), `ConnectIo`·`P2pTimedOut`·`P2pIo`, `P2pUnavailable { kind: P2pFailureKind, detail }`(`Disabled`·`Settings`·`NoServer`·`EndpointInUse`·`InAsyncContext`·`Closed`·`Tls`를 값으로 가른다), 이 크레이트의 `NoPath`(경로가 설정되지 않음)·`InvalidDeviceId`·`AlreadyClosed`, `Other { detail }`. `is_retryable()`은 FFI 메서드이고 코어 값의 `is_retryable()`과 같다(시험이 변형마다 대조) |
| `RequestFailure` | `RequestError` | `Remote { error_json }`, `TimedOut`, `Closed { end: ReadEnd }`, `Io`, `Protocol`, `ResponseTooLarge`, 이 크레이트의 `InvalidParams`·`AlreadyClosed`, `Other` |
| `ChannelFailure` | `ReadError`(`ReadFailure`)와 쓰기 `io::Error` | `Read { end: ReadEnd, detail }`, `Write { detail }`, `AlreadyClosed` |
| `SetupFailure` | `IdentityError`, `P2pError`(열기), 설정 거절 | `Identity { kind: IdentityFailureKind, detail }`, `P2p { kind: P2pFailureKind, detail }`(같은 기기 키의 endpoint가 이미 열린 `EndpointInUse`와 소켓·잠금 파일의 `Io`가 갈린다), `InvalidAddress`, `InvalidDeviceId`, `InvalidSetting`, `InvalidInstanceId`(빈 인스턴스 ID. 상대가 모든 handshake를 `malformed`로 거절한다. 코어 `DialConfig::new`의 `InvalidInstanceId`를 옮기고, 거절된 설정이 키를 만들지 않도록 키를 만들기 전에 같은 규칙으로 먼저 본다), `InvalidCapabilities` |

- 토큰: 1단계 경로(P2P)는 토큰을 쓰지 않는다(상대 기기 ID로 인증한다). 그래도 시험은 토큰을 쓰는 루프백 TCP 경로에서 성공한 링크와 틀린 토큰의 거절을 만들고, FFI 레코드·오류의 `Debug`·`Display`·이벤트·연결 목록 레코드에 두 토큰 문자열이 없는지 본다. 상대가 받은 토큰이나 bulk 자격을 돌려보내는 경우는 코어가 막는다([전송 추상화](transport.md#상대-글의-비밀-가림) "상대 글의 비밀 가림"). 코어 handshake와 요청 클라이언트가 이 끝 밖으로 나가는 상대 글(거절 ACK의 `error`·`ext`·모르는 `reason` 코드, 성공 ACK의 `ext`, 상대의 `instance_id`·capability 이름의 표시형, 요청의 `error` 값, handshake와 bulk 채널 열기의 I/O 오류 글, 성립한 링크·bulk 채널의 읽기·쓰기 오류 글)에서 그 시도가 보낸 토큰을 `[token]`, bulk 자격을 `[bulk_credential]`로 바꾸므로, 그 값을 옮기는 FFI의 오류(`ChannelFailure::Write`의 `detail` 포함. `ChannelFailure::Read`의 `detail`은 코어 `ReadError`의 고정 글이다)·연결 목록 레코드·원인·이벤트와 코어 `Link`·`RequestClient`의 `Debug`에도 가린 값만 온다. `PeerRecord`는 코어 `PeerInfo`의 표시형(`shown_instance_id`·`shown_caps`)을, `AttachLink::ext`·`BulkChannel::ext`는 코어 `Link::shown_ext`·`BulkChannel::shown_ext`를 옮긴다. 코어 `PeerInfo::instance_id`·`caps`와 `Link::ext`·`BulkChannel::ext`는 판정용으로 보낸 그대로라, FFI의 `has_cap`만 그것(caps)으로 본다. P2P에서 상대가 QUIC 연결을 닫은 오류(채널 읽기·쓰기, bulk 열기)와 P2P endpoint 이벤트 원인은 코어가 종료 문구 없이 분류와 종료 코드만 싣는다. 한 연결을 쓰는 다른 링크의 bulk 자격이 종료 문구에 올 수 있어서다(전송 추상화 "상대 글의 비밀 가림"의 "QUIC 연결 단위 종료"). 실제 QUIC 종료는 `tasty-net-p2p` `conn.rs`의 변환 시험이 본다. 그중 하나는 실제 QUIC 연결 하나에 양방향 스트림 두 개를 열고, 상대가 연결을 닫은 뒤 그 스트림의 읽기·쓰기 오류와 새 스트림 열기 오류를 이 크레이트의 오류 변환에 넣는다. 시험 범위는 transport handshake 앞의 quinn 오류 변환까지다. FFI는 따로 가리지 않는다. FFI 객체의 `Debug`는 코어 객체의 `Debug`를 싣지 않고 `PeerRecord`와 상태만 보인다(`AttachLink`·`RequestChannel`은 `has_cap`용으로 보낸 그대로의 caps를 들지만 `Debug`에 싣지 않는다). FFI 시험은 거절 ACK의 세 칸과 성공 ACK의 `ext`, bulk 거절의 `ext`에 토큰을 넣는 상대, 성공한 handshake에서 인스턴스 ID로 토큰을 hex와 바이트 문자열 두 형태로 주는 상대, capability 이름으로 토큰 hex와 bulk 자격 hex를 주는 상대, 그리고 링크가 선 뒤 채널 오류에 bulk 자격이 든 글을 넣는 경우로 FFI 출력을 본다. 마지막 시험의 상대 역할은 ACK를 보낸 뒤 채널을 열어 두고 닫지 않는다. 시험 본체가 공유 값에 문구를 써 넣으면, 메모리 전송 위에 P2P 인증으로 세운 링크를 감싼 래퍼가 그 문구를 I/O 오류 글로 내어 채널 가림을 본다(상대 글을 오류 글에 직접 싣는 전송)(시험 토큰 `5e`×32의 바이트는 `^`×32로 유효한 UTF-8이다). 연결 목록·원인·이벤트와 bulk 자격의 가림은 코어 시험(`crates/tasty-net-transport/src/secrets/flow_tests.rs`)이 본다. 요청 결과 값과 프레임 내용은 앱의 데이터라 바꾸지 않는다.
- 공개 표면 시험: `TastyNet`을 P2P를 켠 구성(`TastyNetConfig.p2p`)으로 만들고, 같은 프로세스의 루프백에 rendezvous 서버와 받는 기기의 P2P endpoint를 띄워 `open_attach`(ordered 프레임 왕복)와 `open_request`(`call`)를 연다. 호출자 쪽 `connections()`에 링크를 든 `p2p_udp` 항목과 상대 기기 ID가 있는지, `events()`가 그 항목의 `Changed`를 내는지 본다. 앱 저장소는 콜백 안에서 같은 `TastyNet`의 `connections()`를 다시 부르고(재진입), 연결마다 `pin_if_absent`가 한 번 불리는지 본다. 같은 별명의 첫 연결 둘을 동시에 열 때 저장소의 기록이 하나이고 두 연결이 같은 기록을 보는지도 본다. 콜백의 예상 밖 오류(`UnexpectedUniFFICallbackError`)는 `Store` 실패가 된다. 생성 Kotlin 콜백이 던진 예외가 그 오류로 오는지와 Kotlin 쪽 재진입은 Rust 시험이 닿지 않아 확인 필요로 둔다. 시험의 루프백 TCP 상대는 멈춤 표시를 보는 nonblocking accept로 돌고 Drop에서 join한다.
- #9의 `File::lock` 사실(2026-11-28 코드 확인): `DeviceKey::load_or_create`는 `File::lock`을 쓰지 않는다. FFI가 닿는 잠금은 P2P endpoint의 키 디렉터리 잠금(`<key_dir>/p2p.lock`에 `File::try_lock`, `tasty-net-p2p` `endpoint.rs`의 `lock_key_dir`)이고, 연결 레코드의 게시·회수 잠금(`File::lock`)은 1단계 FFI가 부르지 않는다. Android에서 그 잠금이 실제로 배타인지는 확인하지 않았다.

### 바인딩 API (페어링)

스캔하는 쪽만 낸다. 초대를 여는 쪽(PC)은 Rust API를 직접 쓴다. 규약은 [페어링](pairing.md)이 정본이다.

| 영역 | FFI 표면 | 코어 쪽 정본 |
|---|---|---|
| 초대 읽기 | `parse_invitation(text, now_unix) -> InvitationRecord { host_device_id, server_host, server_port, server_key, credential_required, expires_unix }`. 네트워크를 쓰지 않는다. 초대의 비밀은 내지 않는다 | [초대](pairing.md#초대) |
| 서버 고르기 | 앱이 `server_host`의 이름을 풀어 `P2pSetup { server_addr, server_key, paired_devices, server_credential }`로 `TastyNet`을 연다. 한 `TastyNet`은 서버 하나에만 등록한다 | [P2P](p2p.md#endpoint와-런타임) |
| 페어링 | `TastyNet::pair(invitation_text, device_name, listener, cancel) -> PairedPeerRecord`. 사람의 승인까지 부른 스레드를 막는다. `PairingCodeListener::on_code(code, host_name)`이 확인 코드를 알린다. 부른 스레드에서 불리고, 앱은 화면에 보이고 바로 돌아와야 한다. 콜백이 오류(`PairingCodeError`, 예상 밖 예외 포함)를 내면 결과를 기다리지 않고 연결을 닫고 `CodeNotShown`으로 끝나며, 상대는 허용 목록에 들어가지 않는다. 오류의 글은 보관하지 않는다. 성공하면 상대가 이 `TastyNet`의 허용 목록에 들어 있다. `record_json`은 앱이 보관할 레코드의 글이다 | [승인 교환](pairing.md#승인-교환) |
| 허용 목록 | `add_paired_device(id)`, `remove_paired_device(id) -> bool`, `paired_devices()`. 앱이 다시 시작하면 보관한 기기 ID를 `P2pSetup.paired_devices`로 준다 | [저장과 해제](pairing.md#저장과-해제) |
| 자격 | `P2pSetup.server_credential`, `set_server_credential(credential)`(다음 등록부터). 보이는 ASCII(0x21–0x7E) 1–4096바이트가 아니면 `SetupFailure::InvalidCredential`이다. Rust `Debug`에는 있는지만 나온다. `P2pSetup`의 Kotlin `toString()`도 Rust `Debug`를 따라(`#[uniffi::export(Debug)]`) 자격이 있는지만 보이고, 그것을 품은 `TastyNetConfig`의 `toString()`도 같다 | [서버 접근 자격](pairing.md#서버-접근-자격) |

오류 `PairingFailure`: `Invitation { kind }`, `Refused { reason }`, `Tampered`, `CodeNotShown`(앱이 확인 코드를 보이지 못함), `Connect { failure }`(펀칭·서버 쪽 실패, 자격 거절 포함), `NoP2p`(P2P 설정 없음), `OtherServer`(초대의 서버가 이 `TastyNet`의 서버가 아님), `Unavailable { kind }`(endpoint를 쓸 수 없음), `Protocol`, `Timeout`, `Io { detail }`, `Cancelled`.

### 바인딩 API (2단계, SSH)

2단계 앞부분(2026-11-30)과 뒷부분(2026-12-01: 지역망 판정, SSH 세션 목록, 설정 조회)이 구현한 SSH 표면이다. 내장 백엔드만 쓴다(`ssh.backend`를 `embedded`로 고정한다). 1단계 규칙을 그대로 따른다: 이름은 Rust 쪽 이름, 메서드 이름 `close`는 쓰지 않는다, 오류 `Display`는 코어 영어 문장, 막히는 호출은 부른 스레드를 막는다. 판정 조건은 여기 옮기지 않고 시험 이름을 가리킨다(단위 시험은 `crates/tasty-net-ffi/src/*_tests.rs`, 시험 SSH 서버를 쓰는 끝까지 가는 시험은 `crates/tasty-net-demo/tests/ffi_ssh*.rs`).

| 영역 | FFI 표면 | 코어 쪽 정본 | 시험 |
|---|---|---|---|
| 시작(#1) | `TastyNet::new_with_ssh(config, SshSetup { home, ssh_dir: Option, settings: Vec<SshSettingInput { key, value: SshSettingValue }> }, peer_store, ssh_prompt: Option<SshPrompt>, local_network_check: Option<LocalNetworkCheck>)`(마지막 인자는 생성 Kotlin·Swift에서 기본 `null`·`nil`이다). `config`는 1단계 그대로이고 `TastyNet::new`는 바뀌지 않는다. `home`은 필수이고 비었거나 절대 경로가 아니면 `SetupFailure::InvalidSshHome`이다. `SshSettingValue`는 `Duration`·`Count`·`Bytes`·`Text`·`Strings`이고 목록 순서대로 코어에 넣는다(`embedded.gex.*`처럼 서로 묶인 값은 넓히는 쪽부터). 거절은 `SetupFailure::InvalidSshSetting { key, detail }`이고 기기 키를 만들기 전에 본다. `new`로 만든 객체에서 `ssh_targets()`·`ssh_sessions()`는 빈 목록이고, 그 밖의 SSH 메서드(`ssh_inspect` 포함)는 `NoSshSetup`으로 끝난다 | [SSH 백엔드의 설정값](ssh-backends.md#설정값) | `the_ssh_settings_show_the_bindings_values_and_the_apps`, `a_refused_ssh_setup_makes_no_device_key`, `the_app_gives_up_to_63_overrides`, `the_resolution_reads_no_system_configuration_file`, 코어 `a_first_override_of_no_global_known_hosts_holds_unless_the_target_says_otherwise`(전역 known_hosts) |
| 사용자 답(#1) | 앱이 구현하는 `SshPrompt`: `passphrase(key_file) -> Option<String>`, `password(user, host) -> Option<String>`, `keyboard_interactive(KeyboardInteractiveRecord { name, instructions, prompts: Vec<PromptLine { text, echo }> }) -> Option<Vec<String>>`, `confirm_host_key(HostKeyQuestionRecord { host, key_type, fingerprint }) -> bool`. 모두 `Result<_, SshPromptError>`이고 `Err`(앱이 던진 예외 포함)는 답 없음이 된다. 그 글은 어디에도 싣지 않는다. | 코어 `SshPrompt` | `the_adapter_passes_the_apps_answers_and_drops_its_errors`, `the_app_answers_a_password_and_keyboard_interactive_rounds`, `an_unknown_host_key_is_the_apps_question` |
| 대상(#1·#7) | `set_ssh_target(alias, SshTargetInput { destination, port, identity_file, options: Vec<String>, discovery: Option<PortDiscoveryInput { mode: PortModeKind, remote_program, remote_args, data_dir, port_file, explicit_port_file }> }) -> Vec<KeyFingerprintRecord>`(같은 별명은 바꾼다. 메모리 키가 들어오기 전에는 늘 빈 목록), `ssh_targets() -> Vec<SshTargetRecord>`(별명 순), `remove_ssh_target(alias) -> bool`. `destination`은 `ssh`가 받는 목적지 하나(`user@host`, 설정의 `Host` 별명)를 그대로 쓴다. 빈 값 검사는 발견이 실제로 읽는 칸에만 한다(`explicit_port_file`이 있으면 그것만). 실패는 `SshTargetFailure`(`NoSshSetup`·`EmptyAlias`·`EmptyDestination`·`EmptyDiscoveryField { field }`). `shutdown()`은 등록 표를 비운다 | `SshTarget::parse`, `PortDiscoveryConfig`·`PortMode` | `a_target_is_registered_replaced_and_removed_by_alias`, `a_target_without_ssh_or_with_an_empty_field_is_refused`, `a_target_becomes_the_core_target_and_discovery_it_describes` |
| attach·request(#7) | `open_ssh_attach(alias, AttachOptions, cancel) -> AttachLink`, `open_ssh_request(alias, RequestOptions, cancel) -> RequestChannel`. 1단계 객체를 그대로 돌려주고 `open_bulk`도 같다. `peer_name`이 없으면 별명을 `PeerKeyStore` 이름으로 쓴다. 대상에 `discovery`가 없으면 `NoPortDiscovery { alias }`다. 별명마다 처음 여는 호출이 그 대상의 전송(대상별 포트 발견)을 만들어 등록 항목에 두고, 같은 별명을 다시 등록하면 새 전송으로 바꾼다(열린 링크는 끊기지 않는다). `ConnectionRecord.ssh: Option<SshEntryRecord { backend, backend_reason, resolved: Option<ResolvedTargetRecord>, config_notes, session_id }>`가 SSH 경로의 선택·해석을 보인다 | [전송 추상화](transport.md), [포트 발견과 터널의 대상 일치](ssh-backends.md#포트-발견과-터널의-대상-일치) | `an_ssh_open_needs_the_ssh_setup_a_registered_alias_and_its_discovery`, `the_ssh_entry_carries_the_backend_and_the_resolution`, `attach_and_request_run_over_ssh_with_each_alias_discovery`, `a_tunnel_to_another_target_than_the_discovery_is_a_target_mismatch`, `a_refused_login_in_the_discovery_keeps_its_ssh_failure` |
| exec(#3) | `ssh_exec(alias, command, ExecOptionsInput { env: Vec<EnvVar { name, value }>, close_stdin, deadline: Option<Duration> }, cancel) -> ExecChannel`. `ExecChannel`: `write_stdin(bytes)`, `close_stdin()`, `next(timeout) -> Option<ExecEventRecord>`(`Stdout`·`Stderr`·`Exit { status: ExitRecord }`, 끝난 뒤에는 `Exit`를 되풀이한다), `wait(timeout) -> Option<ExitRecord>`, `output(timeout) -> ExecOutputRecord`, `force_close()`, `backend()`. `next`·`wait`의 timeout은 그 호출의 기다림만 끝내고, `output`의 timeout은 명령을 끝내고 `TimedOut`이다. `output`은 한 번만 부를 수 있고 그 뒤 다른 메서드는 `AlreadyClosed`다. 읽기와 `write_stdin`·`close_stdin`·`force_close`는 다른 스레드에서 함께 할 수 있다. `force_close()`는 그 채널만 닫고 호출자가 준 `CancelHandle`은 건드리지 않는다. `deadline`은 연결을 포함한 실행 기한이다. 끝난 `ExecChannel`도 놓아야(Kotlin `use {}`) 세션이 풀린다 | [SSH 백엔드의 터널·exec·SFTP](ssh-backends.md#터널execsftp) | `every_exec_error_has_its_own_variant_and_the_core_sentence`, `every_exit_and_event_keeps_its_fields`, `an_exec_reads_writes_and_ends_from_two_threads` |
| SFTP 읽기(#4) | `sftp(alias, cancel) -> SftpSession`: `list(path) -> Vec<SftpEntryRecord>`, `stat`, `lstat`, `read_link`, `canonicalize`, `read_all(path, limit)`, `read_at(path, offset, len)`, `read_all_stamped(path, limit)`·`read_at_stamped(path, offset, len)`(`SftpReadRecord { bytes, stamp: SftpStampRecord { modified, size } }`, 쓰기의 `if_unchanged`에 줄 스탬프를 읽기와 같은 연 파일에서 얻는다), `open_read(path) -> SftpReader`(`read(max_len)`(빈 값이 끝), `read_at`, `metadata`, `force_close`), `force_close()`. `len`·`limit`는 호출자가 정하는 메모리 상한이다. `force_close()` 뒤 새로 부르는 `SftpSession` 메서드는 `AlreadyClosed`, 남은 `SftpReader`의 새 읽기는 `SessionLost`다. 이미 시작한 호출은 코어 규칙대로 끝난다. | 같다 | `every_sftp_error_keeps_its_fields_and_the_core_sentence`, `entries_and_metadata_keep_their_fields`, `sftp_reads_and_ends_at_force_close` |
| SFTP 쓰기(#5) | `SftpSession`의 `write(path, data, SftpWriteOptionsInput { if_unchanged: Option<SftpStampRecord>, deadline: Option<Duration> }, cancel)`(통째로 쓰고 있는 파일은 갈아 끼운다), `open_upload(path, SftpWriteOptionsInput) -> SftpWriter`(새 이름에만), `create_file`, `create_dir`, `rename(from, to, SftpRenameKind(NoReplace·Replace))`, `remove_file`, `remove_dir`(재귀 없음). `SftpWriter`: `write(bytes)`(업로드가 조각을 받을 때까지 막힌다. 업로드는 전송 단위 하나가 차거나 `finish`로 조각이 끝나야 모은 조각을 서버에 쓰는 단계로 넘어가므로, 짧은 조각이나 빈 조각의 `write`는 서버에 아무것도 보내지 않고 성공할 수 있다. 그 조각의 실패는 뒤 호출에서 온다), `finish() -> u64`(이름을 붙이고 길이를 준다. 다 올라갔다는 확인은 이것뿐이다), `abort()`(다른 스레드에서 불러도 듣고, 업로드가 끝난 뒤 돌아온다. 임시 파일은 세션이 허락하는 만큼 지운다: 한정된 시간만 기다리고, 세션이 끊겼거나 서버가 거절하면 남는다. 임시 파일의 OPEN 응답을 기다리던 중에 끝난 업로드의 임시 파일은 `abort()`가 돌아온 조금 뒤에 지워질 수 있다). `open_upload`는 서버를 기다리지 않으므로 `AlreadyExists` 같은 실패는 첫 `write`나 `finish`에서 온다. 업로드의 `deadline`은 앱의 조각을 기다리는 시간도 센다. 한 세션의 쓰기·업로드는 하나씩 돌아, 열어 둔 `SftpWriter`는 끝날 때까지 같은 세션의 다른 쓰기를 기다리게 한다. 앱의 다음 조각을 기다리는 업로드는 연결이 끊겨도 스스로 끝나지 않고, 앱이 그 writer의 `finish`·`abort()`를 부르거나(또는 drop) `deadline`이 지나거나 `force_close()`를 불러야 끝난다. `write`만으로는 끝난다고 기대할 수 없다: 끊긴 연결은 전송 단위가 차거나 `finish`로 조각이 끝나 업로드가 쓰는 단계로 넘어간 뒤에야 드러난다(그 뒤의 호출이나 그 `finish`에서. 요청을 보내기 전에 드러날 수도 있다). 끝날 때까지 차례를 기다리는 다른 쓰기·업로드도 자기 `deadline`이나 취소가 없으면 계속 기다리므로, 연결이 끊긴 것을 안 앱은 `force_close()`를 부르거나 열린 writer를 `abort()`한다. 업로드에는 `if_unchanged`를 `None`으로 준다. `Some`을 준 업로드는 성공하지 못한다: 이름이 있으면 `NotSent { AlreadyExists }`, 없으면 `NotSent { Changed { found: None } }`다. `SftpSession::force_close()`는 끝나지 않은 업로드를 추가 호출 없이 모두 끝내고(앱의 조각을 기다리던 업로드와 차례를 기다리던 업로드도), 막혀 있던 `write`·`finish`를 풀어 준다. 그 호출, 막힌 호출이 없었으면 그 뒤 첫 `write`·`finish`는 그 업로드가 실제로 끝난 결과를 돌려준다. 보통 `NotSent { SessionLost }`다. 닫기 전에 이미 실패로 끝난 업로드는 그 실패를 주고(`deadline`이 지나 이미 끝난 업로드는 `NotSent { TimedOut }`), `deadline`이 닫는 도중에 지나면 `NotSent { TimedOut }`일 수 있다. 이름 바꾸기를 이미 요청한 `finish`는 그 결과를 알린다: 성공, `Refused`(서버가 거절로 답함), `Unanswered` 가운데 하나다. 이때 임시 파일은 서버에 남을 수 있다. `finish`·`abort`·실패 뒤의 호출은 `NotSent { AlreadyClosed }`다. 코어의 `progress`는 내지 않는다(앱이 조각을 건네므로 안다) | [SSH 백엔드의 공개 API](ssh-backends.md#공개-api-tasty-net-ssh)의 "SFTP 쓰기" | `each_failure_of_a_write_has_its_own_variant`, `every_rename_state_has_its_own_variant_and_the_core_sentence`, `stamps_and_rename_kinds_keep_their_values`, `the_end_of_the_feed_is_the_end_of_the_file_and_an_empty_piece_is_not`, `a_cancelled_feed_that_ends_is_interrupted`, `a_wait_past_the_deadline_is_interrupted`, `a_closed_session_wakes_a_read_that_waits_and_takes_no_piece`, `a_piece_that_waits_goes_back_when_the_hand_over_ends`, `sftp_writes_replace_a_file_and_refuse_one_that_changed`, `sftp_makes_renames_and_removes_files_and_directories`, `an_sftp_upload_takes_pieces_and_leaves_nothing_when_it_ends_early`, `an_abort_ends_an_upload_that_waits_for_another`, `a_force_close_ends_the_uploads_that_wait` |
| 메모리 키(#2) | `SshKey::new(key_text)`·`SshKey::new_encrypted(key_text, passphrase)`(둘 다 `Result<SshKey, MemoryKeyFailure>`), `SshKey::fingerprint() -> KeyFingerprintRecord { key_type, fingerprint }`, `SshTargetInput.keys: Vec<SshKey>`(순서대로 `-i` 자리에 먼저 낸다). `set_ssh_target`은 키 지문을 돌려주고 `SshTargetRecord.keys`·`ResolvedTargetRecord.memory_keys`도 지문만 보인다. 키는 키 파일과 같은 텍스트로 받는다. 파일 바이트를 문자열로 바꾸는 디코딩은 앱의 몫이고, 받는 형식과 한계(OpenSSH·PEM, PuTTY·`sk-*`는 `Unsupported`, 128 MiB·bcrypt 2^20 라운드를 넘으면 `Unreadable`)의 정본은 [SSH 백엔드](ssh-backends.md#공개-api-tasty-net-ssh)의 메모리 키 항목이다. `MemoryKeyFailure`는 `NotText`(두 생성자는 문자열을 받으므로 오지 않는다)·`Unreadable`·`Unsupported`·`PassphraseRequired`·`WrongPassphrase`·`Other`다. 대상의 키가 100개를 넘으면 등록은 받고, 그 대상을 여는 입구 넷이 첫 단계에서 `Ssh { ConfigRefused }`로 끝난다(파일 키 수는 해석해야 알아서 등록에서 미리 거절하지 않는다). 키를 레코드가 아니라 객체로 둔 것은 생성 Kotlin 레코드(`data class`)의 `toString()`이 모든 필드를 찍기 때문이다. passphrase를 생성자 둘로 나눈 것은 UniFFI 0.32.2가 최상위 `String` 인자만 전달 버퍼를 복사 없이 넘기기 때문이다(`Option<String>`·`Vec<u8>`은 복사하고 원래 버퍼를 지우지 않는다) | `MemoryKey`·`MemoryKeyError`·`KeyFingerprint` | `a_memory_key_failure_keeps_the_core_kind_and_no_part_of_the_key`, `the_ssh_entry_carries_the_backend_and_the_resolution`, `a_memory_key_signs_in_and_shows_only_its_fingerprint`, `a_replaced_or_removed_key_is_not_used_by_a_new_session` |
| 세션 공유(#6) | FFI는 공유를 따로 열지 않는다. 코어가 용도마다 해석하고 세션 키가 같을 때만 열린 세션을 함께 쓴다. 세션은 그 위 핸들(링크·`ExecChannel`·`SftpSession`)이 하나라도 살아 있는 동안 남는다 | [SSH 백엔드](ssh-backends.md#용도마다-해석하고-같을-때만-세션을-나눈다) | `attach_and_request_run_over_ssh_with_each_alias_discovery`(exec 둘과 attach가 세션 하나) |
| 지역망 판정(#14) | 앱이 구현하는 `LocalNetworkCheck`: `allow(host, addr: Option<String>) -> bool`. `Result<_, LocalNetworkCheckError>`이고 `Err`(앱이 던진 예외 포함)는 거절이다. `new_with_ssh`의 `local_network_check`로 준다. 스레드·기한·취소·수명은 위 "API 원칙", 동시 상한과 앱이 지킬 것은 위 [직접 LAN 연결](#직접-lan-연결-android-지역망-권한)의 FFI 항목 | 코어 `LocalNetworkCheck`, `SshConnector::with_local_network_check` | `the_adapter_passes_the_host_and_the_address_as_text`, `the_adapter_keeps_the_apps_answer_and_refuses_on_an_error`, `the_ssh_side_installs_the_check_only_when_given`, `the_check_time_limit_is_an_ssh_setting`, `the_local_network_errors_keep_the_host_and_the_address_at_every_entry`, demo `ffi_ssh_local_network.rs`의 `a_refused_local_network_check_ends_each_entry_with_its_own_error`, `a_check_past_its_time_limit_is_a_refusal`, `a_cancel_ends_the_wait_for_the_check_at_each_entry`, `held_checks_hold_up_no_other_connection_and_a_fifth_is_refused`, `an_error_or_a_panic_of_the_check_is_a_refusal_that_keeps_no_text`, `the_check_reads_the_tasty_net_it_belongs_to`, `dropping_the_tasty_net_does_not_wait_for_a_held_check` |
| SSH 세션 목록(#6b) | `ssh_sessions() -> Vec<SshSessionRecord { id, backend, host, port, user, handles: SshSessionHandlesRecord { tunnels, execs, sftp, shells }, state: SshSessionStateKind(Open·Closed), cause: Option<SshSessionCauseRecord { kind: SshSessionCauseKind(Released·Lost { detail }·Other), code, text, retryable }> }>`(세션 `id` 순, 곧 연 순서). `id`는 연결 항목 `ssh.session_id`와 같은 번호이고, 사유는 연결 목록의 `ConnectionCause`와 같은 네 칸이다. 이벤트는 1단계 `EventStream`에 합친다: `NetEvent::SshSession { event: SshSessionEventRecord }`(`Opened { session }`·`HandlesChanged { id, handles }`·`Closed { id, cause }`·`Lagged { dropped }`·`Other`). FFI 쪽 큐가 빌 때만 채우고, 한 번의 채우기에서 연결 이벤트를 먼저 모두, 그다음 세션 이벤트를 `sessions.event_queue_limit` + 1개까지 옮긴다. 한 목록 안의 순서는 지키고 두 목록 사이의 순서는 약속하지 않는다(앱은 번호로 잇는다). 세션 쪽 넘침은 `SshSession { event: Lagged }`로 오고 앱은 `ssh_sessions()`를 다시 읽는다. 연결 쪽 `NetEvent::Lagged`는 1단계 그대로 `connections()`를 다시 읽는다. 닫힌 세션이 `sessions.keep_closed`를 넘어 목록에서 빠질 때는 이벤트가 없으므로, 목록을 조회와 같게 두려면 `Closed` 때 `ssh_sessions()`를 다시 읽는다. `events.poll_interval`은 두 입력이 다 비었을 때 다시 보는 간격이지 전달 기한이 아니다. 두 상한은 `SshSetup.settings`로 바꾸고 `settings()`로 본다 | [SSH 세션 목록](ssh-backends.md#ssh-세션-목록) | `a_session_cause_keeps_the_core_code_text_and_retry_answer`, `the_handles_and_the_state_are_the_cores`, `a_tasty_net_without_ssh_has_no_sessions`, `the_stream_merges_the_session_events_after_the_connection_events`, `a_fill_reads_the_session_queue_limit_and_one_more`, `a_stream_with_sessions_counts_a_huge_timeout_down_to_zero`, demo `ffi_ssh_sessions.rs`의 `a_session_opens_counts_its_exec_and_closes_released`, `an_exec_and_an_attach_share_one_listed_session`, `unread_session_events_come_back_as_the_session_lagged`, `a_closed_session_past_keep_closed_is_not_listed`, `a_session_the_server_ends_closes_lost`, `the_session_records_show_no_answer_of_the_app` |
| 설정 조회 | `ssh_inspect(alias: Option<String>, purpose: SshPurposeInput(Tunnel·Discovery·Exec { command }·Sftp)) -> SshInspectionRecord { settings: Vec<SettingEntry>, backend: SshBackendChoiceRecord(Selected { selected: SelectedBackendRecord { backend, reason: SelectedBackendReasonKind(Found { path }·NotFound { searched }·SystemNotBuilt·Configured), selected_at, program } }·Refused { failure: SshFailure }), shown_backend: Option<SelectedBackendRecord>, resolver: ResolverStateKind(Embedded·EmbeddedPreview·NotBuilt), files: Vec<ConfigFileRecord { path, state: ConfigFileStateKind(Loaded·Missing·Refused { line, keyword }) }>, file_notes: Vec<ConfigNoteRecord>, target: Option<TargetInspectionRecord { resolved, notes, refusal }> }`. 코어 `SshConnector::inspect`를 그대로 옮긴다. 연결하지 않고 다른 프로그램을 실행하지 않지만 설정 파일을 읽으므로 부른 스레드를 막는다. `settings`는 코어 행만이다(FFI 자신의 행은 `settings()`). 별명이 없으면 대상 없이 묻고, 등록되지 않은 별명은 `SshTargetFailure::UnknownSshTarget { alias }`다. `Discovery`는 빈 원격 명령으로 해석하므로 `Match command`·`Match sessiontype` 줄이 있는 설정에서는 실제 포트 발견과 해석이 다를 수 있다. 메모리 키는 지문만 나온다 | [SSH 백엔드의 설정 조회](ssh-backends.md#설정-조회) | `the_query_record_carries_the_core_inspection`, `a_backend_not_found_keeps_the_files_looked_at_in_order`, `the_query_through_tasty_net_reads_without_connecting`, demo `a_memory_key_signs_in_and_shows_only_its_fingerprint`(메모리 키 개수 상한을 넘는 대상의 `Refused`) |

오류(변형 이름이 i18n 키, `Display`는 코어 영어 문장):

| FFI 오류 | 코어 | 갈래 |
|---|---|---|
| `HandshakeFailure`(새 변형) | `ConnectError`·`HandshakeError` | `UnknownSshTarget { alias }`, `NoPortDiscovery { alias }`, `NoSshSetup`, `Discovery { kind: DiscoveryFailureKind, exit_code, ssh: Option<SshFailure> }`(원격 stderr를 담은 발견 진단 글은 싣지 않는다), `Tunnel { failure: TunnelFailure }`, `Ssh { failure: SshFailure }`, `TargetMismatch { discovery, tunnel: EffectiveTargetRecord }`, `RemoteListenerAbsent { remote_port }`, `ChannelOpenRefused { code }`. Rust 쪽에서 `Discovery.ssh`와 `TargetMismatch`의 두 레코드는 오류 값을 작게 두려고 `Box`에 싼다(clippy `result_large_err`). UniFFI는 `Box<T>`를 `T`와 같게 넘기므로 생성 Kotlin·Swift의 모양은 같다. `is_retryable()`은 코어 값과 같다. `Display`는 바깥 코어 오류의 문장이고 안쪽 문장은 `SshFailure`의 필드로 다시 만들 수 있다 |
| `SshFailure`(세 오류가 함께 쓴다) | `SshBackendError` | 공개 필드를 모두 옮긴다: `NotFound { searched }`, `BackendUnavailable { backend, reason: UnavailableReasonKind }`(시스템 백엔드가 메모리 키 대상을 거절. 바인딩은 내장 백엔드로 고정하므로 시스템 백엔드도 켠 빌드에서만 온다), `TargetUnresolved`, `ConfigRefused { refusal: RefusalRecord, notes }`, `UserRequired`, `Connect`, `TimedOut`, `HostKey { host, key_type, reason: HostKeyReasonKind }`, `AuthFailed { user, host, tried, notes }`, `Session`, `LocalNetworkDenied { host }`, `LocalNetworkBlocked { host, addr }`, `Other`. 호스트 키 오류에 지문은 없고 지문은 `confirm_host_key`의 질문에 있다. 두 지역망 변형은 v0.3.0에서 더했다. v0.2.0에서는 코어의 지역망 오류가 `Other { detail }`(코어 문장)로, 연결 목록 원인이 `CauseKind::Other`로 왔다(그 판은 판정 콜백을 걸지 않아 `LocalNetworkDenied`는 생기지 않았다) |
| `ExecFailure` | `ExecError`와 FFI 자신의 것 | `EmptyCommand`, `Ssh { failure }`, `OutputLimitExceeded { stream }`, `TimedOut`, `Cancelled`, `ChannelTimeout { idle }`, `StdinClosed { detail }`, `UnknownSshTarget`, `NoSshSetup`, `AlreadyClosed`, `Other` |
| `SftpFailure` | `SftpError`와 FFI 자신의 것 | `PermissionDenied`, `NotFound`, `SubsystemUnavailable`, `EndedBeforeSftp { ssh_exit: Option<ExitRecord>, stderr_tail }`, `SessionLost`, `Timeout`, `ChannelTimeout { idle }`, `Cancelled`, `TimedOut`, `AlreadyExists`, `DirNotEmpty`, `NoSpace`, `Unsupported`, `Changed { found: Option<SftpMetadataRecord> }`, `Ssh { failure }`, `Other { code, detail }`, `UnknownSshTarget`, `NoSshSetup`, `AlreadyClosed`. `TimedOut`부터 `Changed`까지는 쓰기 연산에서만 온다 |
| `SftpWriteFailure`(`write`·`open_upload`·`SftpWriter`) | `SftpWriteError` | 코어 `SftpRenameState`마다 변형 하나다: `NotSent { failure: SftpFailure }`·`Refused { failure }`(대상은 그대로다), `Unanswered { failure }`(대상이 옛 파일인지 새 파일인지 모르므로 앱이 다시 본다). FFI 자신의 실패(`AlreadyClosed` 등)는 `NotSent`에 싣는다. 업로드 스레드가 패닉하면 `Unanswered { Other }`다. Rust 쪽 `failure`는 `HandshakeFailure`의 두 레코드와 같은 이유로 `Box`에 싼다 |
| `MemoryKeyFailure` | `MemoryKeyError` | 위 "메모리 키(#2)" 행. 키 텍스트와 passphrase의 어떤 부분도 싣지 않는다 |
| `SetupFailure`·`CauseKind`(새 변형) | 설정 거절, 연결 목록 원인 | `InvalidSshSetting`·`InvalidSshHome`. `CauseKind`에 `Discovery { kind }`, `ChannelOpenRefused { code }`, `SshBackendUnavailable`, `SshConfigRefused`, `TargetMismatch`, `LocalNetworkDenied`, `LocalNetworkBlocked` |

앱이 받는 FFI enum 가운데 다음은 `#[non_exhaustive]`다: 변형이 느는 1단계 enum(`HandshakeFailure`·`SetupFailure`·`CauseKind`, 그리고 2단계 뒷부분에서 `SshSession`이 더해진 `NetEvent`), 2단계 오류 enum과 그 갈래 enum(`SshFailure`·`TunnelFailure`·`HostKeyReasonKind`·`DiscoveryFailureKind`·`UnavailableReasonKind`·`ExecFailure`·`SftpFailure`·`SftpWriteFailure`·`MemoryKeyFailure`·`SshTargetFailure`), exec·SFTP가 돌려주는 enum(`ExecEventRecord`·`ExitRecord`·`ExecStreamKind`·`SftpFileKindRecord`), 세션 목록이 돌려주는 enum(`SshSessionCauseKind`·`SshSessionEventRecord`). 코어 enum이 `#[non_exhaustive]`가 아니어서 그 변형을 그대로 옮기는 enum은 코어를 따라 달지 않는다: `SshBackendKindRecord`, `SshSessionStateKind`, 설정 조회의 `SelectedBackendReasonKind`·`ResolverStateKind`·`ConfigFileStateKind`, 코어 `Result`를 옮기는 `SshBackendChoiceRecord`. 앱이 만들어 넘기는 enum(`SshSettingValue`·`PortModeKind`·`SshPromptError`·`LocalNetworkCheckError`·`SshPurposeInput`·`SftpRenameKind`)도 달지 않는다. 이 표시는 Rust 쪽 semver에만 듣는다. 생성 Kotlin·Swift에는 새 변형을 받는 갈래가 없으므로 앱은 변형이 늘 때마다 `when`·`switch`를 고친다.

취소(`CancelHandle`, SSH 입구 넷이 모두 받는다. 단계마다 듣는 범위가 다르다):

| 단계 | 취소 |
|---|---|
| attach·request의 포트 발견 | 듣는다. 인증 질문 대기 중에도 끝난다 |
| attach·request의 터널 | 듣는다. 터널 수립 앞뒤로 보고, 터널이 새 세션을 열 때(접속, 호스트 키 확인, 인증 질문 대기를 포함한 인증)와 LAN 판정(`LocalNetworkCheck`) 대기 중에도 끝난다. 이미 불린 콜백은 앱이 돌아올 때까지 남고 늦은 답은 버린다(위 `SshPrompt` 항목) |
| attach·request의 handshake | 1단계와 같다 |
| exec 열기, exec 연 뒤 | 듣는다. 연 뒤에는 같은 손잡이의 `cancel()`이 실행을 `Cancelled`로 끝낸다 |
| SFTP 열기 | 듣는다 |
| SFTP 연 뒤 | 여는 데 쓴 손잡이는 듣지 않는다. `write`는 그 호출에 준 손잡이를 듣고(`sftp_writes_replace_a_file_and_refuse_one_that_changed`), 업로드는 `SftpWriter::abort()`로 끝낸다(`an_abort_ends_an_upload_that_waits_for_another`). 그 밖은 `force_close()`로 끝낸다. `force_close()`는 앱의 조각이나 차례를 기다리는 업로드도 끝낸다(`a_force_close_ends_the_uploads_that_wait`) |

한 손잡이는 한 시도용이다. exec·SFTP에 같은 손잡이를 둘 이상 주면 `cancel()`이 함께 취소한다. 시험은 `a_cancel_ends_a_port_discovery_that_waits_for_the_app`(포트 발견의 인증 질문 대기)와 `a_cancel_ends_an_open_that_waits_for_the_app`(exec 열기의 질문 대기, 미리 취소된 exec·SFTP 열기)이다. 터널 단계의 취소는 `a_cancel_ends_an_attach_whose_tunnel_waits_for_the_app`(포트 발견 뒤 터널이 새 세션의 인증 질문을 기다리는 동안 취소하면 `HandshakeFailure::Cancelled`)이 본다. LAN 판정 대기는 터널 단계에서도 취소를 본다. attach·exec·SFTP 열기의 LAN 판정 대기 취소는 `a_cancel_ends_the_wait_for_the_check_at_each_entry`가, 터널 단계의 LAN 판정 대기 취소는 코어 시험 `the_tunnel_open_sees_the_attempt_cancel_while_the_local_network_check_is_waited_for`가 본다.

비밀:

- 앱이 주는 비밀(비밀번호·passphrase·keyboard-interactive 답·메모리 키)은 FFI 레코드·오류·이벤트·설정 행·연결 목록 레코드 어디에도 싣는 칸이 없다. 콜백의 돌려주는 값과 `SshKey` 생성자의 인자로만 지나가고 FFI가 사본을 두지 않는다.
- 메모리 키의 지우기: Rust가 받은 값(키 텍스트와 passphrase, 최상위 `String`이라 전달 버퍼를 복사 없이 넘겨받는다)은 코어가 곧바로 지운다. Kotlin 쪽 원래 값, 문자열 인코딩의 임시 버퍼, 의존 안의 사본([SSH 백엔드](ssh-backends.md#공개-api-tasty-net-ssh)의 메모리 키 한계)은 지우지 못한다. 풀린 키의 수명은 넷이다: (1) 앱이 쥔 `SshKey` 핸들(Kotlin `close()`가 놓는다. 키 목록이 든 `SshTargetInput`을 `destroy()`·`use {}`로 닫으면 목록 안의 `SshKey`도 닫히므로, 같은 키를 다른 곳에서 쓰려면 그 레코드를 닫지 않는다), (2) 등록이 쥔 참조(`remove_ssh_target`·같은 별명의 `set_ssh_target`·`shutdown`이 놓는다), (3) 진행 중인 인증(호출이 끝나면 놓는다. 취소된 인증은 russh 세션 작업이 연결을 정리할 때까지 쥘 수 있다), (4) 인증을 마친 세션은 키를 쥐지 않는다. 셋이 모두 놓으면 코어가 키를 지운다. 비밀이 지나가는 FFI 타입의 `Debug`는 손으로 쓴다.
- 연결 토큰과 bulk 자격은 코어가 정확히 가리는 경로를 거친 진단만 싣는다. 성공 데이터(프레임 payload, request의 성공 결과, exec 출력, SFTP로 읽은 내용)와 원격이 보낸 진단 글(`stderr_tail`, SFTP 상태 메시지)은 그대로 넘긴다.
- 앱이 준 글(`ssh.overrides`, 글 설정, 설정 파일 내용이 실리는 `ConfigRefused.refusal.message`)은 준 그대로 보인다. 그 안에 비밀을 넣지 않는 것은 앱의 몫이다.
- FFI는 로그를 찍지 않는다. 끝까지 가는 시험은 `tracing`과 `log`를 TRACE로 잡고 표시 문자열이 기록에 없는지 함께 본다(`the_app_answers_a_password_and_keyboard_interactive_rounds`, `attach_and_request_run_over_ssh_with_each_alias_discovery`). attach 시험은 연결 토큰(과 틀린 토큰)의 hex와 바이트 글을 찾는다. bulk 자격은 상대 `demo-server`가 만든 무작위 값이고 어느 API도 시험에 주지 않아 끝까지 가는 시험이 찾지 못한다. 알려진 자격을 쓰는 FFI 단위 시험(`a_secret_the_peer_names_as_a_capability_is_not_in_the_link_debug`)이 링크 `Debug`에서 본다.

### FFI 설정값

[크레이트 구성](crates.md#설정값-규칙)을 따른다. 기본값의 원천은 `crates/tasty-net-ffi/src/settings.rs`의 표 하나이고 시험이 이 표와 값·범위까지 대조한다. 조회는 `TastyNet::settings()`(출처 `default`·`configured`), 쓰기는 `TastyNetConfig.settings`다.

| 키 | 기본 | 범위 | 근거 |
|---|---|---|---|
| `events.poll_interval` | 50 ms | 1 ms ~ 1 s | `EventStream::next`가 연결 목록의 이벤트 큐를 다시 보는 간격. 코어 `ConnectionTable::events()`가 기다리지 않는 호출이라 기다림을 FFI가 만든다. 이벤트는 사람이 보는 연결 목록 갱신에 쓰이므로 50 ms 늦음은 보이지 않고, 앱 스레드 하나가 1초에 20번 깨는 비용은 작다. 위 끝은 그보다 늦으면 목록 갱신이 늦어 보이는 값이다 |

SSH 설정은 `SshSetup.settings`로 쓰고 `settings()`로 본다(이 크레이트의 행 다음에 코어 `SshSettings`의 행이 코어 표 순서로 온다. 값이 없는 글 설정은 `-`, 명시적 없음은 `none`이다). 값과 범위의 정본은 [SSH 백엔드의 설정값](ssh-backends.md#설정값)이다. FFI가 앱 설정보다 먼저 넣는 값:

| 키 | FFI가 넣는 값 | 앱이 `settings`로 바꿀 수 있나 |
|---|---|---|
| `embedded.home` | `SshSetup.home` | 아니오(필드로 준다) |
| `embedded.ssh_dir` | `SshSetup.ssh_dir`가 있을 때만 | 아니오(필드로 준다) |
| `embedded.system_config_file` | `none` | 예 |
| `ssh.overrides` 맨 앞 | `GlobalKnownHostsFile=none` | 앱의 `ssh.overrides`와 설정 파일로는 바꾸지 못한다(해석기는 처음 정해진 값을 쓴다). 대상 `options`는 overrides보다 앞이라 거기 준 값은 쓰인다. 이 줄이 `ssh.overrides`의 64개 상한에 들어가므로 앱 목록은 63개까지다 |
| `ssh.backend` | `embedded` | 아니오 |

파일 경계는 둘로 나눈다. FFI가 고르는 기본 경로(설정 파일, known_hosts, 기본 키 파일)는 `home`·`ssh_dir` 아래뿐이다. 앱이 준 경로(설정 파일·`ssh.overrides`·대상 `options`·`identity_file`에 적은 `Include`의 절대 경로, 환경 변수 확장, `IdentityFile`·`CertificateFile`·`UserKnownHostsFile`·`RevokedHostKeys`, 상대 경로)는 앱 몫으로 그대로 연다. 심볼릭 링크를 따라가므로 물리적 폴더 경계는 약속하지 않는다. 프로세스 환경 변수는 `${NAME}` 확장에 쓰이고, `SSH_AUTH_SOCK`가 있으면 그 소켓에 agent로 연결하려 한다(`IdentityAgent none`으로 끈다). Linux·Android의 로컬 문맥은 `/proc/self`·`/proc/sys/kernel/hostname`을 읽는다. `ssh.overrides`와 글 설정에 비밀을 넣지 않는 것은 앱의 몫이다(위 "바인딩 API (2단계, SSH)"의 비밀).

### android 요구의 자리

tasty-android의 요구 목록(앱 쪽 보고서 R2의 번호)을 받을 자리다. 여기에는 FFI 경계와 계약만 적고, 레코드·메서드 모양은 바인딩 크레이트 작업이 정한다. Rust API 쪽 계약은 [SSH 백엔드의 android 요구](ssh-backends.md#android-요구의-자리)에 있다.

| # | 요구 | FFI 경계와 계약 |
|---|---|---|
| 1 | 앱 폴더의 OpenSSH 파일로 내장 SSH 접속, 사용자 답은 콜백 | 들어갔다(2단계). `TastyNet::new_with_ssh`가 `SshSetup.home`(필수, `embedded.home`)과 `ssh_dir`(선택, `embedded.ssh_dir`)을 받는다. 사용자 답은 `SshPrompt` 콜백 하나(메서드 넷)다. 계약은 위 "바인딩 API (2단계, SSH)" |
| 2 | 메모리 바이트 키 | 들어갔다(2단계). 키는 바이트가 아니라 키 파일의 텍스트(`String`)로 `SshKey`가 받는다(파일 바이트의 디코딩은 앱의 몫). Rust가 받은 값은 코어가 곧바로 지운다. Kotlin 쪽 값과 의존 내부 사본은 지우지 못한다. 키를 다시 돌려주는 메서드는 없고, 조회는 지문만 낸다. 계약과 키 수명 넷은 위 "바인딩 API (2단계, SSH)" |
| 3·4·6 | exec·SFTP·세션 공유 | 들어갔다(2단계). Rust API를 그대로 옮기고, SFTP 실패 사유(`PermissionDenied`·`NotFound`·`SubsystemUnavailable` 등)는 FFI 오류 enum의 변형으로 낸다(문자열로 가르지 않는다, 위 "오류 변환"). 계약은 위 "바인딩 API (2단계, SSH)" |
| 5 | SFTP 쓰기·올리기·파일 관리 | 들어갔다(2026-12-28). Rust API를 옮기고, 스트림 올리기는 앱이 조각을 건네는 객체 `SftpWriter`로 낸다. 실패는 `SftpWriteFailure`가 대상이 그대로인지 모르는지를 함께 알린다. 계약은 위 "바인딩 API (2단계, SSH)"의 SFTP 쓰기 행 |
| 6b | attach 없는 SSH 세션의 상태 | 들어갔다(2단계 뒷부분). Rust 쪽은 `tasty-net-ssh`의 [SSH 세션 목록](ssh-backends.md#ssh-세션-목록)이다(transport 연결 목록은 바꾸지 않는다). FFI는 조회 `ssh_sessions()`를 연결 목록 조회와 나란히 내고, 세션 이벤트를 연결 목록 이벤트와 하나의 `EventStream`에 `NetEvent::SshSession` 변형으로 합친다. 앱이 이벤트 흐름을 늦게 열었거나 `Lagged`를 받은 뒤에는 두 조회로 상태를 다시 맞춘다. 계약은 위 "바인딩 API (2단계, SSH)"의 SSH 세션 목록 행 |
| 7 | 원격 Tasty attach 경로의 노출 범위 | FFI가 내는 것: 대상으로 연결 열기(포트 발견 → `direct-tcpip` → handshake v2는 Rust 안에서 한다), 열린 연결 위 `attach`·`request`·`bulk` 채널 열기, 채널 위 프레임 읽기·쓰기(바이트), 닫기, 연결 레코드의 포트·인스턴스 ID·상대 기기 ID. 프레임의 도메인 해석은 앱·tasty 쪽이다. FFI가 내지 않는 것: 연결 토큰. 토큰은 Rust 안에서 포트 발견 결과에서 handshake로만 간다. FFI 레코드·오류 메시지·`Debug`·이벤트·설정 조회 어디에도 토큰을 싣지 않고, 시험이 그 출력들에 토큰 문자열이 없는지 본다. `PeerTooOld`(숫자 포트만 돌려주는 상대)는 FFI 오류 변형이다 |
| 7+ | 요청 클라이언트, 상대 `caps`, `ResponseTooLarge`·`PeerTooOld`의 `evidence`, 발견과 터널의 대상 일치 | FFI는 transport의 [요청 클라이언트](transport.md#요청-클라이언트-dialer-쪽)를 객체로 감싸 호출과 닫기를 낸다. 상대 `caps`는 handshake 뒤 그 객체의 조회로 낸다(attach 링크 쪽 조회는 후속 작업이 정한다). `dial_request`가 `net.request`를 열기 조건으로 보지 않으므로 첫 호출 전 확인은 앱이 한다. `RequestError`는 변형마다 FFI 변형으로 옮기고 `ResponseTooLarge`를 따로 둔다. `PeerTooOld`는 두 경로(포트 발견의 `ConnectError::PeerTooOld`, handshake의 `HandshakeError::PeerTooOld`. `HandshakeError::Connect`에 싸인 앞의 것도) 모두 같은 FFI 변형에 `evidence`(`PortOnlyDiscovery`·`V1Ack`)를 싣는다. 발견과 터널의 대상이 다르면 [SSH 백엔드](ssh-backends.md#포트-발견과-터널의-대상-일치)의 `TargetMismatch`를 같은 이름의 FFI 변형으로 낸다. 객체·메서드 이름과 값 표현은 바인딩 크레이트 작업이 정한다 |
| 7b | `PeerKeyStore` | 앱이 구현하는 callback interface로 받는다([identity](identity.md)의 `get`·`pin_if_absent`·`replace`와 같은 세 메서드). 최초 등록의 원자성(`pin_if_absent`)은 앱 저장소가 지킨다. 키가 바뀌면 연결은 `PeerKeyMismatch`로 끝나고 라이브러리가 `replace`를 스스로 부르지 않는다. 다시 등록은 사용자가 확인한 뒤 앱이 부르는 FFI 메서드(`replace`를 거친다)로만 한다. 저장소 오류는 `HandshakeError::Store`처럼 앱의 오류 문자열을 담아 돌아온다 |
| 8 | 연결 목록·사유·`is_retryable()`·`EventStream::next(timeout)`·`AppEvent` | 위 "API 원칙"과 "앱 수명" |
| 9 | 앱 폴더의 기기 키 | `TastyNet::new`가 키 디렉터리를 받아 `DeviceKey::load_or_create`로 만든다. 비밀키는 FFI로 내지 않고 기기 ID만 낸다. `File::lock`이 Android에서 잠그는지는 연결 레코드 경로의 문제라 따로 확인하고 결과만 기록한다 |
| 10 | Android용 태그 | 앱이 소비하는 기준은 tasty 전환 태그(tasty가 이 레포 크레이트로 옮겨 가며 고정하는 태그)다. 앱은 따로 태그를 받지 않고 그 태그의 rev를 쓴다. 그 태그는 모바일 cross check(`aarch64-linux-android`·`x86_64-linux-android`, NDK API 29)가 통과한 커밋에만 붙인다. 정본은 [버전·호환](versioning.md#태그와-브랜치)의 태그 규칙이다. 태그를 붙인 사실을 앱 쪽에 알리는 경로는 이 설계 밖이다 |
| 11 | 내장 백엔드의 PowerShell·cmd 포트 발견 | Rust 쪽 시험이 맡는다. FFI에는 더할 것이 없다 |
| 12 | 라이브러리 모드의 Kotlin 패키지 이름 | 위 "크레이트". `uniffi.tasty_net`(`crates/tasty-net-ffi/uniffi.toml`). 앱은 덮어쓸 필요가 없다. `cdylib_name`은 두지 않는다 |
| 13 | 메모리 키와 `IdentityFile`·`IdentitiesOnly`, 세션 재사용 키 | Rust 쪽이다([SSH 백엔드의 android 요구](ssh-backends.md#android-요구의-자리) #2). FFI에는 더할 것이 없다 |
| 14 | 직접 LAN 연결 판정과 두 차단 사유 | 들어갔다(2단계 뒷부분). 위 [직접 LAN 연결](#직접-lan-연결-android-지역망-권한). 앱이 구현하는 지역망 판정 콜백 `LocalNetworkCheck` 하나와 `SshFailure`의 오류 변형 둘(`LocalNetworkDenied`·`LocalNetworkBlocked`). 계약은 위 "바인딩 API (2단계, SSH)"의 지역망 판정 행 |
| 15 | 의존 쪽 검사를 앱의 최종 그래프에서 | 위 [의존 쪽 검사](#의존-쪽-검사)의 앱 그래프 기준 |

## 모바일 cross check

CI 잡 둘이 있다(`.github/workflows/ci.yml`). 잡 설정과 NDK 판의 근거는 [CI](../dev-guide/ci.md#모바일-cross-check)에 있다.

| 잡 | 러너 | target | 준비 |
|---|---|---|---|
| `mobile-android` | `ubuntu-latest` | `aarch64-linux-android`, `x86_64-linux-android` | `rustup target add`, NDK 설치(판 고정, r30, `scripts/install-ndk.sh`), 위 "대상 target"의 `CC_<target>`·`AR_<target>`(`llvm-ar`)·`CARGO_TARGET_<TARGET>_LINKER` |
| `mobile-ios` | `macos-latest` | `aarch64-apple-ios`, `aarch64-apple-ios-sim` | `rustup target add` |

- 검사 단계 이름: `mobile-check`(`scripts/check.sh mobile-check <target>`). 로컬에 그 target이 없으면 단계는 실패하지 않고 "target 없음"을 한 줄로 알리고 건너뛴 target을 적는다. CI 잡은 건너뛰기를 실패로 본다(환경 변수 `MOBILE_CHECK_REQUIRE=1`로 구분).
- 명령(target마다, 모두 `--locked`): `cargo check --locked --target <t> -p <크레이트> --lib <feature 인자>`. 조합마다 위 "의존 쪽 검사"의 `cargo tree`를 같은 인자로 돌린다. 아래 표에서 지금 목록에 든 행은 `scripts/mobile-crates.list`에 한 줄씩 있다.

  | 크레이트 | feature 인자 | 목록에 드는 때 |
  |---|---|---|
  | `tasty-net-frame`, `tasty-net-identity`, `tasty-net-topology` | 없음(기본) | 모바일 cross check 작업부터 |
  | `tasty-net-transport` | `--no-default-features`(SSH 없음) | 같다 |
  | `tasty-net-rendezvous` | 없음(기본, `--lib`) | 같다 |
  | `tasty-net-p2p` | 없음(기본) | T3가 develop에 들어간 커밋부터 |
  | `tasty-net-pairing` | 없음 | 페어링 크레이트가 생긴 커밋부터 |
  | `tasty-net-ssh-config` | 없음 | 이식 크레이트가 생긴 커밋부터 |
  | `tasty-net-ssh` | `--no-default-features --features embedded-ssh` | 내장 백엔드 작업(2단계 feature)이 들어간 커밋부터 |
  | `tasty-net-transport` | `--no-default-features --features embedded-ssh` | 같다 |
  | `tasty-net-ffi` | 없음 | ffi 크레이트가 생긴 커밋부터 |

- transport 두 행은 P2P 없는 조합이다(feature `p2p`는 기본 꺼짐). transport+`p2p` 조합은 `tasty-net-ffi` 행이 본다(ffi가 transport에 `["embedded-ssh", "p2p"]`를 켠다).
- 그 전 단계에서 `tasty-net-ssh`는 목록에 없다. 1단계의 ssh에는 `system-ssh`만 있어 모바일 조합이 없기 때문이다. 목록에서 빼는 것은 이 문서가 모바일 대상이 아니라고 정한 것(`tasty-net-demo`, rendezvous 실행 파일)과 아직 없는 크레이트·조합뿐이다.
- `mobile-android` 잡이 정적 검사 `no-process-spawn`을 본다(소스만 읽으므로 한 잡). 생성 검사는 검사 단계 `ffi-bindgen`(`scripts/check.sh ffi-bindgen`)이다. 호스트에서 시험용 cdylib을 빌드해 Kotlin과 Swift를 한 번에 만든다. CI는 `clippy-test`의 Linux 잡에서 이 단계(생성 Kotlin 컴파일 포함)를, macOS 잡에서 생성 Swift 타입 검사 단계 `ffi-swift`를 부른다([CI](../dev-guide/ci.md#바인딩-생성-검사)). 생성 코드는 호스트와 관계없으므로 모바일 잡으로 나누지 않는다.
- `cargo check`는 링크하지 않으므로 NDK 링커 설정이 맞는지는 보지 않는다. C 코드 컴파일(`ring`)만 NDK clang과 `llvm-ar`을 쓴다. 링크까지 보는 검사(`cargo build --target`)는 앱 쪽 묶기에서 처음 필요해진다.

## D 기준과의 관계

D11(모바일 target 빌드 검사)을 [동작 수준 기준](done-criteria.md)에 넣는다. 내장 백엔드 attach 시험은 tasty 전환 기준에 넣지 않고 [모바일 공개 전 기준](done-criteria.md#모바일-공개-전-기준)으로 따로 둔다. D11을 판정할 잡은 `mobile-android`·`mobile-ios`다.

- 태그 규칙([버전·호환](versioning.md#태그와-브랜치))도 tasty 전환 태그를 모바일 cross check 통과 커밋에만 붙이게 하므로, 모바일 cross check CI가 tasty 전환 태그보다 먼저 있어야 한다. 그 CI는 이제 있다.
- D11은 판정 sha마다 위 cross check 표에서 "목록에 드는 때"를 채운 행 전체를 본다. T3가 들어온 뒤의 `tasty-net-p2p`, 이식 크레이트가 생긴 뒤의 `tasty-net-ssh-config`, 내장 백엔드 작업 뒤의 내장 조합 두 행도 그 커밋부터 든다.

## 따로 정한 것

| 항목 | 상태 |
|---|---|
| hotfix 태그의 판정 순서 | hotfix를 포함한 모든 태그는 버전 커밋을 먼저 push하고 그 커밋에서 수동 실행한 CI(`ci.yml`·`rendezvous.yml`, 모바일 cross check 포함)가 모두 success인 것을 본 뒤에 태그를 push한다. 버전 커밋과 태그를 한 번에 push하지 않는다. hotfix는 태그 없이 `main`에 push한 버전 커밋에서 수동 실행한 CI로 판정한다([버전·호환](versioning.md#태그와-브랜치)) |
| tasty 전환 뒤 태그의 모바일 조건 | 그 순서가 모든 태그에 적용되므로 tasty 전환 태그 뒤의 태그도 그 커밋의 모바일 cross check가 success여야 한다 |
| FFI의 요청 클라이언트와 오류 | 정했다(1단계). 객체 `RequestChannel`(`call`·`caps`·`has_cap`·`peer`·`finish`), `params`와 결과는 JSON 문자열, `Remote`는 `error_json`(JSON 문자열), attach 링크 쪽 `caps`도 낸다(`AttachLink::peer`·`has_cap`), `PeerTooOld`는 `HandshakeFailure::PeerTooOld { evidence }`. `TargetMismatch`는 SSH 경로와 함께 들어왔다(위 "바인딩 API (2단계, SSH)") |
| Kotlin 패키지 이름의 값 | 정했다(1단계). `uniffi.tasty_net`. 생성 검사가 두 네임스페이스의 Kotlin이 모두 입력 라이브러리(시험 cdylib) 이름을 싣는지 본다 |
| 지역망 판정 콜백과 두 오류의 FFI 모양 | 정했다(2단계 뒷부분, 위 "바인딩 API (2단계, SSH)"의 지역망 판정 행). 코어 쪽: 대기 상한 `embedded.local_network_check_timeout`(5 min), 실행 중 심벌을 찾는 방법(위 [직접 LAN 연결](#직접-lan-연결-android-지역망-권한)). |
