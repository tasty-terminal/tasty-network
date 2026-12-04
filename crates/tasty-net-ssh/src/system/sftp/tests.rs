//! The system SFTP child: its command line, its log file, and how its end is told, with fake
//! `ssh` programs (Unix shell scripts).

use std::path::Path;

use super::*;
use crate::system::discovery::DISCOVERY_FORCED_OPTIONS;
use crate::system::spawn::{NO_FORK_AFTER_AUTHENTICATION, NO_STDIN_NULL};

fn args(cmd: &std::process::Command) -> Vec<String> {
    cmd.get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// The path after `-E` as the command has it (not through a lossy string, so a path that is
/// not UTF-8 is the real one), and whether that file was there when the command was spawned.
fn log_arg(cmd: &std::process::Command) -> Option<(PathBuf, bool)> {
    let mut args = cmd.get_args();
    while let Some(arg) = args.next() {
        if arg == std::ffi::OsStr::new("-E") {
            let path = PathBuf::from(args.next()?);
            let there = path.exists();
            return Some((path, there));
        }
    }
    None
}

#[test]
fn the_child_runs_the_sftp_subsystem_with_its_log_and_no_connection_sharing() {
    let forced = [
        SESSION_TYPE_DEFAULT,
        NO_FORK_AFTER_AUTHENTICATION,
        NO_STDIN_NULL,
        "RequestTTY=no",
        DISCOVERY_FORCED_OPTIONS[0],
        DISCOVERY_FORCED_OPTIONS[1],
    ];
    let forced = sftp_forced(&forced);
    assert_eq!(
        forced,
        [
            NO_FORK_AFTER_AUTHENTICATION,
            NO_STDIN_NULL,
            "RequestTTY=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ForwardAgent=no",
            "ForwardX11=no",
            "LogLevel=INFO",
            "LogVerbose=none",
        ]
    );
    // An `ssh` before 8.7 (no `SessionType` among its exec options) gets no `LogVerbose`.
    let old = sftp_forced(&["RequestTTY=no"]);
    assert_eq!(
        old,
        [
            "RequestTTY=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ForwardAgent=no",
            "ForwardX11=no",
            "LogLevel=INFO",
        ]
    );
    let launcher = SshLauncher::new("/opt/ssh");
    let mut target = SshTarget::parse("me@box");
    target.extra_options = vec![
        "ControlMaster=auto".into(),
        "LogLevel=DEBUG3".into(),
        "LogVerbose=*".into(),
        "ClearAllForwardings=no".into(),
        "PermitLocalCommand=yes".into(),
        "ForwardAgent=yes".into(),
        "ForwardX11=yes".into(),
    ];
    let log = Path::new("/tmp/x y/ssh.log");
    let cmd = launcher.command_os(&target, &forced, &sftp_before(log), &[SFTP_SUBSYSTEM]);
    let args = args(&cmd);
    let at = |s: &str| args.iter().position(|a| a == s).expect(s);
    let (no_master, no_path) = (at("ControlMaster=no"), at("ControlPath=none"));
    let (s, e, dest) = (at("-s"), at("-E"), at("me@box"));
    let theirs = at("ControlMaster=auto");
    let (level, their_level) = (at("LogLevel=INFO"), at("LogLevel=DEBUG3"));
    let (verbose, their_verbose) = (at("LogVerbose=none"), at("LogVerbose=*"));
    // The forced options come before the target's own (the first value wins in `ssh`).
    assert!(no_master < theirs && no_path < theirs, "{args:?}");
    assert!(level < their_level && verbose < their_verbose, "{args:?}");
    for (ours, their) in [
        ("ClearAllForwardings=yes", "ClearAllForwardings=no"),
        ("PermitLocalCommand=no", "PermitLocalCommand=yes"),
        ("ForwardAgent=no", "ForwardAgent=yes"),
        ("ForwardX11=no", "ForwardX11=yes"),
    ] {
        assert!(at(ours) < at(their), "{ours} {args:?}");
    }
    assert!(s < theirs && e < theirs && theirs < dest, "{args:?}");
    assert_eq!(args[e + 1], "/tmp/x y/ssh.log");
    assert_eq!(&args[dest + 1..], ["sftp"]);
    assert!(
        !args.iter().any(|a| a == "--" || a == SESSION_TYPE_DEFAULT),
        "{args:?}"
    );
}

/// The SFTP child leaves out the descriptor state an sshd session hands this process on
/// Windows (`POSIX_FD_STATE`), as every `ssh` child of the launcher does.
#[cfg(windows)]
#[test]
fn the_sftp_child_does_not_inherit_the_descriptor_state() {
    use crate::system::spawn::POSIX_FD_STATE;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let hook = crate::SpawnHook::new(move |cmd: std::process::Command| {
        let fd_state: Vec<_> = cmd
            .get_envs()
            .filter(|(name, _)| {
                name.to_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(POSIX_FD_STATE))
            })
            .map(|(_, value)| value.map(|v| v.to_os_string()))
            .collect();
        record
            .lock()
            .unwrap()
            .push((fd_state, args(&cmd), log_arg(&cmd)));
        Err(io::Error::other("not started"))
    });
    let launcher = SshLauncher::new("ssh").with_spawn_hook(hook);
    let selected = SelectedBackend::system(
        crate::backend::BackendReason::Configured,
        PathBuf::from("ssh"),
    );
    let started = sftp(
        &launcher,
        &Embedded::default(),
        &SshTarget::parse("me@box"),
        selected,
    );
    assert!(started.is_err(), "the hook starts nothing");
    let seen = seen.lock().unwrap();
    // The SessionType check, then the SFTP child.
    let (fd_state, args, log) = seen.last().expect("the SFTP child reached the hook");
    assert!(args.iter().any(|a| a == "-s"), "{args:?}");
    assert_eq!(*fd_state, [None], "{args:?}");
    // The log file was made for the child and went when it did not start.
    let (log, there) = log.as_ref().expect("the SFTP child has its log");
    assert!(*there, "{}", log.display());
    assert!(!log.exists(), "{}", log.display());
}

/// The log file is made before the SFTP child is spawned; a child that does not start takes
/// it with it.
#[cfg(unix)]
#[test]
fn the_log_file_goes_when_the_sftp_child_does_not_start() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let hook = crate::SpawnHook::new(move |cmd: std::process::Command| {
        record.lock().unwrap().push((args(&cmd), log_arg(&cmd)));
        Err(io::Error::other("not started"))
    });
    let launcher = SshLauncher::new("ssh").with_spawn_hook(hook);
    let selected = SelectedBackend::system(
        crate::backend::BackendReason::Configured,
        PathBuf::from("ssh"),
    );
    let started = sftp(
        &launcher,
        &Embedded::default(),
        &SshTarget::parse("me@box"),
        selected,
    );
    assert!(started.is_err(), "the hook starts nothing");
    let seen = seen.lock().unwrap();
    // The SessionType check, then the SFTP child.
    let (args, log) = seen.last().expect("the SFTP child reached the hook");
    assert!(args.iter().any(|a| a == "-s"), "{args:?}");
    let (log, there) = log.as_ref().expect("the SFTP child has its log");
    assert!(*there, "{}", log.display());
    assert!(!log.exists(), "{}", log.display());
}

/// A log path that is not UTF-8 (Unix paths are bytes) reaches `ssh` as it is, so `ssh`
/// writes to the file made for it.
#[cfg(unix)]
#[test]
fn a_log_path_that_is_not_utf_8_goes_to_ssh_as_it_is() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let log = Path::new(OsStr::from_bytes(b"/tmp/not-utf-8-\xff\xfe/ssh.log"));
    let launcher = SshLauncher::new("/opt/ssh");
    let cmd = launcher.command_os(
        &SshTarget::parse("me@box"),
        &[],
        &sftp_before(log),
        &[SFTP_SUBSYSTEM],
    );
    let args: Vec<&OsStr> = cmd.get_args().collect();
    let e = args.iter().position(|a| *a == "-E").expect("-E");
    assert_eq!(args[e + 1], log.as_os_str());
    assert_eq!(args[e + 1].as_bytes(), b"/tmp/not-utf-8-\xff\xfe/ssh.log");
}

#[test]
fn the_log_file_is_new_for_each_child_and_goes_with_it() {
    let first = LogFile::create().unwrap();
    let second = LogFile::create().unwrap();
    assert_ne!(first.path, second.path);
    assert!(first.path.starts_with(std::env::temp_dir()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&first.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }
    std::fs::write(&first.path, b"0123456789").unwrap();
    assert_eq!(first.scan(4).tail.raw(), b"6789");
    assert_eq!(first.scan(100).tail.raw(), b"0123456789");
    assert!(!first.scan(100).refused);
    let path = first.path.clone();
    drop(first);
    assert!(!path.exists());
    drop(second);
}

#[test]
fn the_refusal_line_is_found_anywhere_in_a_long_log_and_the_tail_is_its_end() {
    let log = LogFile::create().unwrap();
    // The line falls across two pieces of the read, and much more log follows it.
    let mut text = vec![b'x'; READ_BUFFER - 10];
    text.extend_from_slice(b"\r\nsubsystem request failed on channel 0\r\n");
    for i in 0..2000 {
        text.extend_from_slice(format!("debug1: line {i}\n").as_bytes());
    }
    std::fs::write(&log.path, &text).unwrap();
    let scan = log.scan(16);
    assert!(scan.refused);
    assert_eq!(scan.tail.raw(), b"bug1: line 1999\n");
    // Bytes that are not UTF-8 are cut as bytes: the last 3 bytes, then made text.
    std::fs::write(&log.path, b"ab\xff\xfecd").unwrap();
    let scan = log.scan(3);
    assert!(!scan.refused);
    assert_eq!(scan.tail.raw(), b"\xfecd");
    assert_eq!(scan.tail.text(), "\u{fffd}cd");
}

/// Only a whole line of the refusal's shape that starts a record counts, wherever the read's
/// pieces cut it: the same words inside another line (a server message `ssh` logs, the remote
/// side's text) do not, nor after a line feed inside a record, and neither does a line longer
/// than a piece.
#[test]
fn only_the_whole_refusal_line_counts() {
    let refused = |text: &[u8]| {
        let log = LogFile::create().unwrap();
        std::fs::write(&log.path, text).unwrap();
        log.scan(16).refused
    };
    // The line as OpenSSH writes it with `-E`, a plain line feed, the last line without one,
    // and channel numbers of more digits.
    assert!(refused(
        b"debug1: x\r\nsubsystem request failed on channel 0\r\n"
    ));
    assert!(refused(b"subsystem request failed on channel 12\n"));
    assert!(refused(
        b"debug1: x\r\nsubsystem request failed on channel 3"
    ));
    // Each cut of the line between two pieces of the read, `\r` and `\n` too, and of the
    // record end before it.
    let line = b"subsystem request failed on channel 7\r\n";
    for cut in 0..=line.len() + 2 {
        // The first piece ends `cut` bytes into the record end before the line and the line.
        let mut text = vec![b'x'; READ_BUFFER - cut];
        text.extend_from_slice(b"\r\n");
        text.extend_from_slice(line);
        text.extend_from_slice(b"debug1: after\r\n");
        assert!(refused(&text), "cut {cut}");
    }
    // The words inside other lines.
    for other in [
        &b"debug1: Remote: subsystem request failed on channel 0\r\n"[..],
        b"debug1: Remote: x\r\nsubsystem request failed on channel 0 (sftp)\r\n",
        b"error: subsystem request failed on channel 0\r\n",
        b"subsystem request failed on channel \r\n",
        b"subsystem request failed on channel x1\r\n",
        b" subsystem request failed on channel 0\n",
        b"subsystem request failed on channel 0\r\r\n",
        // A line feed inside a record: the line after it does not start one.
        b"debug1: x\nsubsystem request failed on channel 3\r\n",
    ] {
        assert!(!refused(other), "{}", String::from_utf8_lossy(other));
    }
    // The line's words at the end of a line longer than a piece.
    let mut long = vec![b'x'; READ_BUFFER * 2];
    long.extend_from_slice(b"subsystem request failed on channel 0\r\n");
    assert!(!refused(&long));
}

/// A record that carries the remote side's text (each record `ssh` logs at INFO or above with
/// one: the disconnect reason, the server's offer that matched nothing, a channel the server
/// did not open, the methods of a refused authentication, a `PK_OK`'s signature type, a
/// forwarding path the server opened) may hold line feeds and carriage returns: the lines
/// after its start, within the longest record of the log, are not the refusal, whatever ends
/// them. A refusal past that span is.
#[test]
fn the_lines_of_a_server_message_in_the_log_are_not_the_refusal() {
    let refused = |text: &[u8]| {
        let log = LogFile::create().unwrap();
        std::fs::write(&log.path, text).unwrap();
        log.scan(16).refused
    };
    for text in [
        &b"Received disconnect from 192.0.2.7 port 22:2: bye\nsubsystem request failed on channel 0\r\nDisconnected from 192.0.2.7 port 22\r\n"[..],
        b"Received disconnect from 192.0.2.7 port 22:2: bye\r\nsubsystem request failed on channel 0\r\nDisconnected from 192.0.2.7 port 22\r\n",
        b"Received disconnect from 192.0.2.7 port 22:2: a\r\nb\r\nc\nsubsystem request failed on channel 0\r\n",
        b"Unable to negotiate with 192.0.2.7 port 22: no matching cipher found. Their offer: a\r\nsubsystem request failed on channel 0\r\n",
        b"channel 0: open failed: administratively prohibited: no\r\nsubsystem request failed on channel 0\r\n",
        b"channel 12: open failed: connect failed: x\nsubsystem request failed on channel 0\r\n",
        b"me@box: Permission denied (publickey,a\r\nsubsystem request failed on channel 0\r\n).\r\n",
        b"input_userauth_pk_ok: server replied to PK_OK with signature type a\r\nsubsystem request failed on channel 0\r\n",
        b"WARNING: Server requests forwarding for unknown path a\r\nsubsystem request failed on channel 0\r\n",
    ] {
        assert!(!refused(text), "{}", String::from_utf8_lossy(text));
    }
    // The span is the longest record: a server text can reach that far, not farther.
    let mut near = b"Received disconnect from 192.0.2.7 port 22:2: a\r\n".to_vec();
    near.resize(1000, b'b');
    near.extend_from_slice(b"\r\nsubsystem request failed on channel 0\r\n");
    assert!(!refused(&near));
    let mut past = b"Received disconnect from 192.0.2.7 port 22:2: a\r\n".to_vec();
    for i in 0..40 {
        past.extend_from_slice(format!("debug1: an own record of ssh {i}\r\n").as_bytes());
    }
    assert!(past.len() > 1023, "{}", past.len());
    past.extend_from_slice(b"subsystem request failed on channel 0\r\n");
    assert!(refused(&past));
    // Against: the same refusal right after a record of ssh's own, one about a channel that
    // carries no server text among them.
    assert!(refused(
        b"debug1: Sending subsystem: sftp\r\nsubsystem request failed on channel 0\r\n"
    ));
    assert!(refused(
        b"channel 0: free: client-session\r\nsubsystem request failed on channel 0\r\n"
    ));
}

/// Debug records (which the forced `LogLevel=INFO` and `LogVerbose=none` keep out of the log,
/// a target's `LogLevel DEBUG` or `LogVerbose` notwithstanding) hide no refusal after them: the server's debug messages
/// after a public key login, `ssh`'s own records, then the refusal.
#[test]
fn a_refusal_after_debug_records_is_the_refusal() {
    let log = LogFile::create().unwrap();
    std::fs::write(
        &log.path,
        b"debug1: Remote: /home/u/.ssh/authorized_keys:1: key options: agent-forwarding\r\n\
          debug1: Remote: /home/u/.ssh/authorized_keys:1: key options: agent-forwarding\r\n\
          debug1: Sending environment.\r\n\
          debug1: Sending subsystem: sftp\r\n\
          subsystem request failed on channel 0\r\n",
    )
    .unwrap();
    assert!(log.scan(16).refused);
}

/// A write to the child is done once the stdin thread wrote it, not once it was handed on
/// (russh-sftp starts the answer's timer then), and it is asked again with the same bytes
/// until then. A failed write stays undone, as do the writes after it (russh-sftp goes on
/// reading what came).
#[test]
fn a_write_to_the_child_is_done_once_it_was_written() {
    /// A child's input that takes a write once it is let.
    struct Gate {
        let_go: mpsc::Receiver<io::Result<()>>,
        got: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for Gate {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self.let_go.recv() {
                Ok(Ok(())) => {
                    self.got.lock().unwrap().extend_from_slice(buf);
                    Ok(buf.len())
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::Error::other("the test ended")),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (let_go, gate) = mpsc::channel();
    let got = Arc::new(Mutex::new(Vec::new()));
    let input = Gate {
        let_go: gate,
        got: Arc::clone(&got),
    };
    let (to_thread, from_link) = async_mpsc::unbounded_channel();
    let thread = std::thread::spawn(move || write_stdin(input, from_link));
    let mut stdin = ToStdin::new(to_thread);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        use tokio::io::AsyncWriteExt as _;
        let held = tokio::time::timeout(Duration::from_millis(200), stdin.write_all(b"one")).await;
        assert!(held.is_err(), "the write was done before the child took it");
        assert!(got.lock().unwrap().is_empty());
        let_go.send(Ok(())).unwrap();
        stdin.write_all(b"one").await.unwrap();
        assert_eq!(*got.lock().unwrap(), b"one");
        let_go
            .send(Err(io::Error::other("the child stopped reading")))
            .unwrap();
        let wait = Duration::from_millis(200);
        let failed = tokio::time::timeout(wait, stdin.write_all(b"two")).await;
        assert!(failed.is_err(), "the failed write was done: {failed:?}");
        let later = tokio::time::timeout(wait, stdin.write_all(b"three")).await;
        assert!(
            later.is_err(),
            "a write after the failed one was done: {later:?}"
        );
        stdin.shutdown().await.unwrap();
    });
    thread.join().unwrap();
    assert_eq!(*got.lock().unwrap(), b"one");
}

/// The scripted fakes are shell scripts.
#[cfg(unix)]
mod scripted {
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::SshSettings;
    use crate::backend::BackendReason;

    /// A fake `ssh` in a folder of its own, which goes with it.
    struct Scripted {
        /// The folder; it goes with the fake.
        _dir: crate::test_helper::TestDir,
        /// The program.
        script: PathBuf,
        /// Where the program wrote the path after `-E`.
        record: PathBuf,
    }

    /// A fake `ssh`: `-G` (the session type check) succeeds; otherwise it writes the path after
    /// `-E` to `<dir>/<name>.log-path` and runs `body`, where `$log` is that path.
    fn fake_ssh(name: &str, body: &str) -> Scripted {
        let dir = crate::test_helper::TestDir::new("sftp");
        let script = dir.join(name);
        let record = dir.join(format!("{name}.log-path"));
        let text = format!(
            "#!/bin/sh\n\
             case \" $* \" in *\" -G \"*) exit 0;; esac\n\
             log=''; prev=''\n\
             for a in \"$@\"; do [ \"$prev\" = '-E' ] && log=\"$a\"; prev=\"$a\"; done\n\
             echo \"$log\" > '{}'\n\
             {body}\n",
            record.display()
        );
        crate::write_test_script(&script, &text);
        Scripted {
            _dir: dir,
            script,
            record,
        }
    }

    fn open(program: &Path) -> Result<SftpClient, SftpError> {
        open_with(SshLauncher::new(program), program)
    }

    fn open_with(launcher: SshLauncher, program: &Path) -> Result<SftpClient, SftpError> {
        let selected = SelectedBackend::system(BackendReason::Configured, program.to_path_buf());
        sftp(
            &launcher,
            &Embedded::default(),
            &SshTarget::parse("me@box"),
            selected,
        )
    }

    /// The log file the fake recorded is removed, within a few seconds of the child's end.
    fn log_removed(record: &Path) {
        let log = PathBuf::from(std::fs::read_to_string(record).unwrap().trim());
        assert!(log.starts_with(std::env::temp_dir()), "{log:?}");
        let until = Instant::now() + Duration::from_secs(10);
        while log.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!log.exists(), "{log:?}");
    }

    #[test]
    fn a_refused_subsystem_in_the_log_is_subsystem_unavailable() {
        let fake = fake_ssh(
            "refused",
            "echo 'subsystem request failed on channel 0' >> \"$log\"\n\
             echo 'the remote side may print anything' >&2\nexit 255",
        );
        assert_eq!(
            open(&fake.script).unwrap_err(),
            SftpError::SubsystemUnavailable
        );
        log_removed(&fake.record);
    }

    #[test]
    fn a_refusal_line_before_a_log_longer_than_the_tail_is_subsystem_unavailable() {
        let limit = SshSettings::new().stderr_detail_limit();
        let fake = fake_ssh(
            "refused-verbose",
            &format!(
                "echo 'subsystem request failed on channel 0' >> \"$log\"\n\
                 i=0; while [ $i -lt {limit} ]; do echo \"debug1: after the refusal $i\" >> \"$log\"; \
                 i=$((i+1)); done\nexit 255"
            ),
        );
        assert_eq!(
            open(&fake.script).unwrap_err(),
            SftpError::SubsystemUnavailable
        );
        log_removed(&fake.record);
    }

    #[test]
    fn a_child_that_ends_before_sftp_gives_its_exit_and_both_tails() {
        let fake = fake_ssh(
            "denied",
            "echo 'me@box: Permission denied (publickey).' >> \"$log\"\n\
             echo 'remote-err' >&2\nexit 255",
        );
        match open(&fake.script).unwrap_err() {
            SftpError::EndedBeforeSftp {
                ssh_exit,
                stderr_tail,
            } => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(255)));
                assert_eq!(
                    stderr_tail,
                    "me@box: Permission denied (publickey).\nremote-err\n"
                );
            }
            other => panic!("{other:?}"),
        }
        log_removed(&fake.record);
        // What the remote side printed does not count as the log's line.
        let fake = fake_ssh(
            "remote-says-it",
            "echo 'subsystem request failed on channel 0' >&2\nexit 1",
        );
        match open(&fake.script).unwrap_err() {
            SftpError::EndedBeforeSftp { ssh_exit, .. } => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(1)));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_stderr_tail_is_at_most_the_detail_limit() {
        let fake = fake_ssh(
            "long",
            "i=0; while [ $i -lt 400 ]; do echo \"log line $i\" >> \"$log\"; i=$((i+1)); done\n\
             echo 'last-err' >&2\nexit 255",
        );
        let limit = SshSettings::new().stderr_detail_limit();
        match open(&fake.script).unwrap_err() {
            SftpError::EndedBeforeSftp { stderr_tail, .. } => {
                assert!(stderr_tail.len() <= limit, "{}", stderr_tail.len());
                assert!(
                    stderr_tail.ends_with("log line 399\nlast-err\n"),
                    "{stderr_tail}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_cancel_stops_the_open_and_ends_the_child() {
        let fake = fake_ssh("hangs", "exec sleep 60");
        let cancel = SshCancel::new();
        let later = cancel.clone();
        let running = fake.record.clone();
        // The cancel comes once the child runs (it has written its record), not on a clock.
        let canceller = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(10);
            while !running.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            later.request_cancel();
        });
        let started = Instant::now();
        let got = {
            let _scope = cancel.scope();
            open(&fake.script)
        };
        canceller.join().unwrap();
        assert_eq!(got.unwrap_err(), SftpError::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(20));
        // The child was ended and reaped: its log goes with it.
        log_removed(&fake.record);
    }

    /// A shell line that leaves descendants writing on stderr without a pause (`yes` through
    /// `head`, at most 20 GB), `head`'s PID in `orphan`'s file; ending it ends `yes` at its next
    /// write.
    fn writer(orphan: &crate::test_helper::Orphan) -> String {
        let pid = orphan.pid_file().display();
        format!(
            "yes spam | head -c 20000000000 >&2 & \
             echo $! > '{pid}.partial' && mv '{pid}.partial' '{pid}'"
        )
    }

    /// The PID in `orphan`'s file, once it is there.
    fn held(orphan: &crate::test_helper::Orphan) -> u32 {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(pid) = std::fs::read_to_string(orphan.pid_file()) {
                return pid.trim().parse().unwrap();
            }
            assert!(Instant::now() < until, "no descendant");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A descendant that keeps writing after `ssh` exited holds the end, as it holds an exec
    /// without a deadline (its output and what `ssh` left cannot be told apart), until the
    /// client ends: a cancelled open, and a closed client, end it at once and remove the log
    /// while the descendant still writes. The read timeout (`discovery.poll_max`) is its
    /// largest, 1 s: on a loaded machine (the whole suite on macOS) even `yes` paused for more
    /// than the default 50 ms, which drained the output and ended the open before the cancel.
    #[test]
    fn a_descendant_that_keeps_writing_holds_the_end_until_the_client_ends() {
        let slow = |program: &Path| {
            let mut settings = crate::SshSettings::new();
            settings
                .set(
                    "discovery.poll_max",
                    crate::settings::Value::Duration(Duration::from_secs(1)),
                )
                .unwrap();
            open_with(SshLauncher::new(program).with_settings(settings), program)
        };
        // During the open: the cancel.
        let mut orphan = crate::test_helper::Orphan::new("sftp-writer-open");
        let fake = fake_ssh("writer-open", &format!("{}\nexit 3", writer(&orphan)));
        let cancel = SshCancel::new();
        let later = cancel.clone();
        let pid_file = orphan.pid_file().to_path_buf();
        let canceller = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(10);
            while !pid_file.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            // `ssh` exits right after; the open waits on the outputs by then.
            std::thread::sleep(Duration::from_secs(1));
            later.request_cancel();
            Instant::now()
        });
        let got = {
            let _scope = cancel.scope();
            slow(&fake.script)
        };
        let returned = Instant::now();
        let cancelled = canceller.join().unwrap();
        assert_eq!(got.unwrap_err(), SftpError::Cancelled);
        // It waited up to the cancel, and ended within a look (`discovery.poll_max`) after it.
        assert!(returned >= cancelled);
        log_removed(&fake.record);
        assert!(cancelled.elapsed() < Duration::from_secs(4));
        assert!(crate::test_helper::process_runs(held(&orphan)));
        assert!(orphan.end(), "the descendant did not end");
        // After the open: the close.
        let mut orphan = crate::test_helper::Orphan::new("sftp-writer-close");
        let fake = fake_ssh(
            "writer-close",
            &format!(
                "printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\n{}\nexit 0",
                writer(&orphan)
            ),
        );
        let client = slow(&fake.script).unwrap();
        let pid = held(&orphan);
        std::thread::sleep(Duration::from_secs(1));
        let closing = Instant::now();
        let _closed = client.close();
        // Within a look and the close's wait for the end (`discovery.stderr_grace` and one
        // `discovery.poll_max`).
        assert!(closing.elapsed() < Duration::from_secs(4));
        log_removed(&fake.record);
        assert!(closing.elapsed() < Duration::from_secs(5));
        assert!(crate::test_helper::process_runs(pid));
        assert!(orphan.end(), "the descendant did not end");
    }

    /// A server that writes on and on past its version, with nothing asked: what waits for
    /// russh-sftp stops at the bound of the requests waiting, the stream ends out of bounds and
    /// the child is ended, rather than the stdout piling up in memory.
    #[test]
    fn a_stdout_past_what_the_requests_ask_for_ends_the_child() {
        let fake = fake_ssh(
            "flood",
            "printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\nexec yes flood",
        );
        let started = Instant::now();
        let failed = match open(&fake.script) {
            Ok(client) => client.metadata("/").unwrap_err(),
            Err(e) => e,
        };
        match failed {
            SftpError::Other {
                code: None,
                message,
            } => assert!(
                // The bound of what waits, or the first packet after the version (the words
                // as a length past `sftp.max_packet`), whichever the stream reached first.
                message.contains("wait for the SFTP client") || message.contains("a packet of"),
                "{message}"
            ),
            other => panic!("{other:?}"),
        }
        // The child (`yes`) was ended and reaped: its log goes with it.
        log_removed(&fake.record);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    /// Output that is not SFTP and longer than what may wait before the version (2 MiB of a
    /// login script's words), then the exit: the exit tells why (`EndedBeforeSftp`), as for
    /// a short one, and the stream does not end out of bounds.
    #[test]
    fn a_long_output_that_is_not_sftp_then_the_exit_is_ended_before_sftp() {
        let fake = fake_ssh(
            "chatty",
            "yes 'Welcome to the build box' | head -c 2097152\nexit 4",
        );
        match open(&fake.script).map(|_| ()) {
            Err(SftpError::EndedBeforeSftp { ssh_exit, .. }) => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(4)));
            }
            other => panic!("{other:?}"),
        }
        log_removed(&fake.record);
    }

    /// A DATA that carries more than its READ asked for ends the stream before russh-sftp
    /// reads it, and the child with it, while the client and the file are still held (the
    /// child would sleep 30 s otherwise). The fake answers each request once it came: the
    /// version, a handle for the open (id 1), then the head of a DATA for the read (id 2),
    /// a packet within `sftp.max_packet` whose data length is past the read's.
    #[test]
    fn a_data_past_its_read_ends_the_child_while_the_client_is_held() {
        let fake = fake_ssh(
            "long-data",
            "next() { dd bs=65536 count=1 >/dev/null 2>&1; }\n\
             next; printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\n\
             next; printf '\\000\\000\\000\\012\\146\\000\\000\\000\\001\\000\\000\\000\\001h'\n\
             next; printf '\\000\\000\\000\\015\\147\\000\\000\\000\\002\\177\\377\\377\\377'\n\
             exec sleep 30",
        );
        let started = Instant::now();
        let client = open(&fake.script).unwrap();
        let file = client.open("/f").unwrap();
        match file.read(10) {
            Err(SftpError::Other {
                code: None,
                message,
            }) => assert!(message.contains("carries 2147483647 bytes"), "{message}"),
            other => panic!("{other:?}"),
        }
        // The child was ended and reaped (its log goes with it), the client still held.
        log_removed(&fake.record);
        assert!(started.elapsed() < Duration::from_secs(20));
        drop(file);
        drop(client);
    }

    /// A child that answers the version and reads no more of its input: a request longer than
    /// the pipe holds is not written, and once the write did not move for `sftp.request_timeout`
    /// the stream ends and the child with it. That request is a `Timeout`; each call after it
    /// is `SessionLost`, at once (nothing more piles up in russh-sftp).
    #[test]
    fn a_child_that_reads_no_input_ends_the_stream_at_one_request_timeout() {
        let fake = fake_ssh(
            "deaf",
            "printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\nexec sleep 30",
        );
        let mut settings = SshSettings::new();
        settings
            .set(
                "sftp.request_timeout",
                crate::settings::Value::Duration(Duration::from_secs(1)),
            )
            .unwrap();
        let client = open_with(
            SshLauncher::new(&fake.script).with_settings(settings),
            &fake.script,
        )
        .unwrap();
        let long = format!("/{}", "a".repeat(512 * 1024));
        let started = Instant::now();
        assert_eq!(client.metadata(&long).unwrap_err(), SftpError::Timeout);
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(1) && took < Duration::from_secs(6),
            "{took:?}"
        );
        // The child is ended and reaped while the client is still held.
        log_removed(&fake.record);
        let state = client.state_weak().upgrade().unwrap();
        assert!(matches!(
            state.ended(),
            Some(LinkEnd::Stalled { waited }) if waited == Duration::from_secs(1)
        ));
        for path in ["/", "/x"] {
            let started = Instant::now();
            assert_eq!(client.metadata(path).unwrap_err(), SftpError::SessionLost);
            assert!(started.elapsed() < Duration::from_millis(500), "{path}");
        }
        drop(client);
    }

    /// The client dropped while a file is held, then the file: the file's close goes to a child
    /// that is ended (or ends right after its answer), whose input fails. Every task of the
    /// stream ends and lets the stream and the child go: nothing holds the stream's state.
    #[test]
    fn nothing_of_the_stream_is_left_after_the_client_and_its_last_file_are_dropped() {
        for (name, then) in [("handle-exit", "exit 0"), ("handle-sleep", "exec sleep 30")] {
            let fake = fake_ssh(
                name,
                &format!(
                    "next() {{ dd bs=65536 count=1 >/dev/null 2>&1; }}\n\
                     next; printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\n\
                     next; printf '\\000\\000\\000\\012\\146\\000\\000\\000\\001\\000\\000\\000\\001h'\n\
                     {then}"
                ),
            );
            let client = open(&fake.script).unwrap();
            let file = client.open("/f").unwrap();
            let state = client.state_weak();
            drop(client);
            drop(file);
            let until = Instant::now() + Duration::from_secs(10);
            while state.strong_count() > 0 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(state.strong_count(), 0, "{name}");
            log_removed(&fake.record);
        }
    }

    /// With no grace (`discovery.stderr_grace` 0) and the slowest look (`discovery.poll_max`
    /// 1 s), output that is not SFTP fails the exchange at once while a quiet descendant holds
    /// the outputs: the end comes only after the exit's detection and two reads that time out,
    /// and the failure waits for it, so it still tells the exit rather than a bare failure.
    #[test]
    fn a_failure_waits_for_the_end_with_no_grace_and_the_slowest_look() {
        let mut settings = crate::SshSettings::new();
        settings
            .set(
                "discovery.stderr_grace",
                crate::settings::Value::Duration(Duration::ZERO),
            )
            .unwrap()
            .set(
                "discovery.poll_max",
                crate::settings::Value::Duration(Duration::from_secs(1)),
            )
            .unwrap();
        let mut orphan = crate::test_helper::Orphan::new("sftp-no-grace");
        let pid = orphan.pid_file().display().to_string();
        let fake = fake_ssh(
            "no-grace",
            &format!(
                "sleep 30 & echo $! > '{pid}.partial' && mv '{pid}.partial' '{pid}'
                 printf 'not sftp'
exit 3"
            ),
        );
        let started = Instant::now();
        let got = open_with(
            SshLauncher::new(&fake.script).with_settings(settings),
            &fake.script,
        );
        match got.unwrap_err() {
            SftpError::EndedBeforeSftp { ssh_exit, .. } => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(3)));
            }
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(10));
        log_removed(&fake.record);
        assert!(orphan.end(), "the descendant did not end");
    }
}

/// The output side on both systems: the fakes are shell scripts on Unix and batch files on
/// Windows, where the `ssh` child is the batch file's `cmd.exe`.
mod both {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::backend::BackendReason;
    use crate::system::output::{OutputPipes, OutputRead, output_pair};

    /// How long a test waits for what should come at once.
    const BOUND: Duration = Duration::from_secs(10);

    /// An SFTP `VERSION` packet (length 5, type 2, version 3): what a server answers first.
    const VERSION: [u8; 9] = [0, 0, 0, 5, 2, 0, 0, 0, 3];

    /// A fake `ssh` in a folder of its own: `-G` (the session type check) succeeds; otherwise
    /// it writes the path after `-E` to `log-path` in its folder and runs the body for this
    /// system, where the folder is `$FAKE` (Unix) or `%FAKE%` (Windows).
    struct Fake {
        /// The folder; it goes with the fake.
        dir: crate::test_helper::TestDir,
        program: PathBuf,
    }

    impl Fake {
        fn dir(name: &str) -> crate::test_helper::TestDir {
            crate::test_helper::TestDir::new(&format!("sftp-both-{name}"))
        }

        #[cfg(unix)]
        fn new(name: &str, unix: &str, _windows: &str) -> Self {
            let dir = Self::dir(name);
            let program = dir.join("ssh");
            let text = format!(
                "#!/bin/sh\n\
                 FAKE='{}'\n\
                 case \" $* \" in *\" -G \"*) exit 0;; esac\n\
                 log=''; prev=''\n\
                 for a in \"$@\"; do [ \"$prev\" = '-E' ] && log=\"$a\"; prev=\"$a\"; done\n\
                 echo \"$log\" > \"$FAKE/log-path\"\n\
                 {unix}\n",
                dir.display()
            );
            crate::write_test_script(&program, &text);
            Self { dir, program }
        }

        /// The batch file reads its arguments one by one (`cmd.exe` splits `-o Key=Value` at
        /// `=` too, which leaves `-G` and the path after `-E` whole).
        #[cfg(windows)]
        fn new(name: &str, _unix: &str, windows: &str) -> Self {
            let dir = Self::dir(name);
            let program = dir.join("ssh.cmd");
            // `%` is the one character of a Windows path that `cmd.exe` still expands inside
            // quotes, so it is doubled.
            let text = format!(
                "@echo off\r\nset \"FAKE={}\"\r\nset \"log=\"\r\n\
                 :args\r\nif \"%~1\"==\"\" goto run\r\nif \"%~1\"==\"-G\" exit /b 0\r\n\
                 if \"%~1\"==\"-E\" set \"log=%~2\"\r\nshift\r\ngoto args\r\n\
                 :run\r\n>\"%FAKE%\\log-path\" echo %log%\r\n{}\r\n",
                dir.display().to_string().replace('%', "%%"),
                windows.replace('\n', "\r\n"),
            );
            std::fs::write(&program, text).unwrap();
            Self { dir, program }
        }

        fn file(&self, name: &str, bytes: &[u8]) {
            std::fs::write(self.dir.join(name), bytes).unwrap();
        }

        fn open(&self) -> Result<SftpClient, SftpError> {
            self.open_with(OutputPipes::open)
        }

        fn open_with(
            &self,
            pipes: impl FnOnce(Duration) -> io::Result<OutputPipes>,
        ) -> Result<SftpClient, SftpError> {
            let launcher = SshLauncher::new(&self.program);
            let selected = SelectedBackend::system(BackendReason::Configured, self.program.clone());
            sftp_with(
                &launcher,
                &Embedded::default(),
                &SshTarget::parse("me@box"),
                selected,
                pipes,
            )
        }

        /// The log file of the last child, waited for until `BOUND` to be removed: `true`
        /// once it is gone.
        fn log_removed(&self) -> bool {
            let text = std::fs::read_to_string(self.dir.join("log-path")).unwrap();
            let log = PathBuf::from(text.trim());
            assert!(log.starts_with(std::env::temp_dir()), "{log:?}");
            comes(|| !log.exists())
        }
    }

    /// Whether `done` comes within `BOUND`.
    fn comes(mut done: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + BOUND;
        loop {
            if done() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The child writes its last stdout right before it exits: the client gets it, whatever
    /// the readers' timing. On Windows the end of the read is judged by the pipe's emptiness
    /// as on Unix, not by a quiet time, so the bytes are not cut. Twenty runs.
    #[test]
    fn the_last_stdout_before_the_exit_reaches_the_client() {
        let fake = Fake::new(
            "last-stdout",
            "cat \"$FAKE/version\"; exit 3",
            "type \"%FAKE%\\version\"\nexit /b 3",
        );
        fake.file("version", &VERSION);
        for run in 0..20 {
            let client = fake
                .open()
                .unwrap_or_else(|e| panic!("run {run}: the version was lost: {e:?}"));
            // The stream's end came after the version: the session is gone.
            assert_eq!(client.metadata("/x").unwrap_err(), SftpError::SessionLost);
            drop(client);
            assert!(fake.log_removed(), "run {run}");
        }
    }

    /// The child writes its last stderr right before it exits: it is the tail of the end.
    /// Twenty runs.
    #[test]
    fn the_last_stderr_before_the_exit_is_the_tail_of_the_end() {
        let fake = Fake::new(
            "last-stderr",
            "cat \"$FAKE/words\" >&2; exit 3",
            "type \"%FAKE%\\words\" 1>&2\nexit /b 3",
        );
        fake.file("words", b"the last words before the exit\n");
        for run in 0..20 {
            match fake.open().unwrap_err() {
                SftpError::EndedBeforeSftp {
                    ssh_exit,
                    stderr_tail,
                } => {
                    assert_eq!(ssh_exit, Some(ExitStatus::Code(3)), "run {run}");
                    assert_eq!(stderr_tail, "the last words before the exit\n", "run {run}");
                }
                other => panic!("run {run}: {other:?}"),
            }
            assert!(fake.log_removed(), "run {run}");
        }
    }

    /// This side's end of an output whose reads fail as a pipe's I/O can (not its end). It
    /// holds the real end, so the child's writes go on, and its first read fails once `ready`
    /// (or after `BOUND`).
    struct Failing {
        _real: Box<dyn OutputRead>,
        ready: PathBuf,
    }

    impl io::Read for Failing {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            let _ready = comes(|| self.ready.exists());
            Err(io::Error::other("an injected read failure"))
        }
    }

    impl OutputRead for Failing {
        fn settle(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Output pipes that do not open end the open before a child starts, as a session error.
    /// The log file made before them goes too; its name is not known here, so that is seen by
    /// a run under an empty temporary folder that ends with none of these logs left.
    #[cfg(unix)]
    #[test]
    fn output_pipes_that_do_not_open_end_the_open_before_a_child() {
        let fake = Fake::new("no-pipes", "exit 0", "exit /b 0");
        let failing = |_timeout| -> io::Result<OutputPipes> { Err(io::Error::other("no pipes")) };
        match fake.open_with(failing).unwrap_err() {
            SftpError::Backend(SshBackendError::Session { detail }) => {
                assert!(detail.contains("output pipes did not open"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        // No child ran: it would have written the path after `-E`.
        assert!(!fake.dir.join("log-path").exists());
    }

    /// A read of either output that fails otherwise than with its end loses what is left in
    /// it: the open ends at once as an output that is not whole, the child is ended, and its
    /// log goes.
    #[test]
    fn a_failed_read_ends_the_open_as_an_output_that_is_not_whole() {
        let fake = Fake::new(
            "failed-read",
            "echo > \"$FAKE/running\"; exec sleep 60",
            "echo.>\"%FAKE%\\running\"\n:wait\nping -n 2 127.0.0.1 >nul 2>nul\ngoto wait",
        );
        let ready = fake.dir.join("running");
        for stream in [ExecStream::Stdout, ExecStream::Stderr] {
            let _stale = std::fs::remove_file(&ready);
            let failing = |timeout| {
                let OutputPipes {
                    stdout,
                    stderr,
                    ours: (out, err),
                } = OutputPipes::open(timeout)?;
                let fail = |real| -> Box<dyn OutputRead> {
                    Box::new(Failing {
                        _real: real,
                        ready: ready.clone(),
                    })
                };
                let ours = match stream {
                    ExecStream::Stdout => (fail(out), err),
                    ExecStream::Stderr => (out, fail(err)),
                };
                Ok(OutputPipes {
                    stdout,
                    stderr,
                    ours,
                })
            };
            let started = Instant::now();
            match fake.open_with(failing).unwrap_err() {
                SftpError::Backend(SshBackendError::Session { detail }) => {
                    assert!(
                        detail.contains(&format!("ssh {}", stream.name())),
                        "{detail}"
                    );
                    assert!(detail.contains("not whole"), "{detail}");
                }
                other => panic!("{}: {other:?}", stream.name()),
            }
            // Long before the child's 60 s: it was ended, and reaped (its log goes after that).
            assert!(started.elapsed() < Duration::from_secs(20));
            assert!(fake.log_removed(), "{}", stream.name());
        }
    }

    /// A child that already ended, for the parts that need one.
    fn ended_child() -> Arc<Running> {
        let mut exits = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/c", "exit 0"]);
            c
        } else {
            std::process::Command::new("true")
        };
        let mut child = exits.spawn().unwrap();
        child.wait().unwrap();
        Arc::new(Running {
            child: Mutex::new(child),
            killed: AtomicBool::new(false),
        })
    }

    /// A reader of stdout over `state`, after the exit, sending to `to_link`.
    fn reader(state: &Arc<LinkState>, to_link: Option<Feed>) -> Reader {
        let flow = Arc::new(Flow::default());
        flow.exited.store(true, Ordering::Release);
        let (done, _readers_done) = mpsc::channel();
        Reader {
            stream: ExecStream::Stdout,
            to_link,
            tail: None,
            state: Arc::clone(state),
            running: ended_child(),
            flow,
            done,
        }
    }

    /// An output end that counts its reads.
    struct Counted {
        inner: Box<dyn OutputRead>,
        reads: Arc<AtomicUsize>,
    }

    impl io::Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read(buf)
        }
    }

    impl OutputRead for Counted {
        fn settle(&mut self) -> io::Result<()> {
            self.inner.settle()
        }
    }

    /// How many reads a reader makes in `span` on an output a descendant holds and writes
    /// nothing on, with a read timeout of 1 ms, after the exit and with the end recorded or
    /// not.
    fn reads_on_a_quiet_output(ended: bool, span: Duration) -> usize {
        let (ours, theirs) = output_pair(Duration::from_millis(1)).unwrap();
        let state = Arc::new(LinkState::default());
        if ended {
            state.end(LinkEnd::Lost);
        }
        let reader = reader(&state, None);
        let reads = Arc::new(AtomicUsize::new(0));
        let pipe = Counted {
            inner: ours,
            reads: Arc::clone(&reads),
        };
        let thread = std::thread::spawn(move || reader.run(Box::new(pipe)));
        std::thread::sleep(span);
        let seen = reads.load(Ordering::Relaxed);
        // The descendant lets go: the reader reads the end and is gone.
        drop(theirs);
        thread.join().unwrap();
        seen
    }

    /// Once the end is recorded, a reader whose output a descendant still holds does not wake
    /// every read timeout: it sleeps in its read until the output ends, as the system exec's
    /// readers do, and hands nothing more to the stream.
    #[test]
    fn a_reader_past_the_end_sleeps_in_its_read_and_hands_nothing_on() {
        // Long enough for 20 timeouts on Windows too, where a wait of 1 ms takes up to a timer
        // tick (about 16 ms).
        let span = Duration::from_secs(1);
        let past = reads_on_a_quiet_output(true, span);
        // Against: before the end each timeout is a new read.
        let running = reads_on_a_quiet_output(false, span);
        assert!(running > 20, "{running} reads before the end");
        assert!(past <= 3, "{past} reads past the end (against {running})");
        // What comes after the end is a descendant's: it does not pile up on the stream.
        let state = Arc::new(LinkState::default());
        let limits = crate::sftp::LinkLimits::of(&crate::SshSettings::new());
        let (to_link, mut incoming) =
            crate::sftp::feed(Arc::clone(&state), limits, Box::new(|| {}));
        let reader = reader(&state, Some(to_link));
        reader.take(b"before");
        state.end(LinkEnd::Lost);
        reader.take(b"after");
        assert_eq!(incoming.try_next(), Some(Some(b"before".to_vec())));
        assert_eq!(incoming.try_next(), None);
    }

    /// A descendant of `ssh` keeps both outputs and writes nothing after `ssh` exited: the
    /// open ends with what `ssh` left, and its log is removed, while the descendant still
    /// runs.
    #[test]
    fn a_quiet_descendant_holds_neither_the_end_nor_the_log() {
        let mut orphan = crate::test_helper::Orphan::new("sftp-quiet");
        let pid = orphan.pid_file().display().to_string();
        let exe = std::env::current_exe().unwrap().display().to_string();
        let fake = Fake::new(
            "quiet-descendant",
            &format!(
                "sleep 30 & echo $! > '{pid}.partial' && mv '{pid}.partial' '{pid}'\n\
                 printf 'last words' >&2; exit 3"
            ),
            // The helper leaves a grandchild that sleeps 30 s with both outputs and exits 3.
            &format!(
                "set \"{env}=orphan:30:3:{pid}\"\n\
                 \"{exe}\" {entry} --exact --nocapture --test-threads=1\nexit /b %ERRORLEVEL%",
                env = crate::test_helper::ENV,
                entry = crate::test_helper::ENTRY,
                pid = pid.replace('%', "%%"),
                exe = exe.replace('%', "%%"),
            ),
        );
        let started = Instant::now();
        let ended = fake.open().unwrap_err();
        // On Windows the helper's harness writes lines on stdout first, so only Unix knows the
        // exact end.
        if cfg!(unix) {
            match ended {
                SftpError::EndedBeforeSftp {
                    ssh_exit,
                    stderr_tail,
                } => {
                    assert_eq!(ssh_exit, Some(ExitStatus::Code(3)));
                    assert_eq!(stderr_tail, "last words");
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(fake.log_removed());
        // All of it long before the descendant's 30 s (the bound leaves room for a loaded
        // machine, where a first run of new programs is slow), and the descendant still runs.
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{:?}",
            started.elapsed()
        );
        let held: u32 = std::fs::read_to_string(orphan.pid_file())
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            crate::test_helper::process_runs(held),
            "the descendant ended"
        );
        assert!(orphan.end(), "the descendant did not end");
    }
}
