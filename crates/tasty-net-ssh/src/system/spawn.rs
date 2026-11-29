//! How this crate starts `ssh`: the program, host key checking, and the child creation hook.
//! Every `ssh` child of this crate is created through a [`SpawnHook`].

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{AppliedOption, SshSettings, SshTarget, push_opts, resolve_ssh_path};

/// Signature of a custom child creation function.
pub type SpawnFn = dyn Fn(Command) -> io::Result<Child> + Send + Sync;

/// Creates the `ssh` children of this crate: tunnel children and port discovery children.
///
/// The default hook runs [`Command::spawn`]. A host that must bind its children to its own
/// lifetime (for example so that a tunnel does not outlive a killed host) installs its own
/// function with [`SpawnHook::new`]. The hook is the only place where this crate creates a
/// child. It may run on a short-lived worker thread; if the host needs the fork to happen on a
/// particular thread, the hook hands the command over to that thread itself.
#[derive(Clone, Default)]
pub struct SpawnHook {
    custom: Option<Arc<SpawnFn>>,
}

impl SpawnHook {
    /// A hook that creates every child with `spawn`.
    pub fn new(spawn: impl Fn(Command) -> io::Result<Child> + Send + Sync + 'static) -> Self {
        Self {
            custom: Some(Arc::new(spawn)),
        }
    }

    /// Creates the child of `cmd`. The command's stdio is already set by the caller.
    pub fn spawn(&self, mut cmd: Command) -> io::Result<Child> {
        match &self.custom {
            Some(spawn) => spawn(cmd),
            None => cmd.spawn(),
        }
    }

    /// Whether this is the default hook ([`Command::spawn`]).
    pub fn is_default(&self) -> bool {
        self.custom.is_none()
    }
}

impl fmt::Debug for SpawnHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpawnHook")
            .field("custom", &self.custom.is_some())
            .finish()
    }
}

/// How to start `ssh`: the program, whether host keys are checked automatically, the child
/// creation hook, and the settings ([`SshSettings`]). Tunnels and port discovery take it.
#[derive(Clone, Debug)]
pub struct SshLauncher {
    program: PathBuf,
    verify: bool,
    spawn_hook: SpawnHook,
    settings: SshSettings,
    /// This ssh refused `ForkAfterAuthentication` (OpenSSH before 8.7). Shared by clones, so
    /// later tunnels leave the option out at once.
    fork_option_refused: Arc<AtomicBool>,
    /// Whether each program knows `SessionType` (OpenSSH 8.7 and later), by its path. Shared
    /// by clones, so each program is asked once ([`Self::knows_session_type`]).
    session_type: Arc<Mutex<HashMap<PathBuf, bool>>>,
}

impl SshLauncher {
    /// Starts `program` as ssh, without automatic host key checking and with the default hook.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            verify: false,
            spawn_hook: SpawnHook::default(),
            settings: SshSettings::default(),
            fork_option_refused: Arc::new(AtomicBool::new(false)),
            session_type: Arc::default(),
        }
    }

    /// Starts the system ssh ([`resolve_ssh_path`]).
    pub fn system() -> Self {
        Self::new(resolve_ssh_path())
    }

    /// With `verify`, `-o StrictHostKeyChecking=accept-new` goes before the target's extra
    /// options and wins over them. Without it this crate passes no host key option, and the
    /// target's options, the ssh config, or the ssh default decide.
    pub fn with_verify(mut self, verify: bool) -> Self {
        self.verify = verify;
        self
    }

    /// Creates every child of this launcher through `hook`.
    pub fn with_spawn_hook(mut self, hook: SpawnHook) -> Self {
        self.spawn_hook = hook;
        self
    }

    /// Runs with `settings`: its ssh options, port discovery bounds and tunnel waits. Without
    /// this call every value is its default.
    pub fn with_settings(mut self, settings: SshSettings) -> Self {
        self.settings = settings;
        self
    }

    /// The settings in effect, with their sources ([`SshSettings::entries`]).
    pub fn settings(&self) -> &SshSettings {
        &self.settings
    }

    /// The ssh options from settings as ssh uses them for `target`: `ServerAliveInterval`,
    /// `ServerAliveCountMax` and `ConnectTimeout`, each with its value and source. The first two
    /// go before the target's options and win over them. For `ConnectTimeout` ssh reads the
    /// target's options, then `ssh.overrides`, then the setting, skipping `none`: a value in
    /// the target's options wins (source `target`), then one in `ssh.overrides` (source
    /// `override`). Port discovery judges a slow failure by the target's value or the setting,
    /// not by `ssh.overrides`.
    pub fn applied_options(&self, target: &SshTarget) -> Vec<AppliedOption> {
        crate::applied_options(&self.settings, target)
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn verifies_host_keys(&self) -> bool {
        self.verify
    }

    pub fn spawn_hook(&self) -> &SpawnHook {
        &self.spawn_hook
    }

    /// Whether ssh accepted `ForkAfterAuthentication` so far.
    pub(crate) fn fork_option_supported(&self) -> bool {
        !self.fork_option_refused.load(Ordering::Relaxed)
    }

    /// Records that this ssh does not know `ForkAfterAuthentication`.
    pub(crate) fn mark_fork_option_refused(&self) {
        self.fork_option_refused.store(true, Ordering::Relaxed);
    }

    /// Whether this program knows `SessionType`, `ForkAfterAuthentication` and `StdinNull` (all
    /// OpenSSH 8.7 and later), so port discovery and exec children can fix their session type
    /// with `-o SessionType=default`, stay in the foreground with `-o
    /// ForkAfterAuthentication=no` and (exec) read their stdin with `-o StdinNull=no`
    /// (docs/design/ssh-backends.md "옵션 적용 순서", 8.7 미만). The first call for a path runs
    /// `ssh -G -F none -o SessionType=default -o ForkAfterAuthentication=no -o StdinNull=no
    /// tasty-probe` through the spawn hook within `budget`: it reads no configuration file and
    /// connects nowhere, so only the program's own option table answers. Only its exit counts:
    /// its stdout (the whole configuration) goes to nothing, out of `discovery.output_limit`.
    /// An option error (exit 255 with `Bad configuration option:` and one of the three names,
    /// looked for in the stderr as read within `discovery.stderr_limit`, not in the detail cut
    /// to `discovery.stderr_detail_limit`) is "does not know", a success is "knows", and both
    /// are kept for the path. Any other end (a timeout, a cancel,
    /// a spawn failure) decides nothing, counts as "knows" and is asked again next time.
    pub(crate) fn knows_session_type(&self, budget: Duration) -> bool {
        if let Some(known) = self.session_type_memo().get(&self.program) {
            return *known;
        }
        let mut cmd = Command::new(&self.program);
        cmd.args([
            "-G",
            "-F",
            "none",
            "-o",
            SESSION_TYPE_DEFAULT,
            "-o",
            NO_FORK_AFTER_AUTHENTICATION,
            "-o",
            NO_STDIN_NULL,
            "tasty-probe",
        ]);
        hide_console(&mut cmd);
        let limits = crate::discovery::Limits::new(&self.settings, &SshTarget::default());
        let known = match crate::system::discovery::run_status_with_budget(
            cmd,
            budget,
            "ssh -G (SessionType)",
            &self.spawn_hook,
            limits,
        ) {
            Ok(()) => true,
            Err(failed)
                if failed.error.exit_code() == Some(SSH_OWN_EXIT_CODE)
                    && failed.stderr.as_deref().is_some_and(refuses_8_7_option) =>
            {
                false
            }
            Err(failed) => {
                let e = failed.error;
                tracing::debug!(
                    target: crate::discovery::LOG_TARGET,
                    "the SessionType check of {} decided nothing: {e}",
                    self.program.display()
                );
                return true;
            }
        };
        self.session_type_memo().insert(self.program.clone(), known);
        known
    }

    fn session_type_memo(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, bool>> {
        // Each change is one insert, so a poisoned map is still whole.
        self.session_type
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The ssh command for `target`: common options with `forced`, then `before` (the
    /// purpose's flags), the target's options, `ssh.overrides`, the destination, then `after`
    /// (the remote command).
    pub(crate) fn command(
        &self,
        target: &SshTarget,
        forced: &[&str],
        before: &[String],
        after: &[&str],
    ) -> Command {
        self.command_with(&[], target, forced, before, after)
    }

    /// The `ssh -G` of [`Self::command`]: the same arguments after `-G`, so ssh prints the
    /// configuration it would connect with and exits without connecting.
    pub(crate) fn resolve_command(
        &self,
        target: &SshTarget,
        forced: &[&str],
        before: &[String],
        after: &[&str],
    ) -> Command {
        self.command_with(&["-G"], target, forced, before, after)
    }

    /// The same launcher running `program` (the file the backend choice found). Clones share
    /// what the launcher learned about its ssh.
    pub(crate) fn with_program(&self, program: &Path) -> Self {
        Self {
            program: program.to_path_buf(),
            ..self.clone()
        }
    }

    fn command_with(
        &self,
        first: &[&str],
        target: &SshTarget,
        forced: &[&str],
        before: &[String],
        after: &[&str],
    ) -> Command {
        let mut args: Vec<String> = first.iter().map(|a| (*a).to_string()).collect();
        push_opts(
            &mut args,
            target,
            self.verify,
            forced,
            before,
            &self.settings,
        );
        args.push(target.destination.clone());
        args.extend(after.iter().map(|a| (*a).to_string()));
        let mut cmd = Command::new(&self.program);
        cmd.args(&args);
        // A GUI host (Windows subsystem, no console) runs this in process. Without
        // CREATE_NO_WINDOW Windows opens a new console window for ssh.exe.
        hide_console(&mut cmd);
        cmd
    }
}

/// The option that fixes the session type of port discovery and exec children.
pub(crate) const SESSION_TYPE_DEFAULT: &str = "SessionType=default";

/// The option that keeps `ssh` in the foreground after authentication, so the child that
/// port discovery and exec wait for is the one that runs the command. The tunnel forces the
/// same value with its own constant (`system/tunnel.rs`).
pub(crate) const NO_FORK_AFTER_AUTHENTICATION: &str = "ForkAfterAuthentication=no";

/// The option that keeps an exec child reading its stdin pipe, whatever `StdinNull` the
/// configuration sets.
pub(crate) const NO_STDIN_NULL: &str = "StdinNull=no";

/// The exit code `ssh` gives for its own errors (and for a remote command's 255).
pub(crate) const SSH_OWN_EXIT_CODE: i32 = 255;

/// Whether `stderr` is OpenSSH refusing one of the 8.7 option names of the check
/// (`command-line: line 0: Bad configuration option: sessiontype`, OpenSSH before 8.7).
fn refuses_8_7_option(stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    ["sessiontype", "forkafterauthentication", "stdinnull"]
        .iter()
        .any(|name| stderr.contains(&format!("bad configuration option: {name}")))
}

/// Keeps a console subsystem child from opening a new console window on Windows
/// (`CREATE_NO_WINDOW`). It does nothing on other systems.
pub(crate) fn hide_console(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW of winbase.h, written out to avoid a windows-sys dependency.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn exits_at_once() -> Command {
        #[cfg(windows)]
        {
            let mut c = Command::new("cmd");
            c.args(["/c", "exit 0"]);
            c
        }
        #[cfg(not(windows))]
        {
            Command::new("true")
        }
    }

    #[test]
    fn the_default_hook_spawns_the_command() {
        let hook = SpawnHook::default();
        assert!(hook.is_default());
        let mut cmd = exits_at_once();
        cmd.stdin(Stdio::null());
        let mut child = hook.spawn(cmd).expect("spawn");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn a_custom_hook_receives_every_command() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let hook = SpawnHook::new(move |mut cmd| {
            seen.fetch_add(1, Ordering::SeqCst);
            cmd.spawn()
        });
        assert!(!hook.is_default());
        let cloned = hook.clone();
        for h in [&hook, &cloned] {
            let mut child = h.spawn(exits_at_once()).expect("spawn");
            child.wait().expect("wait");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(format!("{hook:?}").contains("custom: true"));
    }

    #[test]
    fn the_launcher_puts_the_destination_between_options_and_the_remote_command() {
        let launcher = SshLauncher::new("/opt/ssh").with_verify(true);
        assert_eq!(launcher.program(), Path::new("/opt/ssh"));
        assert!(launcher.verifies_host_keys());
        assert!(launcher.spawn_hook().is_default());
        let mut target = SshTarget::parse("me@box");
        target.extra_options = vec!["ProxyJump=bastion".into()];
        let cmd = launcher.command(
            &target,
            &["ExitOnForwardFailure=yes"],
            &["-N".to_string()],
            &["prog", "port"],
        );
        assert_eq!(cmd.get_program(), "/opt/ssh");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let dest = args
            .iter()
            .position(|a| a == "me@box")
            .expect("destination");
        let n = args.iter().position(|a| a == "-N").expect("-N");
        let jump = args
            .iter()
            .position(|a| a == "ProxyJump=bastion")
            .expect("extra option");
        let forced = args
            .iter()
            .position(|a| a == "ExitOnForwardFailure=yes")
            .expect("forced option");
        // The purpose's flags go before the target's options (ssh-backends.md "옵션 적용 순서").
        assert!(forced < n && n < jump && jump < dest, "{args:?}");
        assert_eq!(&args[dest + 1..], ["prog", "port"]);
    }

    /// A fake `ssh` whose `-G` (the `SessionType` check) logs its arguments and ends with
    /// `answer`.
    #[cfg(unix)]
    fn checked_ssh(dir: &Path, name: &str, answer: &str) -> (PathBuf, PathBuf) {
        let script = dir.join(name);
        let log = dir.join(format!("{name}.log"));
        let body = format!(
            "#!/bin/sh\ncase \" $* \" in *\" -G \"*) echo \"$*\" >> '{}'; {answer};; esac\nexit 9\n",
            log.display()
        );
        crate::write_test_script(&script, &body);
        (script, log)
    }

    #[cfg(unix)]
    fn checks(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn the_session_type_check_is_kept_per_program_path() {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tasty-net-ssh-session-type-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let budget = std::time::Duration::from_secs(20);
        let (old, old_log) = checked_ssh(
            &dir,
            "old",
            "echo 'command-line: line 0: Bad configuration option: sessiontype' >&2; exit 255",
        );
        let (new, new_log) = checked_ssh(&dir, "new", "exit 0");
        let (odd, odd_log) = checked_ssh(&dir, "odd", "exit 1");
        let launcher = SshLauncher::new(&old);
        // OpenSSH 8.6 refuses the name: "does not know", asked once for the path, shared by
        // clones.
        assert!(!launcher.knows_session_type(budget));
        assert!(!launcher.clone().knows_session_type(budget));
        assert_eq!(
            checks(&old_log),
            [
                "-G -F none -o SessionType=default -o ForkAfterAuthentication=no -o StdinNull=no tasty-probe"
            ]
        );
        // Another file is asked again.
        let other = launcher.with_program(&new);
        assert!(other.knows_session_type(budget));
        assert!(other.knows_session_type(budget));
        assert_eq!(checks(&new_log).len(), 1);
        assert!(!launcher.knows_session_type(budget));
        assert_eq!(checks(&old_log).len(), 1);
        // An end that is not the option error decides nothing: "knows", asked again next time.
        let odd = launcher.with_program(&odd);
        assert!(odd.knows_session_type(budget));
        assert!(odd.knows_session_type(budget));
        assert_eq!(checks(&odd_log).len(), 2);
        // No budget left: "knows", nothing started, nothing kept.
        let late = SshLauncher::new(&new);
        assert!(late.knows_session_type(std::time::Duration::ZERO));
        assert_eq!(checks(&new_log).len(), 1);
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            eprintln!("could not remove the test folder: {e}");
        }
    }

    #[test]
    fn only_the_option_error_of_sessiontype_refuses_it() {
        assert!(refuses_8_7_option(
            "command-line: line 0: Bad configuration option: sessiontype"
        ));
        assert!(refuses_8_7_option(
            "ssh: code=Some(255): command-line: line 0: Bad configuration option: SessionType"
        ));
        assert!(refuses_8_7_option(
            "command-line: line 0: Bad configuration option: forkafterauthentication"
        ));
        assert!(refuses_8_7_option(
            "command-line: line 0: Bad configuration option: stdinnull"
        ));
        assert!(!refuses_8_7_option(
            "command-line: line 0: Bad configuration option: requesttty"
        ));
        assert!(!refuses_8_7_option(
            "ssh: connect to host h port 22: refused"
        ));
    }

    /// The check reads only the exit: a long `ssh -G` output under the smallest
    /// `discovery.output_limit` is still "knows", and it is kept.
    #[cfg(unix)]
    #[test]
    fn a_long_check_output_past_the_record_limit_still_knows_and_is_kept() {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tasty-net-ssh-session-type-long-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut settings = crate::SshSettings::new();
        settings
            .set(
                "discovery.output_limit",
                crate::settings::Value::Bytes(1024),
            )
            .expect("the smallest record limit");
        // 64 lines of 100 bytes: past the 1 KiB limit, as a real `ssh -G` (about 4 KiB).
        let (long, log) = checked_ssh(
            &dir,
            "long",
            "i=0; while [ $i -lt 64 ]; do printf '%0100d\\n' 0; i=$((i+1)); done; exit 0",
        );
        let launcher = SshLauncher::new(&long).with_settings(settings);
        let budget = std::time::Duration::from_secs(20);
        assert!(launcher.knows_session_type(budget));
        assert!(launcher.knows_session_type(budget));
        assert_eq!(checks(&log).len(), 1, "the check ran again");
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            eprintln!("could not remove the test folder: {e}");
        }
    }

    /// The refusal is looked for in stderr as read, not in the detail: under the smallest
    /// `discovery.stderr_detail_limit` the detail cuts the option name of the line off, and
    /// the check still finds it, decides "does not know" and keeps it.
    #[cfg(unix)]
    #[test]
    fn a_refusal_past_the_detail_limit_still_does_not_know_and_is_kept() {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tasty-net-ssh-session-type-detail-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut settings = crate::SshSettings::new();
        settings
            .set(
                "discovery.stderr_detail_limit",
                crate::settings::Value::Count(64),
            )
            .expect("the smallest detail limit");
        // As an ssh that knows SessionType but not the fork option: the name ends past byte 64.
        let (fork, log) = checked_ssh(
            &dir,
            "fork",
            "echo 'command-line: line 0: Bad configuration option: forkafterauthentication' >&2; exit 255",
        );
        let launcher = SshLauncher::new(&fork).with_settings(settings);
        let budget = std::time::Duration::from_secs(20);
        assert!(!launcher.knows_session_type(budget));
        assert!(!launcher.knows_session_type(budget));
        assert_eq!(checks(&log).len(), 1, "the check ran again");
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            eprintln!("could not remove the test folder: {e}");
        }
    }
}
