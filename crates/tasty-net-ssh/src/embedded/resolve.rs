//! The configuration of one purpose, resolved by the OpenSSH port with the values of the
//! option order (docs/design/ssh-backends.md "옵션 적용 순서", "용도마다 해석하고, 같을 때만
//! 세션을 나눈다").

use std::collections::BTreeMap;
use std::path::PathBuf;

use tasty_net_ssh_config::options::Jump;
use tasty_net_ssh_config::{
    CommandLine, CommandLineValue, ConfigError, ConfigFiles, ConfigInputs, ConfigSet, Origin,
    Refusal, RefusalKind, Resolution, ResolveContext,
};

use crate::backend::{EffectiveTarget, HopTarget, SshBackendError};
use crate::inspect::{
    ConfigFileReport, ConfigFileState, ConfigNote, JumpHop, NoteAction, NoteClass, RefusalNote,
    ResolvedTarget, ValueSource,
};
use crate::settings::SshSettings;
use crate::{MemoryKey, SshTarget};

/// The OpenSSH default port.
pub(crate) const SSH_PORT: u16 = 22;
/// `RequiredRSASize` when the resolution has none (`SSH_RSA_MINIMUM_MODULUS_SIZE`, `ssh.h`).
pub(crate) const RSA_MINIMUM_BITS: i32 = 1024;

/// What a resolution is for, with the remote command when there is one.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Purpose<'a> {
    /// A `-L` tunnel: `sessiontype none`, no command.
    Tunnel,
    /// Port discovery: `sessiontype default` and the discovery command.
    Discovery(&'a str),
    /// A command on an `exec` channel: `sessiontype default` and the command (`ssh -o
    /// SessionType=default <target> -- <command>`).
    Exec(&'a str),
    Shell,
    /// SFTP: `sessiontype subsystem` and the command `sftp` (`ssh -s <target> sftp`).
    Sftp,
}

impl Purpose<'_> {
    /// The remote command `Match command` sees (`None` for a tunnel).
    fn command(self) -> Option<String> {
        match self {
            Purpose::Tunnel | Purpose::Shell => None,
            Purpose::Discovery(command) | Purpose::Exec(command) => Some(command.to_string()),
            Purpose::Sftp => Some(SFTP_SUBSYSTEM.to_string()),
        }
    }
}

/// The subsystem name of SFTP (`sftp.c` runs `ssh -s <target> sftp`).
pub(crate) const SFTP_SUBSYSTEM: &str = "sftp";

/// The resolutions of one purpose: the jump hosts (first hop first) and the destination.
#[derive(Debug)]
pub(crate) struct Chain {
    pub(crate) hops: Vec<Resolution>,
    pub(crate) dest: Resolution,
    /// The target's memory keys: the destination's only, as `ssh` gives its `-i` files to the
    /// destination and not to the jump hosts' `ssh -W` (docs/design/ssh-backends.md "android
    /// 요구의 자리" #2).
    pub(crate) memory_keys: Vec<MemoryKey>,
    /// The notes of every resolution of the chain, without repeats.
    pub(crate) notes: Vec<ConfigNote>,
}

impl Chain {
    /// The remote user of a resolution (checked by [`resolve_chain`]).
    pub(crate) fn user(res: &Resolution) -> &str {
        res.options.user.as_deref().unwrap_or_default()
    }

    pub(crate) fn port(res: &Resolution) -> u16 {
        res.options.port.unwrap_or(SSH_PORT)
    }

    /// The effective target: host, port, user and the hops as `user@host:port`.
    pub(crate) fn effective(&self) -> EffectiveTarget {
        EffectiveTarget {
            hostname: self.dest.host.clone(),
            port: Self::port(&self.dest),
            user: Self::user(&self.dest).to_string(),
            jump: self
                .hops
                .iter()
                .map(|h| format!("{}@{}:{}", Self::user(h), h.host, Self::port(h)))
                .collect::<Vec<_>>()
                .join(","),
            hops: self
                .hops
                .iter()
                .map(|h| HopTarget {
                    host: h.host.clone(),
                    port: Self::port(h),
                    user: Self::user(h).to_string(),
                })
                .collect(),
        }
    }

    pub(crate) fn resolved(&self) -> ResolvedTarget {
        let mut resolved = resolved_target(&self.dest, &self.memory_keys);
        resolved.proxy_jump = self
            .hops
            .iter()
            .map(|h| JumpHop {
                hostname: h.host.clone(),
                port: Self::port(h),
                user: Self::user(h).to_string(),
            })
            .collect();
        resolved
    }
}

/// The files `settings` name (`embedded.config_file`, `embedded.ssh_dir`,
/// `embedded.system_config_file`).
fn config_files(settings: &SshSettings) -> ConfigFiles {
    match settings.embedded_config_file() {
        Some(Some(path)) => ConfigFiles::Only(path),
        Some(None) => ConfigFiles::None,
        None => ConfigFiles::Default {
            user: settings.embedded_ssh_dir().map(|d| d.join("config")),
            system: settings.embedded_system_config_file(),
        },
    }
}

/// Reads the top-level configuration files.
pub(crate) fn load(settings: &SshSettings) -> Result<ConfigSet, SshBackendError> {
    ConfigSet::load(ConfigInputs {
        files: config_files(settings),
    })
    .map_err(|e| {
        let ConfigError::CannotOpen { path, .. } = &e;
        SshBackendError::ConfigRefused {
            refusal: Box::new(RefusalNote {
                kind: "config_error",
                keyword: None,
                origin: Some(format!("file:{}", path.display())),
                message: e.to_string(),
            }),
            notes: Vec::new(),
        }
    })
}

fn option(value: String, label: &str) -> CommandLineValue {
    CommandLineValue {
        value: CommandLine::Option(value),
        label: label.to_string(),
    }
}

/// The command-line values of the option order, places 1 to 8. The connection sharing and
/// tunnel options of place 4 are left out: they are about `ssh` processes, which this backend
/// does not have, and would only add notes.
fn command_line(
    settings: &SshSettings,
    target: &Keyless,
    purpose: Purpose<'_>,
    verify: bool,
) -> Vec<CommandLineValue> {
    let Keyless {
        target,
        memory_identities,
    } = target;
    let mut cl = vec![
        option("BatchMode=no".into(), "forced"),
        option(
            format!(
                "ServerAliveInterval={}",
                settings.server_alive_interval().as_secs()
            ),
            "setting:ssh.server_alive_interval",
        ),
        option(
            format!("ServerAliveCountMax={}", settings.server_alive_count_max()),
            "setting:ssh.server_alive_count_max",
        ),
    ];
    if verify {
        cl.push(option("StrictHostKeyChecking=accept-new".into(), "forced"));
    }
    cl.push(match purpose {
        Purpose::Tunnel => CommandLineValue {
            value: CommandLine::NoCommand,
            label: "forced".into(),
        },
        Purpose::Discovery(_) | Purpose::Exec(_) | Purpose::Shell => {
            option("SessionType=default".into(), "forced")
        }
        Purpose::Sftp => CommandLineValue {
            value: CommandLine::Subsystem,
            label: "forced".into(),
        },
    });
    if let Some(port) = target.ssh_port {
        cl.push(CommandLineValue {
            value: CommandLine::Port(port.to_string()),
            label: "target".into(),
        });
    }
    // The memory keys first, then the target's file: both are at the place of `-i`.
    cl.extend(
        std::iter::repeat_with(|| CommandLineValue {
            value: CommandLine::MemoryIdentity,
            label: "target".into(),
        })
        .take(*memory_identities),
    );
    if let Some(identity) = &target.identity_file {
        cl.push(CommandLineValue {
            value: CommandLine::Identity(identity.clone()),
            label: "target".into(),
        });
    }
    for opt in &target.extra_options {
        cl.push(option(opt.clone(), "target"));
    }
    for opt in settings.overrides() {
        cl.push(option(opt.clone(), "override"));
    }
    cl.push(option(
        format!("ConnectTimeout={}", settings.connect_timeout().as_secs()),
        "setting:ssh.connect_timeout",
    ));
    cl
}

/// The local values of a resolution: the account settings, the environment, the uid and the
/// host name where the OS shows them without a system call.
fn local_context(settings: &SshSettings) -> ResolveContext {
    let home = settings.embedded_home();
    let ssh_dir = settings.embedded_ssh_dir();
    let default_dir = home.as_ref().map(|h| h.join(".ssh"));
    ResolveContext {
        command_line: Vec::new(),
        local_user: settings.embedded_local_user(),
        home: home.map(|h| h.to_string_lossy().into_owned()),
        ssh_dir: ssh_dir
            .filter(|d| Some(d) != default_dir.as_ref())
            .map(|d| d.to_string_lossy().into_owned()),
        local_uid: local_uid(),
        local_hostname: local_hostname(),
        // A name or a value that is not UTF-8 cannot be a `${NAME}` value: it is left out, as
        // an unset variable, instead of panicking the resolution.
        env: std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect::<BTreeMap<_, _>>(),
        command: None,
    }
}

/// The uid of this process, from the owner of `/proc/self` (Linux, Android). `None` elsewhere:
/// the port then checks only the mode of configuration files and `%i` is not known.
pub(crate) fn local_uid() -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").ok().map(|m| m.uid())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// The local host name (`%l`, `%L`, `%C`): `/proc/sys/kernel/hostname` on Linux and Android,
/// `COMPUTERNAME` on Windows. `None` elsewhere.
fn local_hostname() -> Option<String> {
    let name = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
    };
    name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty())
}

/// A target without its memory keys, for the resolution on a blocking thread: the resolution
/// needs only their number, and the keys stay with the caller. A blocking thread that reads a
/// file that does not answer keeps what was moved into it after its caller is cancelled and
/// gone, so a key moved there would live as long as the read
/// (docs/design/ssh-backends.md "메모리 키").
#[derive(Clone, Debug)]
pub(crate) struct Keyless {
    /// The target, its `memory_keys` empty.
    target: SshTarget,
    /// How many memory keys the target has.
    memory_identities: usize,
}

impl Keyless {
    /// Takes the memory keys out of `target`. Their number passed the door of the entry point
    /// already ([`crate::memory_key::count_limit`]); the resolution counts them again with the
    /// identity files.
    pub(crate) fn split(target: &SshTarget) -> (Self, Vec<MemoryKey>) {
        let mut keyless = target.clone();
        let keys = std::mem::take(&mut keyless.memory_keys);
        (
            Self {
                target: keyless,
                memory_identities: keys.len(),
            },
            keys,
        )
    }
}

impl Chain {
    /// The chain with the target's memory keys, given back after a [`Keyless`] resolution.
    pub(crate) fn with_keys(mut self, memory_keys: Vec<MemoryKey>) -> Self {
        self.memory_keys = memory_keys;
        self
    }
}

/// [`resolve_keyless`] on the calling thread, with the target's memory keys put back.
pub(crate) fn resolve_chain(
    set: &ConfigSet,
    settings: &SshSettings,
    target: &SshTarget,
    purpose: Purpose<'_>,
    verify: bool,
) -> Result<Chain, SshBackendError> {
    let (keyless, keys) = Keyless::split(target);
    resolve_keyless(set, settings, &keyless, purpose, verify).map(|chain| chain.with_keys(keys))
}

/// Resolves `target` for `purpose`, and its jump hosts the way `ssh` resolves them: each hop
/// with the same files, its own `Host`/`Match`, and only the user and port of the `ProxyJump`
/// text (`ssh -l <user> -p <port> -J <rest> -W ... <hop>`, `ssh.c:1278`-`:1324`). The chain
/// has no memory keys ([`Chain::with_keys`]).
pub(crate) fn resolve_keyless(
    set: &ConfigSet,
    settings: &SshSettings,
    target: &Keyless,
    purpose: Purpose<'_>,
    verify: bool,
) -> Result<Chain, SshBackendError> {
    let mut ctx = local_context(settings);
    ctx.command_line = command_line(settings, target, purpose, verify);
    ctx.command = purpose.command();
    let dest = set.resolve(&target.target.destination, &ctx);
    let mut notes = Vec::new();
    // A tunnel's channels on the target are `direct-tcpip`; the other uses open `session`.
    absorb(&mut notes, &dest)?;
    let mut hops: Vec<Resolution> = Vec::new();
    let mut next = jump_of(&dest);
    while let Some((destination, cl)) = next {
        let mut hop_ctx = local_context(settings);
        hop_ctx.command_line = cl;
        let hop = set.resolve(&destination, &hop_ctx);
        // A jump host carries the `direct-tcpip` channel of the next hop only.
        absorb(&mut notes, &hop)?;
        let seen = std::iter::once(&dest).chain(hops.iter()).any(|r| {
            r.host == hop.host
                && Chain::port(r) == Chain::port(&hop)
                && Chain::user(r) == Chain::user(&hop)
        });
        if seen {
            return Err(refused(
                RefusalNote {
                    kind: "config_error",
                    keyword: Some("proxyjump".into()),
                    origin: Some(dest.source_of("proxyjump").to_string()),
                    message: "jumphost loop via ".to_string() + &hop.host,
                },
                notes,
            ));
        }
        next = jump_of(&hop);
        hops.push(hop);
    }
    // The first hop is the last one found (`ProxyJump` of the destination is the nearest).
    hops.reverse();
    Ok(Chain {
        hops,
        dest,
        notes,
        memory_keys: Vec::new(),
    })
}

/// The next hop of a resolution: its destination and command line.
fn jump_of(res: &Resolution) -> Option<(String, Vec<CommandLineValue>)> {
    let Some(Jump::Hosts {
        user,
        host,
        port,
        extra,
    }) = &res.options.jump
    else {
        return None;
    };
    let mut cl = Vec::new();
    if let Some(user) = user {
        cl.push(CommandLineValue {
            value: CommandLine::User(user.clone()),
            label: "jump".into(),
        });
    }
    if let Some(port) = port {
        cl.push(CommandLineValue {
            value: CommandLine::Port(port.to_string()),
            label: "jump".into(),
        });
    }
    if let Some(extra) = extra {
        cl.push(option(format!("ProxyJump={extra}"), "jump"));
    }
    // `-W` makes the hop's session type `none`.
    cl.push(CommandLineValue {
        value: CommandLine::NoCommand,
        label: "jump".into(),
    });
    Some((host.clone(), cl))
}

/// Adds the notes of `res` to `notes` and stops at its refusal or a missing user.
/// `ChannelTimeout` needs no note: every channel this backend opens has its timer
/// ([`super::session::ChannelTimer`], docs/design/ssh-backends.md "지시어 분류").
fn absorb(notes: &mut Vec<ConfigNote>, res: &Resolution) -> Result<(), SshBackendError> {
    for n in &res.notes {
        let note = config_note(n);
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    if let Some(refusal) = &res.refusal {
        return Err(refused(refusal_note(refusal), notes.clone()));
    }
    if res.options.user.as_deref().is_none_or(str::is_empty) {
        return Err(SshBackendError::UserRequired {
            host: res.host.clone(),
        });
    }
    Ok(())
}

pub(crate) fn refused(refusal: RefusalNote, notes: Vec<ConfigNote>) -> SshBackendError {
    SshBackendError::ConfigRefused {
        refusal: Box::new(refusal),
        notes,
    }
}

fn origin_place(origin: &Origin) -> (Option<PathBuf>, Option<usize>) {
    match origin {
        Origin::File { path, line } => (Some(path.clone()), Some(*line)),
        _ => (None, None),
    }
}

/// The note of the port as this crate reports it.
pub(crate) fn config_note(n: &tasty_net_ssh_config::ConfigNote) -> ConfigNote {
    use tasty_net_ssh_config::NoteAction as A;
    use tasty_net_ssh_config::NoteClass as C;
    let (file, line) = origin_place(&n.origin);
    ConfigNote {
        keyword: n.keyword.clone(),
        origin: n.origin.to_string(),
        file,
        line,
        action: match n.action {
            A::Shown => NoteAction::Shown,
            A::Refused => NoteAction::Refused,
            A::Ignored => NoteAction::Ignored,
        },
        class: match n.class {
            C::UnknownKeyword => NoteClass::UnknownKeyword,
            C::IgnoredUnknownKeyword => NoteClass::IgnoredUnknownKeyword,
            C::DroppedByOpenSsh => NoteClass::DroppedByOpenSsh,
            C::NotSupported => NoteClass::NotSupported,
            C::SecurityNotImplemented => NoteClass::SecurityNotImplemented,
            C::HostKeyCheckKept => NoteClass::HostKeyCheckKept,
            C::PubkeyUnbound => NoteClass::PubkeyUnbound,
            C::SessionTypeNotApplied => NoteClass::SessionTypeNotApplied,
        },
    }
}

/// A note this backend adds while it connects (a key file, an algorithm, the agent).
pub(crate) fn backend_note(keyword: &str, origin: &Origin, class: NoteClass) -> ConfigNote {
    let (file, line) = origin_place(origin);
    ConfigNote {
        keyword: keyword.to_string(),
        origin: origin.to_string(),
        file,
        line,
        action: NoteAction::Shown,
        class,
    }
}

pub(crate) fn refusal_note(r: &Refusal) -> RefusalNote {
    RefusalNote {
        kind: match r.kind {
            RefusalKind::ConfigError => "config_error",
            RefusalKind::UnknownKeyword => "unknown_keyword",
            RefusalKind::SecurityNotImplemented => "security_not_implemented",
            RefusalKind::RefuseConnection => "refuse_connection",
            RefusalKind::Undeterminable => "undeterminable",
        },
        keyword: r.keyword.clone(),
        origin: r.origin.as_ref().map(Origin::to_string),
        message: r.message.clone(),
    }
}

/// The resolution of one host as the connection info shows it (up to the refusal, when it
/// was refused).
/// The keywords whose values the connection info and the settings query show: the ones that
/// choose where the connection goes, and the counts that are no settings value
/// (`ConnectionAttempts`, `NumberOfPasswordPrompts`), as every count can be looked up
/// (docs/design/ssh-backends.md "연결 정보"). Other values (`SetEnv`, `SendEnv`,
/// `RemoteCommand`, `LocalCommand`, ...) can hold secrets and are left out, as the value of a
/// `ConfigNote` is.
const TARGET_KEYWORDS: &[&str] = &[
    "hostname",
    "user",
    "port",
    "hostkeyalias",
    "proxyjump",
    "identityfile",
    "certificatefile",
    "connectionattempts",
    "numberofpasswordprompts",
];

pub(crate) fn resolved_target(res: &Resolution, memory_keys: &[MemoryKey]) -> ResolvedTarget {
    let mut sources: Vec<ValueSource> = res
        .sources
        .iter()
        .filter(|s| TARGET_KEYWORDS.contains(&s.keyword))
        .map(|s| ValueSource {
            keyword: s.keyword.to_string(),
            value: s.value.clone(),
            source: s.origin.to_string(),
        })
        .collect();
    // A count no line wrote is still shown, with the value in use and the source `default`
    // (the sources of a resolution are the written values only).
    let counts = [
        ("connectionattempts", res.options.connection_attempts),
        (
            "numberofpasswordprompts",
            res.options.number_of_password_prompts,
        ),
    ];
    for (keyword, value) in counts {
        if let Some(value) = value
            && !sources.iter().any(|s| s.keyword == keyword)
        {
            sources.push(ValueSource {
                keyword: keyword.to_string(),
                value: value.to_string(),
                source: tasty_net_ssh_config::Origin::Default.to_string(),
            });
        }
    }
    ResolvedTarget {
        hostname: res.host.clone(),
        user: res.options.user.clone().filter(|u| !u.is_empty()),
        port: Chain::port(res),
        memory_keys: memory_keys
            .iter()
            .map(|k| k.fingerprint().clone())
            .collect(),
        identity_files: res
            .identity_files
            .iter()
            .filter_map(|k| k.path.as_ref().map(PathBuf::from))
            .collect(),
        proxy_jump: Vec::new(),
        sources,
    }
}

/// How each top-level file was read: a file whose unknown keyword refused the resolution is
/// `refused` at that line.
pub(crate) fn file_reports(set: &ConfigSet, refusal: Option<&Refusal>) -> Vec<ConfigFileReport> {
    set.files()
        .map(|(path, exists)| {
            let state = match refusal {
                Some(Refusal {
                    kind: RefusalKind::UnknownKeyword,
                    keyword,
                    origin: Some(Origin::File { path: p, line }),
                    ..
                }) if p == path => ConfigFileState::Refused {
                    line: Some(*line),
                    keyword: keyword.clone(),
                },
                _ if exists => ConfigFileState::Loaded,
                _ => ConfigFileState::Missing,
            };
            ConfigFileReport {
                path: path.to_path_buf(),
                state,
            }
        })
        .collect()
}

/// The inspection of a target: the destination's resolution for `purpose` (without its jump
/// hosts' sessions), its notes and refusal.
pub(crate) fn inspect(
    set: &ConfigSet,
    settings: &SshSettings,
    target: &Keyless,
    purpose: Purpose<'_>,
    verify: bool,
) -> (Resolution, Result<Chain, SshBackendError>) {
    let mut ctx = local_context(settings);
    ctx.command_line = command_line(settings, target, purpose, verify);
    ctx.command = purpose.command();
    let dest = set.resolve(&target.target.destination, &ctx);
    let chain = resolve_keyless(set, settings, target, purpose, verify);
    (dest, chain)
}
