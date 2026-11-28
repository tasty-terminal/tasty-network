//! The remote command of the exec tests (docs/design/ssh-backends.md "exec·SFTP 시험 서버").
//! It does what its options say, in this order, then exits:
//!
//! - `--stderr <text>`: writes the text to stderr.
//! - `--bytes <n>` (with `--stream stdout|stderr`, stdout by default): writes `n` bytes `x`.
//! - `--echo-stdin`: copies stdin to stdout until stdin ends.
//! - `--print-env <name>`: writes `<name>=<value>` and a newline to stdout (empty when unset).
//! - `--kill-self <signal>` (Unix): ends itself with the signal (`kill -s <signal>`).
//! - `--exit <n>`: the exit code (0 by default).

use std::io::{Read, Write};
use std::process::ExitCode;

fn usage(why: &str) -> ExitCode {
    eprintln!("exec-probe: {why}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut stderr_text = None;
    let mut bytes = None;
    let mut stream_err = false;
    let mut echo = false;
    let mut envs = Vec::new();
    let mut kill = None;
    let mut code: u8 = 0;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        let step = match arg.as_str() {
            "--stderr" => value("--stderr").map(|v| stderr_text = Some(v)),
            "--bytes" => value("--bytes").and_then(|v| {
                v.parse::<usize>()
                    .map(|n| bytes = Some(n))
                    .map_err(|e| format!("--bytes: {e}"))
            }),
            "--stream" => value("--stream").and_then(|v| match v.as_str() {
                "stdout" | "stderr" => {
                    stream_err = v == "stderr";
                    Ok(())
                }
                other => Err(format!("--stream: unknown stream {other}")),
            }),
            "--echo-stdin" => {
                echo = true;
                Ok(())
            }
            "--print-env" => value("--print-env").map(|v| envs.push(v)),
            "--kill-self" => value("--kill-self").map(|v| kill = Some(v)),
            "--exit" => value("--exit").and_then(|v| {
                v.parse::<u8>()
                    .map(|n| code = n)
                    .map_err(|e| format!("--exit: {e}"))
            }),
            other => Err(format!("unknown option {other}")),
        };
        if let Err(why) = step {
            return usage(&why);
        }
    }
    let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
    if let Some(text) = stderr_text
        && err.write_all(text.as_bytes()).is_err()
    {
        return usage("writing stderr");
    }
    if let Some(n) = bytes {
        let chunk = vec![b'x'; n];
        let sink: &mut dyn Write = if stream_err { &mut err } else { &mut out };
        if sink.write_all(&chunk).and_then(|()| sink.flush()).is_err() {
            return usage("writing the bytes");
        }
    }
    if echo {
        let mut buf = [0u8; 8192];
        let mut input = std::io::stdin().lock();
        loop {
            match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                        return usage("writing stdout");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
    for name in envs {
        let value = std::env::var(&name).unwrap_or_default();
        if writeln!(out, "{name}={value}").is_err() {
            return usage("writing stdout");
        }
    }
    if out.flush().and_then(|()| err.flush()).is_err() {
        return usage("flushing");
    }
    if let Some(signal) = kill {
        return kill_self(&signal);
    }
    ExitCode::from(code)
}

#[cfg(unix)]
fn kill_self(signal: &str) -> ExitCode {
    let pid = std::process::id().to_string();
    match std::process::Command::new("kill")
        .args(["-s", signal, &pid])
        .status()
    {
        // The signal ends this process; waiting here keeps it from exiting on its own first.
        Ok(status) if status.success() => loop {
            std::thread::park();
        },
        Ok(status) => usage(&format!("kill -s {signal} ended with {status}")),
        Err(e) => usage(&format!("kill: {e}")),
    }
}

#[cfg(not(unix))]
fn kill_self(_signal: &str) -> ExitCode {
    usage("--kill-self is for Unix only")
}
