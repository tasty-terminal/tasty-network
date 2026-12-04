//! Helpers shared by the integration tests of this crate.
//!
//! Temporary test folders that go when the test ends, also when it fails or panics.

// Each test file is its own crate and uses only some of these.
#![allow(dead_code)]

use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Number in the next folder name.
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Names tried before giving up when every one is already taken.
const TRIES: usize = 1000;

/// A new empty folder under the system temporary folder, made by this run.
///
/// Its name is `tasty-net-ssh-config-<name>-<pid>-<n>`. A name that is already there is left
/// alone (it may belong to another run) and the next number is tried. The folder goes on drop;
/// call [`TestDir::remove`] where the test checks the removal itself.
pub struct TestDir {
    path: PathBuf,
    removed: bool,
}

impl TestDir {
    pub fn new(name: &str) -> TestDir {
        let mut last = None;
        for _ in 0..TRIES {
            let path = std::env::temp_dir().join(format!(
                "tasty-net-ssh-config-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    return TestDir {
                        path,
                        removed: false,
                    };
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some((path, e)),
                Err(e) => panic!("make the test folder {}: {e}", path.display()),
            }
        }
        match last {
            Some((path, e)) => panic!("make the test folder {}: {e}", path.display()),
            None => panic!("no test folder name was tried"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the folder now and gives the result. A folder that is already gone is removed.
    pub fn remove(mut self) -> io::Result<()> {
        self.removed = true;
        remove(&self.path)
    }
}

impl Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if self.removed {
            return;
        }
        if let Err(e) = remove(&self.path) {
            if std::thread::panicking() {
                eprintln!(
                    "could not remove the test folder {}: {e}",
                    self.path.display()
                );
            } else {
                panic!(
                    "could not remove the test folder {}: {e}",
                    self.path.display()
                );
            }
        }
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
