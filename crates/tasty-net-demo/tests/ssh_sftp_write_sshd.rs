//! `SftpClient`'s writing and managing calls over both SSH backends on the test OpenSSH sshd
//! (docs/design/ssh-backends.md "SFTP 쓰기", "시험의 자리" SFTP). The files are this test's own,
//! in a folder of this machine, so what a call did is looked at in the local file system. The
//! tests are of these kinds, each on both backends:
//! - A write replaces a file (and through a symbolic link the file it points to, Unix) with
//!   its mode kept (Unix), makes a new one, and refuses one that changed since the stamp of a
//!   read, which is the local modification time and size.
//! - An upload of some MiB from a stream is the local file, and refuses a name that is taken.
//! - Files and directories are made, renamed and removed, and each refusal is its kind:
//!   sshd's SFTP server answers `SSH_FX_FAILURE` for a name that exists and for a directory
//!   with entries.
//! - A cancel during an upload leaves neither the file nor a temporary one.
//! - A folder the user may not write to is `PermissionDenied` (Unix, as a user other than root).
//!
//! No temporary name (`.….tasty-….tmp`) is left after any of them. A full disk cannot be made
//! here: `sftp/write/tests.rs` of tasty-net-ssh has it.
#![cfg(feature = "embedded-ssh")]

mod support;

use support::sftp::{BACKENDS, Remote, content, mtime};
use support::sshd::Sftp;
use tasty_net_ssh::{
    SftpError, SftpRename, SftpRenameState, SftpStamp, SftpWriteOptions, SshCancel,
};

/// The names in the local folder `rel` of the tree, and that none is a temporary one.
fn names(remote: &Remote, rel: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(remote.tree.local(rel))
        .expect("the local folder")
        .map(|e| e.expect("an entry").file_name().into_string().unwrap())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".tasty-")), "{names:?}");
    names.sort();
    names
}

#[test]
fn a_write_replaces_a_file_and_refuses_one_that_changed_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let tree = &remote.tree;
    for backend in BACKENDS {
        let client = remote.open(backend);
        let (path, local) = (tree.remote("f.bin"), tree.local("f.bin"));
        std::fs::write(&local, content()).expect("f.bin");
        let read = client.read_stamped(&path, u64::MAX).expect("read_stamped");
        assert_eq!(read.bytes, content(), "{backend:?}");
        let stamp = SftpStamp {
            modified: Some(mtime(&local)),
            size: Some(content().len() as u64),
        };
        assert_eq!(read.stamp, stamp, "{backend:?}");
        let options = || SftpWriteOptions {
            if_unchanged: Some(stamp),
            ..SftpWriteOptions::default()
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o666);
            std::fs::set_permissions(&local, mode).expect("the mode");
            || std::fs::metadata(&local).unwrap().permissions().mode() & 0o7777
        };
        let new: Vec<u8> = content().into_iter().rev().chain([7; 50_000]).collect();
        client
            .write(&path, &new, options())
            .unwrap_or_else(|e| panic!("{backend:?}: {e} ({e:?})"));
        assert_eq!(std::fs::read(&local).unwrap(), new, "{backend:?}");
        #[cfg(unix)]
        assert_eq!(mode(), 0o666, "{backend:?}");
        let e = client.write(&path, b"late", options()).unwrap_err();
        assert!(matches!(e.error, SftpError::Changed { found: Some(_) }));
        assert_eq!(e.rename, SftpRenameState::NotSent);
        assert_eq!(std::fs::read(&local).unwrap(), new, "{backend:?}");

        client
            .write(&tree.remote("new"), b"new", SftpWriteOptions::default())
            .expect("a new file");
        assert_eq!(std::fs::read(tree.local("new")).unwrap(), b"new");
        client.remove_file(&tree.remote("new")).expect("remove");
        #[cfg(unix)]
        {
            client
                .write(&tree.remote("link"), b"via", SftpWriteOptions::default())
                .expect("through the link");
            assert_eq!(std::fs::read(&local).unwrap(), b"via", "{backend:?}");
            let link = std::fs::symlink_metadata(tree.local("link")).unwrap();
            assert!(link.file_type().is_symlink(), "{backend:?}");
        }
        assert!(!names(&remote, "").contains(&"new".to_string()));
    }
}

#[test]
fn an_upload_is_the_local_file_and_does_not_replace_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let tree = &remote.tree;
    let all: Vec<u8> = (0..5_000_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(tree.local("source"), &all).expect("the source");
    for backend in BACKENDS {
        let client = remote.open(backend);
        let path = tree.remote("d/up");
        let mut source = std::fs::File::open(tree.local("source")).expect("the source");
        let sent = client
            .upload(&path, &mut source, SftpWriteOptions::default())
            .unwrap_or_else(|e| panic!("{backend:?}: {e} ({e:?})"));
        assert_eq!(sent, all.len() as u64);
        assert!(std::fs::read(tree.local("d/up")).unwrap() == all);
        let e = client
            .upload(&path, &mut &b"again"[..], SftpWriteOptions::default())
            .unwrap_err();
        assert_eq!(e.error, SftpError::AlreadyExists, "{backend:?}");
        assert_eq!(e.rename, SftpRenameState::NotSent, "{backend:?}");
        client.remove_file(&path).expect("remove");

        // A cancel on the way: neither the file nor a temporary one is left.
        let cancel = SshCancel::new();
        let stop = cancel.clone();
        let mut source = std::fs::File::open(tree.local("source")).expect("the source");
        let options = SftpWriteOptions {
            cancel: Some(cancel),
            progress: Some(Box::new(move |n| {
                if n > 1_000_000 {
                    stop.request_cancel();
                }
            })),
            ..SftpWriteOptions::default()
        };
        let e = client.upload(&path, &mut source, options).unwrap_err();
        assert_eq!(e.error, SftpError::Cancelled, "{backend:?}");
        assert_eq!(e.rename, SftpRenameState::NotSent, "{backend:?}");
        assert!(!names(&remote, "d").contains(&"up".to_string()));
    }
}

#[test]
fn files_and_directories_are_made_renamed_and_removed_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let tree = &remote.tree;
    for backend in BACKENDS {
        let client = remote.open(backend);
        let at = |rel: &str| tree.remote(rel);
        let before = names(&remote, "d");
        client.create_dir(&at("d/w")).expect("create_dir");
        client.create_file(&at("d/w/a")).expect("create_file");
        assert_eq!(std::fs::read(tree.local("d/w/a")).unwrap(), b"");
        std::fs::write(tree.local("d/w/b"), b"b").expect("b");
        for taken in ["d/w", "d/w/a"] {
            let taken = at(taken);
            assert_eq!(client.create_dir(&taken), Err(SftpError::AlreadyExists));
            assert_eq!(client.create_file(&taken), Err(SftpError::AlreadyExists));
        }
        assert_eq!(
            client.rename(&at("d/w/b"), &at("d/w/a"), SftpRename::NoReplace),
            Err(SftpError::AlreadyExists),
            "{backend:?}"
        );
        assert_eq!(std::fs::read(tree.local("d/w/a")).unwrap(), b"");
        client
            .rename(&at("d/w/b"), &at("d/w/a"), SftpRename::Replace)
            .expect("a replacing rename");
        assert_eq!(std::fs::read(tree.local("d/w/a")).unwrap(), b"b");
        client
            .rename(&at("d/w/a"), &at("d/w/c"), SftpRename::NoReplace)
            .expect("a rename");
        assert_eq!(names(&remote, "d/w"), ["c"], "{backend:?}");
        assert_eq!(
            client.remove_dir(&at("d/w")),
            Err(SftpError::DirNotEmpty),
            "{backend:?}"
        );
        client.remove_file(&at("d/w/c")).expect("remove_file");
        client.remove_dir(&at("d/w")).expect("remove_dir");
        for gone in [
            client.remove_file(&at("d/w/c")),
            client.remove_dir(&at("d/w")),
            client.create_file(&at("d/w/c")),
            client.create_dir(&at("d/w/c")),
            client.rename(&at("d/w"), &at("d/x"), SftpRename::NoReplace),
            client.rename(&at("d/w"), &at("d/x"), SftpRename::Replace),
        ] {
            assert_eq!(gone, Err(SftpError::NotFound), "{backend:?}");
        }
        let e = client
            .write(&at("d/w/c"), b"x", SftpWriteOptions::default())
            .unwrap_err();
        assert_eq!(e.error, SftpError::NotFound, "{backend:?}");
        assert_eq!(names(&remote, "d"), before, "{backend:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_folder_the_user_may_not_write_to_is_permission_denied_on_both_backends() {
    use std::os::unix::fs::PermissionsExt as _;
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let tree = &remote.tree;
    let set = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(tree.local("d"), mode).expect("the mode of d");
    };
    set(0o555);
    // root writes anywhere; the case needs another user.
    if std::fs::write(tree.local("d/probe"), b"").is_ok() {
        support::process::log("the test user writes to a folder of mode 555: no denial");
        return;
    }
    for backend in BACKENDS {
        let client = remote.open(backend);
        let (file, new) = (tree.remote("d/a.txt"), tree.remote("d/new"));
        let e = client
            .write(&file, b"x", SftpWriteOptions::default())
            .unwrap_err();
        assert_eq!(e.error, SftpError::PermissionDenied, "{backend:?}");
        assert_eq!(e.rename, SftpRenameState::NotSent, "{backend:?}");
        for denied in [
            client.create_file(&new),
            client.create_dir(&new),
            client.rename(&file, &new, SftpRename::NoReplace),
            client.rename(&file, &new, SftpRename::Replace),
            client.remove_file(&file),
            client.remove_dir(&tree.remote("d/sub")),
        ] {
            assert_eq!(denied, Err(SftpError::PermissionDenied), "{backend:?}");
        }
        assert_eq!(std::fs::read(tree.local("d/a.txt")).unwrap(), b"abc");
    }
    // The tree is removed after the test.
    set(0o755);
}
