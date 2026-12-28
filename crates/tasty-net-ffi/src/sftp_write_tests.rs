//! The SFTP writing types against the core values, and the stream an upload reads. The calls
//! need a server, so they are tested in the demo crate.

use std::io::{ErrorKind, Read as _};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, UNIX_EPOCH};

use tasty_net_ssh::{
    SftpError, SftpRead, SftpRename, SftpRenameState, SftpStamp, SftpWriteError, SshCancel,
};

use crate::sftp::SftpFailure;
use crate::sftp_write::{
    SftpReadRecord, SftpRenameKind, SftpStampRecord, SftpWriteFailure, pieces,
};

#[test]
fn every_rename_state_has_its_own_variant_and_the_core_sentence() {
    for rename in [
        SftpRenameState::NotSent,
        SftpRenameState::Refused,
        SftpRenameState::Unanswered,
    ] {
        let core = SftpWriteError {
            error: SftpError::NoSpace,
            rename,
        };
        let ffi = SftpWriteFailure::from(&core);
        assert_eq!(ffi.to_string(), core.to_string());
        let (state, failure) = match ffi {
            SftpWriteFailure::NotSent { failure } => (SftpRenameState::NotSent, failure),
            SftpWriteFailure::Refused { failure } => (SftpRenameState::Refused, failure),
            SftpWriteFailure::Unanswered { failure } => (SftpRenameState::Unanswered, failure),
        };
        assert!(matches!(*failure, SftpFailure::NoSpace), "{failure:?}");
        assert_eq!(state, rename);
    }
}

#[test]
fn stamps_and_rename_kinds_keep_their_values() {
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for (modified, size) in [(Some(at), Some(3)), (Some(at), None), (None, Some(3))] {
        let stamp = SftpStamp { modified, size };
        let record = SftpStampRecord { modified, size };
        assert_eq!(SftpStampRecord::from(stamp), record);
        assert_eq!(SftpStamp::from(record), stamp);
        let read = SftpRead {
            bytes: b"abc".to_vec(),
            stamp,
        };
        assert_eq!(
            SftpReadRecord::from(read),
            SftpReadRecord {
                bytes: b"abc".to_vec(),
                stamp: record,
            }
        );
    }
    assert_eq!(
        SftpRename::from(SftpRenameKind::NoReplace),
        SftpRename::NoReplace
    );
    assert_eq!(
        SftpRename::from(SftpRenameKind::Replace),
        SftpRename::Replace
    );
}

#[test]
fn the_end_of_the_feed_is_the_end_of_the_file_and_an_empty_piece_is_not() {
    let (mut feed, mut source) = pieces(None, SshCancel::new());
    let app = std::thread::spawn(move || {
        for piece in [&b"abc"[..], b"", b"de"] {
            assert!(feed.send(piece.to_vec()), "the source reads");
        }
    });
    let mut all = Vec::new();
    source.read_to_end(&mut all).expect("read");
    assert_eq!(all, b"abcde");
    assert_eq!(source.read(&mut [0; 4]).expect("again"), 0);
    app.join().expect("the app's thread");
}

#[test]
fn a_cancelled_feed_that_ends_is_interrupted() {
    let cancel = SshCancel::new();
    let (feed, mut source) = pieces(None, cancel.clone());
    cancel.request_cancel();
    drop(feed);
    let e = source.read(&mut [0; 4]).expect_err("not the end");
    assert_eq!(e.kind(), ErrorKind::Interrupted);
}

#[test]
fn a_wait_past_the_deadline_is_interrupted() {
    let deadline = Instant::now() + Duration::from_millis(50);
    let (_feed, mut source) = pieces(Some(deadline), SshCancel::new());
    let e = source.read(&mut [0; 4]).expect_err("nothing was fed");
    assert_eq!(e.kind(), ErrorKind::Interrupted);
    assert!(Instant::now() >= deadline);
}

/// What `SftpSession::force_close` does to an upload that waits for the app.
#[test]
fn a_closed_session_wakes_a_read_that_waits_and_takes_no_piece() {
    const STEP: Duration = Duration::from_secs(60);
    let (mut feed, mut source) = pieces(None, SshCancel::new());
    let session = Arc::clone(feed.hand_over());
    let (tx, rx) = mpsc::channel();
    let upload = std::thread::spawn(move || {
        tx.send(source.read(&mut [0; 4])).expect("sent");
        source
    });
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    session.end();
    let woken = rx.recv_timeout(STEP).expect("the read returns");
    assert_eq!(woken.expect("the end, not an interruption"), 0);
    // The end came before this wait, and is not missed.
    let mut source = upload.join().expect("the upload's thread");
    assert_eq!(source.read(&mut [0; 4]).expect("again"), 0);
    assert!(!feed.send(vec![1]));
}

#[test]
fn a_piece_that_waits_goes_back_when_the_hand_over_ends() {
    let (mut feed, source) = pieces(None, SshCancel::new());
    let app = std::thread::spawn(move || feed.send(vec![1]));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!app.is_finished());
    drop(source);
    assert!(!app.join().expect("the app's thread"));
}
