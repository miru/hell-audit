//! 監査サーバーのフォルダを、2 つのコマンドが同時に書かないようにする鍵。

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

/// `path` のファイルの鍵を取る。ほかが持っていれば `wait` まで待ち、取れなければ `None`。
/// 返したファイルを捨てると外れる。止められたプロセスの鍵は、OS が外す
pub fn exclusive(path: &Path, wait: Duration) -> io::Result<Option<File>> {
    let file = File::create(path)?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => return Ok(Some(file)),
        Err(Errno::WOULDBLOCK) if wait.is_zero() => return Ok(None),
        Err(Errno::WOULDBLOCK) => {}
        Err(e) => return Err(e.into()),
    }
    // 何度も試すだけでは、続けて鍵を取り直す相手 (ホストごとに照らす流れ) に負け続けるので、
    // OS の待ち行列に並ぶ。間に合わなかったときは、受け手がいないので、取れた鍵はすぐ外れる
    let (done, wait_for) = mpsc::channel();
    std::thread::spawn(move || {
        let result = loop {
            match flock(&file, FlockOperation::LockExclusive) {
                Err(Errno::INTR) => {}
                other => break other,
            }
        };
        let _ = done.send(result.map(|()| file));
    });
    match wait_for.recv_timeout(wait) {
        Ok(result) => Ok(Some(result?)),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn waits_for_its_turn_and_gives_up_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let first = exclusive(&path, Duration::ZERO).unwrap().unwrap();
        assert!(exclusive(&path, Duration::ZERO).unwrap().is_none());
        assert!(
            exclusive(&path, Duration::from_millis(50))
                .unwrap()
                .is_none()
        );
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(first);
        });
        // 前に諦めた分が、鍵を持ち続けない
        let second = exclusive(&path, Duration::from_secs(20)).unwrap();
        assert!(second.is_some());
        holder.join().unwrap();
        drop(second);
        assert!(exclusive(&path, Duration::from_secs(20)).unwrap().is_some());
    }
}
