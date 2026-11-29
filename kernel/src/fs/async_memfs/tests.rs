use super::{AsyncInode, AsyncMemoryInode, Bytes, split_path_async};
use crate::fs::{FileMode, FsError, Inode, MemoryInode, PAGE_SIZE};
use alloc::sync::Arc;
use alloc::vec;
use core::task::{Context, Poll, Waker};

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_bytes_creation() {
    let data = vec![1, 2, 3, 4, 5];
    let bytes = Bytes::new(data.clone());

    assert_eq!(bytes.len(), 5);
    assert_eq!(bytes.as_slice(), &[1, 2, 3, 4, 5]);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_bytes_clone_shares_data() {
    let data = vec![1, 2, 3, 4, 5];
    let bytes1 = Bytes::new(data);
    let bytes2 = bytes1.clone();

    // 両方とも同じデータを参照
    assert_eq!(bytes1.as_slice(), bytes2.as_slice());
    // 内部のArcがクローンされている（参照カウント増加）
    assert_eq!(Arc::strong_count(&bytes1.inner), 2);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_bytes_empty() {
    let bytes = Bytes::empty();
    assert!(bytes.is_empty());
    assert_eq!(bytes.len(), 0);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_bytes_from_slice() {
    let slice: &[u8] = &[10, 20, 30];
    let bytes: Bytes = slice.into();
    assert_eq!(bytes.as_slice(), &[10, 20, 30]);
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_split_path_absolute() {
    let (parent, name) = split_path_async("/home/user/file.txt", "/");
    assert_eq!(parent, "/home/user");
    assert_eq!(name, "file.txt");
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_split_path_relative() {
    let (parent, name) = split_path_async("file.txt", "/home/user");
    assert_eq!(parent, "/home/user");
    assert_eq!(name, "file.txt");
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
pub fn test_split_path_root() {
    let (parent, name) = split_path_async("/file.txt", "/");
    assert_eq!(parent, "/");
    assert_eq!(name, "file.txt");
}

#[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
#[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
fn file_read_preserves_page_identity_and_clamps_sparse_reads_to_eof() {
    let file = Arc::new(MemoryInode::new_file(1, FileMode::DEFAULT_FILE));
    let start = PAGE_SIZE as u64 - 2;
    file.write(start, b"ab").expect("write first page");
    file.write(2 * PAGE_SIZE as u64, b"cd")
        .expect("write last page");
    let page = file.get_page(0).expect("first page");
    let inode = AsyncMemoryInode::new(Arc::clone(&file));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(snapshot)) = inode
        .read_zero_copy(start, usize::MAX)
        .as_mut()
        .poll(&mut cx)
    else {
        panic!("MemFS snapshot must complete immediately");
    };
    assert_eq!(snapshot.len(), PAGE_SIZE + 4);
    let mut chunks = snapshot.chunks();
    let first = chunks.next().expect("first page window");
    assert_eq!(first.as_ptr(), page[PAGE_SIZE - 2..].as_ptr());
    assert_eq!(first, b"ab");
    let hole = chunks.next().expect("sparse page");
    assert_eq!(hole.len(), PAGE_SIZE);
    assert!(hole.iter().all(|&byte| byte == 0));
    assert_eq!(chunks.next(), Some(b"cd".as_slice()));
    assert_eq!(chunks.next(), None);

    file.truncate(start + 1)
        .expect("truncate across shared pages");
    assert_eq!(snapshot.chunks().last(), Some(b"cd".as_slice()));
    let Poll::Ready(Ok(short)) = inode.read_zero_copy(start, 2).as_mut().poll(&mut cx) else {
        panic!("short read must complete immediately");
    };
    assert_eq!(short.chunks().next(), Some(b"a".as_slice()));
    let Poll::Ready(Ok(eof)) = inode.read_zero_copy(start + 1, 1).as_mut().poll(&mut cx) else {
        panic!("EOF read must complete immediately");
    };
    assert!(eof.is_empty());

    let directory = AsyncMemoryInode::new(Arc::new(MemoryInode::new_dir(2, FileMode::DEFAULT_DIR)));
    assert!(matches!(
        directory.read_zero_copy(0, 1).as_mut().poll(&mut cx),
        Poll::Ready(Err(FsError::IsDirectory))
    ));
}
