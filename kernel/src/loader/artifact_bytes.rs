use crate::fs::FileBytes;
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Bound, RangeBounds};

/// A bounded immutable window of an artifact. Boot buffers and MemFS snapshots
/// share the same parser, verifier and segment writer.
#[derive(Clone, Copy)]
pub struct ArtifactBytes<'a> {
    source: Source<'a>,
    start: usize,
    len: usize,
}

#[derive(Clone, Copy)]
enum Source<'a> {
    Contiguous(&'a [u8]),
    Pages(&'a FileBytes),
}

impl fmt::Debug for ArtifactBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactBytes")
            .field("len", &self.len)
            .finish()
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> From<&'a T> for ArtifactBytes<'a> {
    fn from(value: &'a T) -> Self {
        let bytes = value.as_ref();
        Self {
            source: Source::Contiguous(bytes),
            start: 0,
            len: bytes.len(),
        }
    }
}

impl<'a> From<&'a FileBytes> for ArtifactBytes<'a> {
    fn from(value: &'a FileBytes) -> Self {
        Self {
            source: Source::Pages(value),
            start: 0,
            len: value.len(),
        }
    }
}

impl<'a> ArtifactBytes<'a> {
    pub(crate) const fn len(self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub(crate) fn get(self, range: impl RangeBounds<usize>) -> Option<Self> {
        let start = match range.start_bound() {
            Bound::Included(&start) => start,
            Bound::Excluded(&start) => start.checked_add(1)?,
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&end) => end.checked_add(1)?,
            Bound::Excluded(&end) => end,
            Bound::Unbounded => self.len,
        };
        (end <= self.len && start <= end).then(|| Self {
            source: self.source,
            start: self.start + start,
            len: end - start,
        })
    }

    pub(crate) fn chunks(self) -> impl Iterator<Item = &'a [u8]> {
        let range = self.start..self.start + self.len;
        let (one, pages) = match self.source {
            Source::Contiguous(data) => (Some(&data[range]), None),
            Source::Pages(data) => (None, data.chunks_in(range)),
        };
        one.into_iter().chain(pages.into_iter().flatten())
    }

    pub(crate) fn window(self, offset: usize, size: usize) -> Option<Self> {
        self.get(offset..offset.checked_add(size)?)
    }

    pub(crate) fn read<const N: usize>(self, offset: usize) -> Option<[u8; N]> {
        let range = self.get(offset..offset.checked_add(N)?)?;
        let mut bytes = [0; N];
        range.copy_into(&mut bytes);
        Some(bytes)
    }

    pub(crate) fn byte(self, offset: usize) -> Option<u8> {
        self.get(offset..=offset)?.chunks().next()?.first().copied()
    }

    // Only the loader's fixed, scalar wire records use this routine. Cross-page
    // fields need a bounded stack buffer; in-page records are read in place.
    pub(crate) fn record<T: Copy>(self, offset: usize) -> Option<T> {
        let size = core::mem::size_of::<T>();
        let value = self.get(offset..offset.checked_add(size)?)?;
        if let Some(bytes) = value.as_slice() {
            return crate::util::read_struct(bytes, 0);
        }
        let mut scratch = [0; 128];
        let bytes = scratch.get_mut(..size)?;
        value.copy_into(bytes);
        crate::util::read_struct(bytes, 0)
    }

    fn as_slice(self) -> Option<&'a [u8]> {
        if self.is_empty() {
            return Some(&[]);
        }
        self.chunks()
            .next()
            .filter(|first| first.len() == self.len())
    }

    pub(crate) fn copy_into(self, destination: &mut [u8]) {
        assert_eq!(self.len, destination.len());
        let mut written = 0;
        for chunk in self.chunks() {
            let end = written + chunk.len();
            destination[written..end].copy_from_slice(chunk);
            written = end;
        }
    }

    pub(crate) fn same_bytes(self, bytes: &[u8]) -> bool {
        self.len == bytes.len() && self.chunks().flatten().copied().eq(bytes.iter().copied())
    }

    pub(crate) fn find_zero(self) -> Option<usize> {
        self.chunks().flatten().position(|byte| *byte == 0)
    }

    /// Borrow in-page names and copy only names that cross a page boundary.
    pub(crate) fn name(self) -> Result<Cow<'a, str>, super::LoadError> {
        if let Some(bytes) = self.as_slice() {
            return core::str::from_utf8(bytes)
                .map(Cow::Borrowed)
                .map_err(|_| invalid_name());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.len)
            .map_err(|_| super::LoadError::OutOfMemory)?;
        for chunk in self.chunks() {
            bytes.extend_from_slice(chunk);
        }
        String::from_utf8(bytes)
            .map(Cow::Owned)
            .map_err(|_| invalid_name())
    }

    pub(crate) fn hash(self) -> [u8; 32] {
        let mut hash = crate::crypto::sha256::Sha256::new();
        for chunk in self.chunks() {
            hash.update(chunk);
        }
        hash.finalize()
    }
}

fn invalid_name() -> super::LoadError {
    super::LoadError::InvalidFormat("Invalid UTF-8 in artifact".into())
}
