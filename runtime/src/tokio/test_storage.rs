//! Selectable blob storage for tests that run the Tokio clock and TCP network.

use super::{BufferPool, Config, TokioStorage, open_disk_storage};
use crate::{
    BlobVersion, Error, Handle, IoBufs, IoBufsMut, ReadOptions, WriteOptions,
    mocks::Storage as MemoryStorage,
};
use std::ops::RangeInclusive;

#[derive(Clone)]
pub enum Backend<D, M> {
    Disk(D),
    Memory(M),
}

pub(super) type Storage = Backend<TokioStorage, MemoryStorage>;

pub(super) fn open(cfg: &Config, pool: BufferPool) -> Storage {
    if cfg.memory_storage {
        Backend::Memory(MemoryStorage::new(pool).with_layout(*cfg.storage_blob_layouts.end()))
    } else {
        Backend::Disk(open_disk_storage(cfg, pool))
    }
}

impl crate::Storage for Storage {
    type Blob =
        Backend<<TokioStorage as crate::Storage>::Blob, <MemoryStorage as crate::Storage>::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        match self {
            Self::Disk(storage) => {
                let (blob, len, version) =
                    storage.open_versioned(partition, name, versions).await?;
                Ok((Backend::Disk(blob), len, version))
            }
            Self::Memory(storage) => {
                let (blob, len, version) =
                    storage.open_versioned(partition, name, versions).await?;
                Ok((Backend::Memory(blob), len, version))
            }
        }
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        match self {
            Self::Disk(storage) => storage.remove(partition, name).await,
            Self::Memory(storage) => storage.remove(partition, name).await,
        }
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        match self {
            Self::Disk(storage) => storage.scan(partition).await,
            Self::Memory(storage) => storage.scan(partition).await,
        }
    }
}

impl<D: crate::Blob, M: crate::Blob> crate::Blob for Backend<D, M> {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        match self {
            Self::Disk(blob) => blob.read_at_buf(offset, len, bufs, options).await,
            Self::Memory(blob) => blob.read_at_buf(offset, len, bufs, options).await,
        }
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        match self {
            Self::Disk(blob) => blob.read_at(offset, len, options).await,
            Self::Memory(blob) => blob.read_at(offset, len, options).await,
        }
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        match self {
            Self::Disk(blob) => blob.write_at(offset, bufs, options).await,
            Self::Memory(blob) => blob.write_at(offset, bufs, options).await,
        }
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        match self {
            Self::Disk(blob) => blob.resize(len).await,
            Self::Memory(blob) => blob.resize(len).await,
        }
    }

    async fn sync(&self) -> Result<(), Error> {
        match self {
            Self::Disk(blob) => blob.sync().await,
            Self::Memory(blob) => blob.sync().await,
        }
    }

    #[allow(clippy::async_yields_async)]
    async fn start_sync(&self) -> Handle<()> {
        match self {
            Self::Disk(blob) => blob.start_sync().await,
            Self::Memory(blob) => blob.start_sync().await,
        }
    }
}
