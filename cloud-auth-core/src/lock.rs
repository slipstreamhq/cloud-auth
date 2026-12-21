//! Internal read-write cache lock backed by `std::sync::RwLock` under
//! `feature = "std"` and `spin::RwLock` on `#![no_std]` targets.

#[cfg(not(feature = "std"))]
use spin::{RwLock, RwLockReadGuard, RwLockWriteGuard};
// Keep `spin` referenced under `std` so `-D unused-crate-dependencies` / cargo
// unused-dependency checks stay warning-free while `std` uses `std::sync::RwLock`.
#[cfg(feature = "std")]
use spin as _;
#[cfg(feature = "std")]
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

pub(crate) struct CacheLock<T>(RwLock<T>);

impl<T> CacheLock<T> {
    #[inline]
    pub(crate) const fn new(val: T) -> Self {
        Self(RwLock::new(val))
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn read(&self) -> core::result::Result<RwLockReadGuard<'_, T>, ()> {
        self.0.read().map_err(|_| ())
    }

    #[cfg(not(feature = "std"))]
    #[inline]
    pub(crate) fn read(&self) -> core::result::Result<RwLockReadGuard<'_, T>, ()> {
        Ok(self.0.read())
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn write(&self) -> core::result::Result<RwLockWriteGuard<'_, T>, ()> {
        self.0.write().map_err(|_| ())
    }

    #[cfg(not(feature = "std"))]
    #[inline]
    pub(crate) fn write(&self) -> core::result::Result<RwLockWriteGuard<'_, T>, ()> {
        Ok(self.0.write())
    }
}
