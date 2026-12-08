//! Secure Memory Management
//!
//! This module implements system-level memory protection using manual zeroization
//! and mlock, eliminating ~200 lines of manual platform-specific code while
//! maintaining all security properties.
//!
//! ## Security Features
//!
//! - **Manual Zeroization**: Explicit zeroize calls on drop for key material
//! - **mlock Support**: Memory pages are locked to prevent swapping to disk
//! - **Debug Redaction**: Prevents accidental logging of key material
//! - **Graceful Degradation**: Works across all platforms with feature detection
//!
//! ## Platform Support
//!
//! - Unix/Linux: Full mlock support
//! - macOS: Full mlock support
//! - Windows: Full mlock support
//! - Other: Graceful degradation with warnings

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

/// Error type for secure memory operations
#[derive(Debug, Clone)]
pub enum SecureMemoryError {
    /// Failed to allocate memory
    AllocationFailed,
    /// Failed to lock memory (mlock)
    LockFailed(String),
    /// Requested configuration is unsupported (e.g., guard pages)
    UnsupportedConfig(String),
}

impl fmt::Display for SecureMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => write!(f, "Failed to allocate secure memory"),
            Self::LockFailed(msg) => write!(f, "Failed to lock memory: {}", msg),
            Self::UnsupportedConfig(msg) => write!(f, "Unsupported secure memory config: {}", msg),
        }
    }
}

impl std::error::Error for SecureMemoryError {}

/// Configuration for secure memory allocation
#[derive(Debug, Clone, Copy)]
pub struct SecureMemoryConfig {
    /// Enable mlock to prevent swapping
    pub enable_mlock: bool,
    /// Enable guard pages for overflow protection (not used in this implementation)
    pub enable_guard_pages: bool,
    /// Fail if mlock is not available (vs. warn and continue)
    pub strict_mlock: bool,
}

impl Default for SecureMemoryConfig {
    fn default() -> Self {
        Self {
            enable_mlock: true,
            enable_guard_pages: false, // Guard pages handled by OS, not needed here
            strict_mlock: false,       // Warn but continue if mlock fails
        }
    }
}

/// A secure memory region that is protected from swapping and zeroed on drop.
///
/// This type provides:
/// - Manual zeroization on drop
/// - mlock protection to prevent OS from swapping memory to disk
/// - Minimal unsafe code
/// - Cross-platform compatibility
///
/// # Example
///
/// ```ignore
/// let mut secure = SecureBuffer::<32>::new()?;
/// secure.as_mut().copy_from_slice(&key_bytes);
/// // Memory is now protected from swapping
/// // ...use the key...
/// drop(secure); // Memory is zeroized on drop
/// ```
pub struct SecureBuffer<const N: usize> {
    data: Box<[u8; N]>,
    is_locked: bool,
    config: SecureMemoryConfig,
}

impl<const N: usize> SecureBuffer<N> {
    /// Create a new secure buffer with default configuration
    pub fn new() -> Result<Self, SecureMemoryError> {
        Self::with_config(SecureMemoryConfig::default())
    }

    /// Create a new secure buffer with custom configuration
    pub fn with_config(config: SecureMemoryConfig) -> Result<Self, SecureMemoryError> {
        if config.enable_guard_pages {
            return Err(SecureMemoryError::UnsupportedConfig(
                "guard pages are not supported by heap-backed SecureBuffer".to_string(),
            ));
        }

        let data: Box<[u8; N]> = Box::new([0u8; N]);

        let is_locked = if N > 0 && config.enable_mlock {
            // Attempt to lock memory using page-level reference counting.
            match lock_range(data.as_ptr(), N) {
                Ok(()) => true,
                Err(e) => {
                    if config.strict_mlock {
                        return Err(SecureMemoryError::LockFailed(e));
                    }
                    // Warn in debug mode but continue
                    #[cfg(debug_assertions)]
                    eprintln!("[era-crypto] Warning: mlock failed ({}), continuing without swap protection", e);
                    false
                }
            }
        } else {
            false
        };

        Ok(Self {
            data,
            is_locked,
            config,
        })
    }

    /// Check if memory is locked (protected from swapping)
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }
}

impl<const N: usize> AsRef<[u8; N]> for SecureBuffer<N> {
    fn as_ref(&self) -> &[u8; N] {
        &self.data
    }
}

impl<const N: usize> AsMut<[u8; N]> for SecureBuffer<N> {
    fn as_mut(&mut self) -> &mut [u8; N] {
        &mut self.data
    }
}

impl<const N: usize> Drop for SecureBuffer<N> {
    fn drop(&mut self) {
        self.data.as_mut_slice().zeroize();

        // Unlock if locked (decrementing page refcounts)
        if self.is_locked {
            let _ = unlock_range(self.data.as_ptr(), N);
        }
        // Box will deallocate automatically
    }
}

impl<const N: usize> SecureBuffer<N> {
    /// Clone the buffer preserving configuration, returning Result since allocation/locking can fail.
    pub fn try_clone(&self) -> Result<Self, SecureMemoryError> {
        let mut new = Self::with_config(self.config)?;
        new.as_mut().copy_from_slice(self.as_ref());
        Ok(new)
    }
}

impl<const N: usize> fmt::Debug for SecureBuffer<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureBuffer")
            .field("size", &N)
            .field("is_locked", &self.is_locked)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// A secure memory region with runtime-determined size.
///
/// Similar to `SecureBuffer` but allows allocating any size at runtime.
/// Uses manual zeroization for secure memory management.
pub struct SecureBytes {
    data: Box<[u8]>,
    is_locked: bool,
    config: SecureMemoryConfig,
}

impl SecureBytes {
    /// Create a new secure bytes buffer of `size`
    pub fn new(size: usize) -> Result<Self, SecureMemoryError> {
        Self::with_config(size, SecureMemoryConfig::default())
    }

    /// Create with custom config
    pub fn with_config(size: usize, config: SecureMemoryConfig) -> Result<Self, SecureMemoryError> {
        if config.enable_guard_pages {
            return Err(SecureMemoryError::UnsupportedConfig(
                "guard pages are not supported by heap-backed SecureBytes".to_string(),
            ));
        }
        if size == 0 {
            return Err(SecureMemoryError::AllocationFailed);
        }

        // Fixed-length boxed slice ensures zeroization never clears `len` before munlock.
        let data = vec![0u8; size].into_boxed_slice();

        let is_locked = if config.enable_mlock {
            match lock_range(data.as_ptr(), size) {
                Ok(()) => true,
                Err(e) => {
                    if config.strict_mlock {
                        return Err(SecureMemoryError::LockFailed(e));
                    }
                    #[cfg(debug_assertions)]
                    eprintln!("[era-crypto] Warning: mlock failed ({}), continuing without swap protection", e);
                    false
                }
            }
        } else {
            false
        };

        Ok(Self {
            data,
            is_locked,
            config,
        })
    }

    /// Get a slice reference
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Get a mutable slice reference
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Check if memory is locked
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }
}

impl SecureBytes {
    /// Clone the buffer preserving configuration, returning Result since allocation/locking can fail.
    pub fn try_clone(&self) -> Result<Self, SecureMemoryError> {
        let mut new = Self::with_config(self.data.len(), self.config)?;
        new.as_mut_slice().copy_from_slice(self.as_slice());
        Ok(new)
    }
}

impl Drop for SecureBytes {
    fn drop(&mut self) {
        let locked_len = self.data.len();
        self.data.as_mut().zeroize();

        // Unlock if locked (decrementing page refcounts) using the original length.
        if self.is_locked {
            let _ = unlock_range(self.data.as_ptr(), locked_len);
        }
    }
}

impl fmt::Debug for SecureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureBytes")
            .field("size", &self.data.len())
            .field("is_locked", &self.is_locked)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Convenience type for 32-byte secure keys
pub type SecureKey32 = SecureBuffer<32>;

/// Convenience type for 64-byte secure buffers
pub type SecureKey64 = SecureBuffer<64>;

// Page-level reference counting for mlock/munlock.
//
// POSIX `mlock(2)` and Win32 `VirtualLock` do not stack: a single `munlock`
// unlocks the entire OS page even when other live buffers occupy the same page.
// Holding this mutex across the OS lock/unlock syscalls keeps the refcount and
// kernel state synchronized.
static PAGE_LOCKS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
static OS_PAGE_SIZE: OnceLock<usize> = OnceLock::new();

#[cfg(test)]
static PAGE_MUNLOCK_COUNTS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

#[cfg(test)]
fn page_unlock_count(addr: *const u8) -> usize {
    let page = (addr as usize) & !(page_size() - 1);
    PAGE_MUNLOCK_COUNTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&page)
        .copied()
        .unwrap_or(0)
}

fn page_locks_table() -> &'static Mutex<HashMap<usize, usize>> {
    PAGE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn page_size() -> usize {
    *OS_PAGE_SIZE.get_or_init(query_os_page_size)
}

#[cfg(unix)]
fn query_os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` reads a process-wide read-only kernel constant
    // with no pointer arguments or aliasing requirements.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        let size = raw as usize;
        if size.is_power_of_two() {
            return size;
        }
    }
    4096
}

#[cfg(windows)]
fn query_os_page_size() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    // SAFETY: `SYSTEM_INFO` is a plain C-repr POD struct where all-zero bits are valid.
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a properly aligned mutable `SYSTEM_INFO` instance outliving the call.
    unsafe { GetSystemInfo(&mut info) };
    let size = info.dwPageSize as usize;
    if size > 0 && size.is_power_of_two() {
        size
    } else {
        4096
    }
}

#[cfg(not(any(unix, windows)))]
fn query_os_page_size() -> usize {
    4096
}

fn pages_for_range(addr: *const u8, len: usize) -> Result<Vec<usize>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let page_sz = page_size();
    let start = addr as usize;
    let last = start
        .checked_add(len - 1)
        .ok_or_else(|| "Address range overflow in secure memory".to_string())?;
    let mask = !(page_sz - 1);
    let first_page = start & mask;
    let last_page = last & mask;

    let mut pages = Vec::new();
    let mut page = first_page;
    loop {
        pages.push(page);
        if page == last_page {
            break;
        }
        page = page
            .checked_add(page_sz)
            .ok_or_else(|| "Page address overflow in secure memory".to_string())?;
    }
    Ok(pages)
}

fn rollback_acquired_pages(
    table: &mut HashMap<usize, usize>,
    acquired: Vec<usize>,
    page_sz: usize,
) {
    for rollback_page in acquired.into_iter().rev() {
        if let Some(count) = table.get_mut(&rollback_page) {
            if *count > 1 {
                *count -= 1;
            } else if os_munlock(rollback_page as *const u8, page_sz).is_ok() {
                table.remove(&rollback_page);
            }
        }
    }
}

fn lock_range(addr: *const u8, len: usize) -> Result<(), String> {
    let pages = pages_for_range(addr, len)?;
    if pages.is_empty() {
        return Ok(());
    }
    let page_sz = page_size();
    let mut table = page_locks_table()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut acquired: Vec<usize> = Vec::with_capacity(pages.len());

    for page in pages {
        if let Some(count) = table.get_mut(&page) {
            let Some(next) = count.checked_add(1) else {
                rollback_acquired_pages(&mut table, acquired, page_sz);
                return Err("Page lock reference count overflow".to_string());
            };
            *count = next;
            acquired.push(page);
        } else {
            if let Err(err) = os_mlock(page as *const u8, page_sz) {
                rollback_acquired_pages(&mut table, acquired, page_sz);
                return Err(err);
            }
            table.insert(page, 1);
            acquired.push(page);
        }
    }

    Ok(())
}

fn unlock_range(addr: *const u8, len: usize) -> Result<(), String> {
    let pages = pages_for_range(addr, len)?;
    if pages.is_empty() {
        return Ok(());
    }
    let page_sz = page_size();
    let mut table = page_locks_table()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut first_err: Option<String> = None;

    for page in pages {
        match table.get_mut(&page) {
            Some(count) if *count > 1 => {
                *count -= 1;
            }
            Some(_) => {
                // Only remove from PAGE_LOCKS after os_munlock succeeds so failed
                // unlocks keep lock accounting synchronized with kernel state.
                if let Err(err) = os_munlock(page as *const u8, page_sz) {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                } else {
                    table.remove(&page);
                }
            }
            None => {}
        }
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
fn page_lock_refcount(addr: *const u8) -> usize {
    let page = (addr as usize) & !(page_size() - 1);
    let table = page_locks_table()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    table.get(&page).copied().unwrap_or(0)
}

// Platform-specific mlock/munlock implementations (always called page-aligned)

#[cfg(unix)]
fn os_mlock(addr: *const u8, len: usize) -> Result<(), String> {
    // SAFETY: Caller passes a page-aligned base pointer covering `[addr, addr + len)`
    // within a live allocation while holding `PAGE_LOCKS`.
    let result = unsafe { libc::mlock(addr as *const libc::c_void, len) };
    if result == 0 {
        Ok(())
    } else {
        let errno = std::io::Error::last_os_error();
        Err(format!("mlock failed: {}", errno))
    }
}

#[cfg(unix)]
fn os_munlock(addr: *const u8, len: usize) -> Result<(), String> {
    // SAFETY: Caller passes a previously page-aligned locked address/length under
    // `PAGE_LOCKS` after the last live owner on this page released its reference.
    let result = unsafe { libc::munlock(addr as *const libc::c_void, len) };
    if result == 0 {
        #[cfg(test)]
        {
            let mut counts = PAGE_MUNLOCK_COUNTS
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *counts.entry(addr as usize).or_insert(0) += 1;
        }
        Ok(())
    } else {
        let errno = std::io::Error::last_os_error();
        Err(format!("munlock failed: {}", errno))
    }
}

#[cfg(windows)]
fn os_mlock(addr: *const u8, len: usize) -> Result<(), String> {
    use windows_sys::Win32::System::Memory::VirtualLock;

    // SAFETY: Caller passes a page-aligned base pointer covering `[addr, addr + len)`
    // within a live allocation while holding `PAGE_LOCKS`.
    let result = unsafe { VirtualLock(addr as *mut _, len) };
    if result != 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        Err(format!("VirtualLock failed: {}", error))
    }
}

#[cfg(windows)]
fn os_munlock(addr: *const u8, len: usize) -> Result<(), String> {
    use windows_sys::Win32::System::Memory::VirtualUnlock;

    // SAFETY: Caller passes a previously page-aligned locked address/length under
    // `PAGE_LOCKS` after the last live owner on this page released its reference.
    let result = unsafe { VirtualUnlock(addr as *mut _, len) };
    if result != 0 {
        #[cfg(test)]
        {
            let mut counts = PAGE_MUNLOCK_COUNTS
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *counts.entry(addr as usize).or_insert(0) += 1;
        }
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        Err(format!("VirtualUnlock failed: {}", error))
    }
}

#[cfg(not(any(unix, windows)))]
fn os_mlock(_addr: *const u8, _len: usize) -> Result<(), String> {
    Err("mlock not supported on this platform".to_string())
}

#[cfg(not(any(unix, windows)))]
fn os_munlock(_addr: *const u8, _len: usize) -> Result<(), String> {
    Ok(()) // No-op on unsupported platforms
}

/// Disable core dumps for the current process.
///
/// This prevents sensitive key material from being written to disk
/// if the process crashes.
pub fn disable_core_dumps() -> Result<(), String> {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid initialized `libc::rlimit` pointer for the syscall duration.
        let rlimit_res = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
        if rlimit_res != 0 {
            return Err(format!(
                "setrlimit(RLIMIT_CORE, 0) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` takes scalar arguments with no pointers.
        let result = unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if result != 0 {
            return Err(format!(
                "prctl(PR_SET_DUMPABLE) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    Ok(())
}

/// Security features availability report
#[derive(Debug, Clone)]
pub struct SecurityReport {
    pub mlock_available: bool,
    pub platform: &'static str,
    pub zeroize_alloc_enabled: bool,
}

/// Check which security features are available on this platform
pub fn check_security_features() -> SecurityReport {
    SecurityReport {
        mlock_available: check_mlock_available(),
        platform: std::env::consts::OS,
        // No global secure allocator is currently configured. Manual zeroization
        // is used instead. A real secure global allocator (e.g., via custom global
        // alloc or LD_PRELOAD) is tracked as a separate follow-up item.
        zeroize_alloc_enabled: false,
    }
}

#[cfg(test)]
static MLOCK_PROBE_UNLOCKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn check_mlock_available() -> bool {
    // Quick test: try to mlock a small buffer and release it immediately.
    let test_buf = [0u8; 16];
    if lock_range(test_buf.as_ptr(), 16).is_ok() {
        // The probe must not leak lock quota: munlock is the whole point of the
        // LL-11 fix, so make failures observable to the regression test instead
        // of ignoring the result (which made the old test vacuous).
        let unlocked = unlock_range(test_buf.as_ptr(), 16).is_ok();
        #[cfg(test)]
        if unlocked {
            MLOCK_PROBE_UNLOCKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(not(test))]
        let _ = unlocked;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_buffer_allocation() {
        let buffer = SecureBuffer::<32>::new().unwrap();
        assert_eq!(buffer.as_ref().len(), 32);
        assert!(buffer.as_ref().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_buffer_write_read() {
        let mut buffer = SecureBuffer::<32>::new().unwrap();
        let test_data = [42u8; 32];
        buffer.as_mut().copy_from_slice(&test_data);
        assert_eq!(buffer.as_ref(), &test_data);
    }

    #[test]
    fn test_secure_buffer_debug_redacted() {
        let buffer = SecureBuffer::<32>::new().unwrap();
        let debug_str = format!("{:?}", buffer);
        assert!(debug_str.contains("REDACTED"));
    }

    #[test]
    fn test_secure_buffer_clone() {
        let mut original = SecureBuffer::<32>::new().unwrap();
        original.as_mut().copy_from_slice(&[42u8; 32]);

        let cloned = original.try_clone().unwrap();
        assert_eq!(original.as_ref(), cloned.as_ref());
    }

    #[test]
    fn test_secure_bytes_allocation() {
        let buffer = SecureBytes::new(64).unwrap();
        assert_eq!(buffer.as_slice().len(), 64);
        assert!(buffer.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_bytes_write_read() {
        let mut buffer = SecureBytes::new(32).unwrap();
        let test_data = vec![99u8; 32];
        buffer.as_mut_slice().copy_from_slice(&test_data);
        assert_eq!(buffer.as_slice(), test_data.as_slice());
    }

    #[test]
    fn test_mlock_status() {
        let config = SecureMemoryConfig {
            enable_mlock: true,
            strict_mlock: false,
            enable_guard_pages: false,
        };
        let buffer = SecureBuffer::<32>::with_config(config).unwrap();
        // Just verify it's usable regardless of mlock status
        assert_eq!(buffer.as_ref().len(), 32);
    }

    #[test]
    fn test_security_features_report() {
        let report = check_security_features();
        assert_eq!(report.platform, std::env::consts::OS);
        assert!(!report.zeroize_alloc_enabled);
    }

    #[test]
    fn check_mlock_available_unlocks_probe_buffer_when_supported() {
        let before = MLOCK_PROBE_UNLOCKS.load(std::sync::atomic::Ordering::SeqCst);
        let available = check_mlock_available();
        let after = MLOCK_PROBE_UNLOCKS.load(std::sync::atomic::Ordering::SeqCst);
        if available {
            assert!(
                after > before,
                "check_mlock_available must munlock the probe buffer when mlock succeeds"
            );
        }
    }

    #[test]
    fn shared_page_buffers_keep_page_locked_until_last_owner_drops() {
        if !check_mlock_available() {
            return;
        }
        let page_sz = page_size();
        let mask = !(page_sz - 1);

        // Part A: deterministic refcount and munlock lifecycle on an exclusively
        // owned interior OS page (immune to concurrent test threads sharing heap pages).
        let backing = vec![0u8; page_sz * 3];
        let base_addr = backing.as_ptr() as usize;
        let owned_page = (base_addr + page_sz - 1) & mask;
        assert!(owned_page >= base_addr && owned_page + page_sz <= base_addr + backing.len());

        let ptr_a = owned_page as *const u8;
        let ptr_b = (owned_page + 64) as *const u8;
        assert_eq!(page_lock_refcount(ptr_a), 0);
        let unlocks_before = page_unlock_count(ptr_a);

        lock_range(ptr_a, 32).unwrap();
        assert_eq!(page_lock_refcount(ptr_a), 1);

        lock_range(ptr_b, 32).unwrap();
        assert_eq!(page_lock_refcount(ptr_a), 2);

        unlock_range(ptr_a, 32).unwrap();
        assert_eq!(page_lock_refcount(ptr_a), 1);
        assert_eq!(
            page_unlock_count(ptr_a),
            unlocks_before,
            "releasing first owner on an exclusively owned page must not call os_munlock"
        );

        unlock_range(ptr_b, 32).unwrap();
        assert_eq!(page_lock_refcount(ptr_a), 0);
        assert_eq!(
            page_unlock_count(ptr_a),
            unlocks_before + 1,
            "releasing final owner on an exclusively owned page must call os_munlock once"
        );
        drop(backing);

        // Part B: end-to-end SecureBuffer Drop preservation with co-located heap buffers.
        let strict = SecureMemoryConfig {
            enable_mlock: true,
            enable_guard_pages: false,
            strict_mlock: true,
        };
        let mut buffers = Vec::new();
        let mut page_mask_map: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut shared_pair: Option<(usize, usize)> = None;

        for idx in 0..512 {
            let buf = SecureBuffer::<32>::with_config(strict).unwrap();
            let start = buf.data.as_ptr() as usize;
            let end = start + buf.data.len() - 1;
            let start_page = start & mask;
            let end_page = end & mask;
            buffers.push(buf);
            if start_page == end_page {
                let entry = page_mask_map.entry(start_page).or_default();
                entry.push(idx);
                if entry.len() >= 2 {
                    shared_pair = Some((entry[0], entry[1]));
                    break;
                }
            }
        }

        let (idx_a, idx_b) =
            shared_pair.expect("allocator must co-locate small single-page buffers");
        let addr_b = buffers[idx_b].data.as_ptr();
        assert!(page_lock_refcount(addr_b) >= 2);

        // Drop all buffers except keep_b, checking drop_a does not trigger os_munlock.
        let keep_b = buffers.swap_remove(idx_b);
        let adjust_a = if idx_a < buffers.len() { idx_a } else { idx_b };
        let drop_a = buffers.swap_remove(adjust_a);
        let addr_keep = keep_b.data.as_ptr();

        let unlocks_before_drop_a = page_unlock_count(addr_keep);
        drop(drop_a);
        assert!(page_lock_refcount(addr_keep) >= 1);
        assert!(keep_b.is_locked());
        assert_eq!(
            page_unlock_count(addr_keep),
            unlocks_before_drop_a,
            "dropping one shared-page SecureBuffer must not call os_munlock while a sibling remains live"
        );

        drop(buffers);
        assert!(page_lock_refcount(addr_keep) >= 1);
        assert!(keep_b.is_locked());
        assert_eq!(
            page_unlock_count(addr_keep),
            unlocks_before_drop_a,
            "dropping co-located buffers while keep_b stays live must not unlock keep_b's page"
        );
        drop(keep_b);
    }

    #[test]
    fn guard_pages_true_is_explicitly_rejected() {
        let cfg = SecureMemoryConfig {
            enable_mlock: false,
            enable_guard_pages: true,
            strict_mlock: false,
        };
        assert!(
            SecureBuffer::<32>::with_config(cfg).is_err(),
            "SecureBuffer must reject unsupported enable_guard_pages = true"
        );
        assert!(
            SecureBytes::with_config(32, cfg).is_err(),
            "SecureBytes must reject unsupported enable_guard_pages = true"
        );
    }

    #[test]
    fn try_clone_preserves_custom_secure_memory_config() {
        let cfg = SecureMemoryConfig {
            enable_mlock: false,
            enable_guard_pages: false,
            strict_mlock: false,
        };
        let buf = SecureBuffer::<32>::with_config(cfg).unwrap();
        assert!(!buf.is_locked());
        let cloned = buf.try_clone().unwrap();
        assert!(
            !cloned.is_locked(),
            "SecureBuffer::try_clone must preserve enable_mlock=false"
        );

        let bytes = SecureBytes::with_config(64, cfg).unwrap();
        assert!(!bytes.is_locked());
        let cloned_bytes = bytes.try_clone().unwrap();
        assert!(
            !cloned_bytes.is_locked(),
            "SecureBytes::try_clone must preserve enable_mlock=false"
        );
    }

    #[test]
    fn lock_range_refcount_overflow_rolls_back_prior_pages() {
        if !check_mlock_available() {
            return;
        }
        let page_sz = page_size();
        let mask = !(page_sz - 1);
        let backing = vec![0u8; page_sz * 4];
        let base = backing.as_ptr() as usize;
        let page1 = (base + page_sz - 1) & mask;
        let page2 = page1 + page_sz;
        assert!(page2 + page_sz <= base + backing.len());

        // Ensure page1 starts unlocked cleanly before injecting overflow on page2.
        assert_eq!(page_lock_refcount(page1 as *const u8), 0);
        {
            let mut table = page_locks_table()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.insert(page2, usize::MAX);
        }

        let err = lock_range(page1 as *const u8, page_sz + 1)
            .expect_err("refcount overflow on page2 must fail");
        assert!(err.contains("overflow"), "{err}");

        {
            let mut table = page_locks_table()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.remove(&page2);
        }

        assert_eq!(
            page_lock_refcount(page1 as *const u8),
            0,
            "page1 refcount must be rolled back when page2 overflows"
        );
        drop(backing);
    }

    #[test]
    fn secure_bytes_drop_releases_page_locks_table_entry() {
        if !check_mlock_available() {
            return;
        }
        let page_sz = page_size();
        let mask = !(page_sz - 1);
        let strict = SecureMemoryConfig {
            enable_mlock: true,
            enable_guard_pages: false,
            strict_mlock: true,
        };
        let bytes = SecureBytes::with_config(page_sz * 3, strict).unwrap();
        assert!(bytes.is_locked());
        let base_addr = bytes.as_slice().as_ptr() as usize;
        let owned_mid_page = (base_addr + page_sz - 1) & mask;
        let owned_mid_page = if owned_mid_page == (base_addr & mask) {
            owned_mid_page + page_sz
        } else {
            owned_mid_page
        };
        assert!(owned_mid_page + page_sz <= base_addr + bytes.as_slice().len());

        let before_drop = {
            let table = page_locks_table()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.get(&owned_mid_page).copied().unwrap_or(0)
        };
        assert_eq!(before_drop, 1, "owned middle page must be locked once");

        drop(bytes);

        let after_drop = {
            let table = page_locks_table()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.get(&owned_mid_page).copied().unwrap_or(0)
        };
        assert_eq!(
            after_drop, 0,
            "SecureBytes::drop must decrement PAGE_LOCKS for the locked length before zeroizing"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_acquired_pages_keeps_table_entry_when_munlock_fails() {
        let mut table = HashMap::new();
        // Page address 0 fails `libc::munlock(NULL, page_sz)` with ENOMEM on Unix.
        table.insert(0usize, 1usize);
        rollback_acquired_pages(&mut table, vec![0usize], page_size());
        assert_eq!(
            table.get(&0usize).copied(),
            Some(1usize),
            "PAGE_LOCKS entry must stay present when os_munlock fails during rollback"
        );
    }
}
