//! Runtime security features check
//!
//! This module provides utilities to check which security features
//! are available on the current platform at runtime.

use crate::secure_memory::check_security_features;

/// Print a security features report to stderr
pub fn print_security_report() {
    let report = check_security_features();

    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprintln!("  ERA Crypto Security Features Report");
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprintln!("Platform: {}", report.platform);
    eprintln!();

    // Memory Zeroization
    if report.zeroize_alloc_enabled {
        eprintln!("✅ Global Secure Allocator: Enabled");
        eprintln!("   Automatic secure memory cleanup on deallocation");
    } else {
        eprintln!("✅ Drop-Time Zeroization: Enabled (ZeroizeOnDrop + Zeroizing)");
        eprintln!("   Note: No global custom secure allocator is configured");
    }
    eprintln!();

    // Memory Locking
    if report.mlock_available {
        eprintln!("✅ Memory Locking: Available");
        eprintln!("   Protection against swap-to-disk (prevents key leakage)");
        #[cfg(unix)]
        eprintln!("   Implementation: mlock(2)");
        #[cfg(windows)]
        eprintln!("   Implementation: VirtualLock");
    } else {
        eprintln!("❌ Memory Locking: NOT Available");
        eprintln!("   ⚠️  WARNING: Keys may be swapped to disk");
        eprintln!("   Recommendation: Upgrade to a platform with mlock/VirtualLock");
    }
    eprintln!();

    // Overall assessment
    if report.mlock_available {
        eprintln!("⚠️  Overall Security: GOOD");
        eprintln!("   Manual zeroization + mlock available");
        eprintln!("   (No global secure allocator configured)");
    } else {
        eprintln!("❌ Overall Security: REDUCED");
        eprintln!("   Platform lacks mlock support");
        eprintln!("   NOT RECOMMENDED for production use with sensitive data");
    }

    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

/// Check if a global zeroize allocator is configured (manual drop-time zeroization
/// is always enabled via `ZeroizeOnDrop` and `Zeroizing`).
pub fn verify_security_or_warn() -> bool {
    let report = check_security_features();

    if !report.zeroize_alloc_enabled {
        eprintln!(
            "INFO: No global zeroize allocator configured on {}; using explicit drop-time zeroization (ZeroizeOnDrop/Zeroizing).",
            report.platform
        );
        return false;
    }

    true
}

/// Check if memory locking is available and warn if not
pub fn verify_mlock_or_warn() -> bool {
    let report = check_security_features();

    if !report.mlock_available {
        eprintln!("⚠️  WARNING: Memory Locking NOT available on this platform!");
        eprintln!("   Platform: {}", report.platform);
        eprintln!("   Risk: Cryptographic keys may be swapped to disk");
        eprintln!("   Recommendation: Use a platform with mlock/VirtualLock support");
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_print_report() {
        let report = check_security_features();
        assert_eq!(report.platform, std::env::consts::OS);
        assert!(!report.zeroize_alloc_enabled);
        print_security_report();
    }

    #[test]
    fn test_verify_security() {
        let report = check_security_features();
        assert_eq!(verify_security_or_warn(), report.zeroize_alloc_enabled);
    }

    #[test]
    fn test_verify_mlock() {
        let result = verify_mlock_or_warn();

        #[cfg(any(unix, windows))]
        assert!(result);

        #[cfg(not(any(unix, windows)))]
        assert!(!result);
    }
}
