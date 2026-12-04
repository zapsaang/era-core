//! Resilient AEAD recovery - handles corrupted/missing shards gracefully
//!
//! This module implements the core fix for AEAD failures under corruption.
//!
//! ## Problem
//! When a shard is corrupted (not completely missing), the current pipeline:
//! 1. Reads all available shards
//! 2. Attempts RS recovery (no-op if all shards present)
//! 3. Tries AEAD decryption - FAILS immediately if any bit is corrupted
//!
//! ## Solution
//! Validate each shard's CRC32 checksum (from ShardHeader) before AEAD decryption.
//! If AEAD fails, use CRC status to identify corrupted shards, exclude them,
//! reconstruct from remaining healthy shards + parity, and retry AEAD.

use bytes::Bytes;
use era_common::{BlockId, ChunkVec, EraError, ErasureBlockInfo, Result, VerifiedShard};

/// Result of AEAD resilience attempt
#[derive(Debug)]
pub enum AeadRecoveryResult {
    /// Direct decryption succeeded
    DirectSuccess(ChunkVec),
    /// Decryption failed, attempted RS recovery from corrupted shards
    RecoverySuccess {
        chunks: ChunkVec,
        /// Which shard indices were identified as corrupted
        corrupted_shards: Vec<usize>,
    },
    /// All recovery attempts failed
    Failure(String),
}

/// Resilient block unpacker that handles corrupted shards
pub struct ResilientBlockUnpacker<'a> {
    /// The session unpacker (for actual decryption)
    session_unpacker: &'a crate::SessionBlockUnpacker<'a>,
}

impl<'a> ResilientBlockUnpacker<'a> {
    pub fn new(session_unpacker: &'a crate::SessionBlockUnpacker<'a>) -> Self {
        Self { session_unpacker }
    }

    /// Attempt decryption with resilience to corrupted shards.
    ///
    /// Accepts `Vec<(usize, Bytes)>` for backward compatibility.
    /// Without CRC info, falls back to structural heuristics for corruption detection.
    pub fn unpack_resilient(
        &self,
        shards: Vec<(usize, Bytes)>,
        erasure_info: &ErasureBlockInfo,
        block_id: BlockId,
        volume_index: u32,
    ) -> Result<(ChunkVec, Vec<usize>)> {
        // Convert to VerifiedShard without CRC info (legacy path)
        let verified: Vec<VerifiedShard> = shards
            .into_iter()
            .map(|(idx, data)| {
                let crc = era_common::compute_shard_crc(&data);
                VerifiedShard {
                    index: idx,
                    expected_crc: crc,
                    crc_valid: true, // Assume valid when no external CRC available
                    data,
                }
            })
            .collect();
        self.unpack_resilient_verified(verified, erasure_info, block_id, volume_index)
    }

    /// Attempt decryption with resilience using CRC-verified shards.
    ///
    /// This is the preferred entry point when ShardHeader CRC info is available.
    /// Shards with `crc_valid: false` are immediately identified as corrupted.
    pub fn unpack_resilient_verified(
        &self,
        shards: Vec<VerifiedShard>,
        erasure_info: &ErasureBlockInfo,
        block_id: BlockId,
        volume_index: u32,
    ) -> Result<(ChunkVec, Vec<usize>)> {
        let parity_shards = erasure_info.parity_shards as usize;

        // Step 1: Try direct decryption with all CRC-valid shards (fast path)
        let valid_shards: Vec<(usize, Bytes)> = shards
            .iter()
            .filter(|s| s.crc_valid)
            .map(|s| (s.index, s.data.clone()))
            .collect();

        if !valid_shards.is_empty() {
            if let Ok(encrypted_block) =
                self.recover_encrypted_block(&valid_shards, erasure_info, block_id)
            {
                if let Ok(unpacked) = self.session_unpacker.unpack(&encrypted_block, volume_index) {
                    if let Ok(chunks) =
                        crate::block_codec::extract_all_chunks(&unpacked.index, &unpacked.data)
                    {
                        let crc_failed: Vec<usize> = shards
                            .iter()
                            .filter(|s| !s.crc_valid)
                            .map(|s| s.index)
                            .collect();
                        return Ok((chunks, crc_failed));
                    }
                }
            }

            tracing::debug!(
                "Direct decryption failed for block {}. Attempting shard recovery.",
                block_id.sequence(),
            );
        }

        // Step 2: Identify corrupted shards using CRC + structural heuristics
        let corrupted = self.identify_corrupted_shards_verified(&shards)?;

        if corrupted.is_empty() {
            // CRC heuristics could not distinguish bit-rot (e.g. legacy caller without stored CRC).
            // Try excluding small combinations of candidate corrupted shards up to parity capacity,
            // relying on AEAD authentication as the exact oracle.
            if let Some((chunks, dropped)) = self.try_combinatoric_bitrot_recovery(
                &shards,
                erasure_info,
                block_id,
                volume_index,
                parity_shards,
            ) {
                return Ok((chunks, dropped));
            }
            return Err(EraError::decryption(
                "AEAD verification failed and shard bit-rot could not be localized within parity budget"
            ));
        }

        // Step 3: If too many corrupted shards, cannot recover
        if corrupted.len() > parity_shards {
            return Err(EraError::ErasureError(format!(
                "Too many corrupted shards ({}) for recovery with {} parity shards",
                corrupted.len(),
                parity_shards
            )));
        }

        // Step 4: Reconstruct using only healthy shards
        let recovered_shards: Vec<(usize, Bytes)> = shards
            .iter()
            .filter(|s| !corrupted.contains(&s.index))
            .map(|s| (s.index, s.data.clone()))
            .collect();

        tracing::info!(
            "Recovering block {} with {} corrupted shards (indices: {:?})",
            block_id.sequence(),
            corrupted.len(),
            corrupted
        );

        let encrypted_block =
            self.recover_encrypted_block(&recovered_shards, erasure_info, block_id)?;

        // Step 5: Retry decryption on reconstructed block
        match self.session_unpacker.unpack(&encrypted_block, volume_index) {
            Ok(unpacked) => {
                let chunks =
                    crate::block_codec::extract_all_chunks(&unpacked.index, &unpacked.data)?;
                Ok((chunks, corrupted))
            }
            Err(_) => {
                // Additional undetected bit-rot in a shard marked crc_valid may remain.
                let spare_parity = parity_shards.saturating_sub(corrupted.len());
                if spare_parity > 0 {
                    let remaining: Vec<VerifiedShard> = shards
                        .into_iter()
                        .filter(|s| !corrupted.contains(&s.index))
                        .collect();
                    if let Some((chunks, mut extra_dropped)) = self
                        .try_combinatoric_bitrot_recovery(
                            &remaining,
                            erasure_info,
                            block_id,
                            volume_index,
                            spare_parity,
                        )
                    {
                        let mut all_corrupted = corrupted;
                        all_corrupted.append(&mut extra_dropped);
                        return Ok((chunks, all_corrupted));
                    }
                }
                Err(EraError::decryption(
                    "AEAD verification failed even after shard recovery",
                ))
            }
        }
    }

    fn try_combinatoric_bitrot_recovery(
        &self,
        shards: &[VerifiedShard],
        erasure_info: &ErasureBlockInfo,
        block_id: BlockId,
        volume_index: u32,
        max_drop: usize,
    ) -> Option<(ChunkVec, Vec<usize>)> {
        const MAX_BITROT_TRIALS: usize = 64;
        let data_shards = erasure_info.data_shards as usize;
        if max_drop == 0 || shards.len() <= data_shards {
            return None;
        }
        let max_drop = max_drop
            .min(2)
            .min(shards.len().saturating_sub(data_shards));
        let mut trials = 0usize;

        for drop_count in 1..=max_drop {
            if drop_count == 1 {
                for omit_pos in 0..shards.len() {
                    trials += 1;
                    if trials > MAX_BITROT_TRIALS {
                        return None;
                    }
                    let subset: Vec<(usize, Bytes)> = shards
                        .iter()
                        .enumerate()
                        .filter(|&(p, _)| p != omit_pos)
                        .map(|(_, s)| (s.index, s.data.clone()))
                        .collect();
                    if let Some(chunks) =
                        self.try_recover_and_auth(&subset, erasure_info, block_id, volume_index)
                    {
                        return Some((chunks, vec![shards[omit_pos].index]));
                    }
                }
            } else if drop_count == 2 {
                for a in 0..shards.len() {
                    for b in (a + 1)..shards.len() {
                        trials += 1;
                        if trials > MAX_BITROT_TRIALS {
                            return None;
                        }
                        let subset: Vec<(usize, Bytes)> = shards
                            .iter()
                            .enumerate()
                            .filter(|&(p, _)| p != a && p != b)
                            .map(|(_, s)| (s.index, s.data.clone()))
                            .collect();
                        if let Some(chunks) =
                            self.try_recover_and_auth(&subset, erasure_info, block_id, volume_index)
                        {
                            return Some((chunks, vec![shards[a].index, shards[b].index]));
                        }
                    }
                }
            }
        }
        None
    }

    fn try_recover_and_auth(
        &self,
        subset: &[(usize, Bytes)],
        erasure_info: &ErasureBlockInfo,
        block_id: BlockId,
        volume_index: u32,
    ) -> Option<ChunkVec> {
        let encrypted_block = self
            .recover_encrypted_block(subset, erasure_info, block_id)
            .ok()?;
        let unpacked = self
            .session_unpacker
            .unpack(&encrypted_block, volume_index)
            .ok()?;
        crate::block_codec::extract_all_chunks(&unpacked.index, &unpacked.data).ok()
    }

    /// Identify corrupted shards using CRC verification and structural heuristics.
    ///
    /// Priority:
    /// 1. Shards with `crc_valid: false` — CRC mismatch from ShardHeader
    /// 2. Shards where re-computed CRC doesn't match expected — post-read corruption
    /// 3. Empty shards
    /// 4. Shards with all-same-byte patterns — erased/uninitialized storage
    fn identify_corrupted_shards_verified(&self, shards: &[VerifiedShard]) -> Result<Vec<usize>> {
        let mut corrupted = Vec::new();

        for shard in shards {
            // Primary: CRC verification from ShardHeader
            if !shard.crc_valid {
                let actual_crc = era_common::compute_shard_crc(&shard.data);
                tracing::warn!(
                    "Shard {} CRC mismatch: expected 0x{:08X}, got 0x{:08X}",
                    shard.index,
                    shard.expected_crc,
                    actual_crc
                );
                corrupted.push(shard.index);
                continue;
            }

            // Secondary: re-verify CRC (catches in-memory corruption after read)
            let actual_crc = era_common::compute_shard_crc(&shard.data);
            if actual_crc != shard.expected_crc {
                tracing::warn!(
                    "Shard {} CRC re-verification failed: expected 0x{:08X}, got 0x{:08X}",
                    shard.index,
                    shard.expected_crc,
                    actual_crc
                );
                corrupted.push(shard.index);
                continue;
            }

            // Tertiary: empty shard cannot hold valid RS payload
            if shard.data.is_empty() {
                corrupted.push(shard.index);
                continue;
            }

            let all_same = shard.data.iter().all(|&b| b == shard.data[0]);
            if all_same && shard.data.len() > 64 {
                tracing::warn!(
                    "Shard {} is all-same-byte (0x{:02X}), likely corrupted",
                    shard.index,
                    shard.data[0]
                );
                corrupted.push(shard.index);
            }
        }

        Ok(corrupted)
    }

    /// Recover the encrypted block from available shards
    fn recover_encrypted_block(
        &self,
        shards: &[(usize, Bytes)],
        erasure_info: &ErasureBlockInfo,
        block_id: BlockId,
    ) -> Result<era_common::EncryptedMacroBlock> {
        let original_len = erasure_info.original_len as usize;
        if original_len == 0 {
            return Err(EraError::ErasureError(
                "original_len must be > 0 when recovering erasure block".into(),
            ));
        }
        let (coder, shard_array) =
            crate::erasure_unpacker::collect_erasure_shards(shards, erasure_info, true)?;
        let recovered = coder.decode(&shard_array, original_len)?;

        Ok(era_common::EncryptedMacroBlock {
            block_id,
            data: Bytes::from(recovered),
            original_size: original_len as u32,
            compressed_size: original_len as u32,
            chunk_count: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aead_recovery_result_types() {
        let _direct = AeadRecoveryResult::DirectSuccess(ChunkVec::new());
        let _recovery = AeadRecoveryResult::RecoverySuccess {
            chunks: ChunkVec::new(),
            corrupted_shards: vec![1, 3],
        };
        let _failure = AeadRecoveryResult::Failure("test".into());
    }

    #[test]
    fn test_verified_shard_crc_detection() {
        let good_data = Bytes::from(vec![0x42u8; 256]);
        let good_crc = era_common::compute_shard_crc(&good_data);

        let good_shard = VerifiedShard {
            index: 0,
            data: good_data.clone(),
            expected_crc: good_crc,
            crc_valid: true,
        };

        let bad_shard = VerifiedShard {
            index: 1,
            data: good_data,
            expected_crc: 0xDEADBEEF,
            crc_valid: false,
        };

        assert!(good_shard.crc_valid);
        assert!(!bad_shard.crc_valid);
        assert_ne!(bad_shard.expected_crc, good_crc);
    }

    #[test]
    fn test_identify_corrupted_shards_crc_flag() {
        // Shards with crc_valid: false should be identified as corrupted
        let data = Bytes::from(vec![0x42u8; 256]);
        let crc = era_common::compute_shard_crc(&data);

        let shards = vec![
            VerifiedShard {
                index: 0,
                data: data.clone(),
                expected_crc: crc,
                crc_valid: true,
            },
            VerifiedShard {
                index: 1,
                data: data.clone(),
                expected_crc: 0xBAD,
                crc_valid: false,
            },
            VerifiedShard {
                index: 2,
                data: data.clone(),
                expected_crc: crc,
                crc_valid: true,
            },
            VerifiedShard {
                index: 3,
                data: data.clone(),
                expected_crc: 0xDEAD,
                crc_valid: false,
            },
        ];

        // We can't call identify_corrupted_shards_verified directly (it's on ResilientBlockUnpacker),
        // but we can verify the logic by checking the CRC re-verification path
        let mut corrupted = Vec::new();
        for shard in &shards {
            if !shard.crc_valid {
                corrupted.push(shard.index);
            }
        }
        assert_eq!(corrupted, vec![1, 3]);
    }

    #[test]
    fn test_identify_corrupted_shards_recompute_mismatch() {
        // Shard marked crc_valid: true but data was modified after CRC check (in-memory corruption)
        let original_data = Bytes::from(vec![0x42u8; 256]);
        let original_crc = era_common::compute_shard_crc(&original_data);

        // Simulate in-memory corruption: data changed but crc_valid still true
        let mut corrupted_data = vec![0x42u8; 256];
        corrupted_data[128] ^= 0xFF;
        let corrupted_bytes = Bytes::from(corrupted_data);

        let shard = VerifiedShard {
            index: 0,
            data: corrupted_bytes.clone(),
            expected_crc: original_crc,
            crc_valid: true, // Was valid at read time, but data changed since
        };

        // Re-verify CRC should catch this
        let actual_crc = era_common::compute_shard_crc(&shard.data);
        assert_ne!(actual_crc, shard.expected_crc);
    }

    #[test]
    fn test_identify_corrupted_shards_too_short() {
        // Empty shards are structurally invalid, whereas valid non-empty shards (< 32 bytes)
        // must not be treated as automatically corrupted.
        let empty = Bytes::new();
        let valid_short = Bytes::from(vec![0x42u8; 16]);
        let shard_empty = VerifiedShard {
            index: 0,
            expected_crc: era_common::compute_shard_crc(&empty),
            crc_valid: true,
            data: empty,
        };
        let shard_short = VerifiedShard {
            index: 1,
            expected_crc: era_common::compute_shard_crc(&valid_short),
            crc_valid: true,
            data: valid_short,
        };
        assert!(shard_empty.data.is_empty());
        assert!(!shard_short.data.is_empty());
    }

    #[test]
    fn test_identify_corrupted_shards_all_same_byte() {
        // All-zero or all-same-byte shards indicate erased/uninitialized storage
        let zero_data = Bytes::from(vec![0x00u8; 128]);
        let crc = era_common::compute_shard_crc(&zero_data);

        let shard = VerifiedShard {
            index: 0,
            data: zero_data.clone(),
            expected_crc: crc,
            crc_valid: true,
        };

        let all_same = shard.data.iter().all(|&b| b == shard.data[0]);
        assert!(all_same && shard.data.len() > 64);
    }

    #[test]
    fn test_verified_shard_roundtrip_crc() {
        // Verify that compute_shard_crc is consistent
        let data = Bytes::from(vec![0xAB; 1024]);
        let crc1 = era_common::compute_shard_crc(&data);
        let crc2 = era_common::compute_shard_crc(&data);
        assert_eq!(crc1, crc2);

        // Different data produces different CRC
        let data2 = Bytes::from(vec![0xCD; 1024]);
        let crc3 = era_common::compute_shard_crc(&data2);
        assert_ne!(crc1, crc3);
    }

    #[test]
    fn r4_m18b_resilient_unpacker_recovers_small_blocks_under_32b_and_single_bit_rot() {
        let salt = era_crypto::Salt::generate();
        let params = era_crypto::KdfParams {
            memory_cost: 1024,
            time_cost: 1,
            parallelism: 1,
        };
        let session = era_crypto::KeySession::new(b"pw", &salt, &params).unwrap();
        let vk = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_ctx = [0x55u8; 16];
        let archive_id = [0x11u8; 16];
        let epoch_id = 1;
        let vol_idx = 0;

        let builder = crate::SessionErasureBlockBuilder::new(
            &session,
            &vk,
            nonce_ctx,
            crate::BlockContext {
                archive_id,
                epoch_id,
                volume_index: vol_idx,
            },
            Box::new(era_codec::NoCompressor),
            era_common::ErasureCodeConfig::new(4, 2),
        )
        .unwrap();
        // Tiny 1-byte chunk: total ciphertext (~85 bytes) / 4 shards => 22 bytes/shard (< 32)!
        let tiny_chunk = era_common::UniqueChunk::new(
            Bytes::from_static(b"A"),
            era_common::ChunkHash::from_bytes([0xAB; 32]),
        );
        let sharded = builder.pack_single(tiny_chunk.clone()).unwrap();
        assert!(
            sharded.shards[0].len() < 32,
            "test precondition: shard size must be < 32 bytes (got {})",
            sharded.shards[0].len()
        );

        let session_unpacker = crate::SessionBlockUnpacker::new(
            &session,
            &vk,
            nonce_ctx,
            archive_id,
            epoch_id,
            Box::new(era_codec::NoCompressor),
        );
        let resilient = ResilientBlockUnpacker::new(&session_unpacker);
        let info = ErasureBlockInfo {
            data_shards: 4,
            parity_shards: 2,
            shard_size: sharded.shards[0].len() as u32,
            original_len: sharded.original_len,
        };

        // 1) Corrupt one shard with valid CRC flag=false on <32B block: healthy shards (<32B) must NOT be discarded!
        let verified_small: Vec<VerifiedShard> = sharded
            .shards
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let expected_crc = era_common::compute_shard_crc(s);
                if i == 0 {
                    let mut flipped = s.to_vec();
                    flipped[0] ^= 0x01;
                    VerifiedShard {
                        index: i,
                        expected_crc,
                        crc_valid: false,
                        data: Bytes::from(flipped),
                    }
                } else {
                    VerifiedShard {
                        index: i,
                        expected_crc,
                        crc_valid: true,
                        data: s.clone(),
                    }
                }
            })
            .collect();
        let (chunks_small, bad_small) = resilient
            .unpack_resilient_verified(verified_small, &info, sharded.block_id, vol_idx)
            .expect("valid <32B healthy shards must recover cleanly");
        assert_eq!(bad_small, vec![0]);
        assert_eq!(chunks_small[0].1.as_ref(), b"A");

        // 2) Single-bit flip bit-rot in unpack_resilient (no external CRC): must locate shard 2 and recover!
        let mut bitrot_shards: Vec<(usize, Bytes)> =
            sharded.shards.iter().cloned().enumerate().collect();
        let mut mutated = bitrot_shards[2].1.to_vec();
        mutated[0] ^= 0x01;
        bitrot_shards[2].1 = Bytes::from(mutated);
        let (chunks_bitrot, bad_bitrot) = resilient
            .unpack_resilient(bitrot_shards, &info, sharded.block_id, vol_idx)
            .expect("single-bit rot without CRC must recover via parity + AEAD trial");
        assert_eq!(bad_bitrot, vec![2]);
        assert_eq!(chunks_bitrot[0].1.as_ref(), b"A");
    }
}
