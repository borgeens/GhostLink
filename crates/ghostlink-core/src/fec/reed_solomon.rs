use thiserror::Error;

#[derive(Debug, Error)]
pub enum FecError {
    #[error("fec error: {0}")]
    FecError(String),
    #[error("too many missing shards: need at least {data_shards} recovered, got {missing}")]
    TooManyMissing { data_shards: usize, missing: usize },
    #[error("shard size mismatch")]
    ShardSizeMismatch,
}

/// XOR-based Forward Error Correction codec.
///
/// Uses XOR parity for simplicity and speed.
/// Can recover from 1 missing shard per parity group.
/// For multiple parity shards, uses layered XOR to improve recovery.
pub struct FecCodec {
    data_shards: usize,
    parity_shards: usize,
}

impl FecCodec {
    /// Create a new FEC codec.
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self, FecError> {
        if data_shards == 0 || parity_shards == 0 {
            return Err(FecError::FecError("shard counts must be > 0".into()));
        }
        Ok(Self {
            data_shards,
            parity_shards,
        })
    }

    /// Total shards per group
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Data shards count
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    /// Parity shards count
    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    /// Encode data shards into data + parity shards using layered XOR.
    ///
    /// Each parity shard covers a different subset of data shards,
    /// enabling recovery of up to `parity_shards` missing shards
    /// (when the missing shards fall in different parity groups).
    pub fn encode(&self, data: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, FecError> {
        if data.len() != self.data_shards {
            return Err(FecError::FecError(format!(
                "expected {} data shards, got {}",
                self.data_shards,
                data.len()
            )));
        }

        let shard_size = data.first().map_or(0, |s| s.len());
        if data.iter().any(|s| s.len() != shard_size) {
            return Err(FecError::ShardSizeMismatch);
        }

        let mut all_shards = data.to_vec();

        // Generate parity shards using layered XOR
        // Each parity shard covers a different subset
        for p in 0..self.parity_shards {
            let mut parity = vec![0u8; shard_size];
            for d in 0..self.data_shards {
                // Each parity covers data shards where (d % parity_shards == p)
                // This ensures each data shard contributes to exactly one parity
                if d % self.parity_shards == p {
                    for i in 0..shard_size {
                        parity[i] ^= data[d][i];
                    }
                }
            }
            all_shards.push(parity);
        }

        Ok(all_shards)
    }

    /// Encode a single buffer into shards.
    pub fn encode_buffer(&self, data: &[u8]) -> Result<Vec<Vec<u8>>, FecError> {
        let shard_size = (data.len() + self.data_shards - 1) / self.data_shards;
        let padded_size = shard_size * self.data_shards;

        let mut padded = data.to_vec();
        padded.resize(padded_size, 0);

        let data_shards: Vec<Vec<u8>> = padded
            .chunks(shard_size)
            .map(|c| c.to_vec())
            .collect();

        self.encode(&data_shards)
    }

    /// Try to reconstruct missing shards using XOR parity.
    ///
    /// Each parity shard can recover one missing data shard from its group.
    pub fn reconstruct(
        &self,
        shards: &mut [Option<Vec<u8>>],
    ) -> Result<(), FecError> {
        let missing = shards.iter().filter(|s| s.is_none()).count();
        if missing > self.parity_shards {
            return Err(FecError::TooManyMissing {
                data_shards: self.data_shards,
                missing,
            });
        }

        if missing == 0 {
            return Ok(());
        }

        let shard_size = shards
            .iter()
            .find_map(|s| s.as_ref().map(|v| v.len()))
            .unwrap_or(0);

        // Iterative recovery
        let mut recovered = true;
        while recovered {
            recovered = false;
            for p in 0..self.parity_shards {
                let parity_idx = self.data_shards + p;
                if parity_idx >= shards.len() || shards[parity_idx].is_none() {
                    continue;
                }

                // Count missing data shards in this parity group
                let missing_in_group: Vec<usize> = (0..self.data_shards)
                    .filter(|&d| d % self.parity_shards == p && shards[d].is_none())
                    .collect();

                if missing_in_group.len() == 1 {
                    // Can recover this one!
                    let missing_idx = missing_in_group[0];
                    let mut recovered_shard = vec![0u8; shard_size];

                    // Start with parity
                    if let Some(ref parity) = shards[parity_idx] {
                        recovered_shard.copy_from_slice(parity);
                    }

                    // XOR with all known data shards in this group
                    for d in 0..self.data_shards {
                        if d == missing_idx {
                            continue;
                        }
                        if d % self.parity_shards == p {
                            if let Some(ref data) = shards[d] {
                                for i in 0..shard_size {
                                    recovered_shard[i] ^= data[i];
                                }
                            }
                        }
                    }

                    shards[missing_idx] = Some(recovered_shard);
                    recovered = true;
                }
            }
        }

        let still_missing = shards[..self.data_shards].iter().filter(|s| s.is_none()).count();
        if still_missing > 0 {
            return Err(FecError::TooManyMissing {
                data_shards: self.data_shards,
                missing: still_missing,
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let codec = FecCodec::new(4, 2).unwrap();

        let data = vec![
            b"hello".to_vec(),
            b"world".to_vec(),
            b"ghost".to_vec(),
            b"link!".to_vec(),
        ];

        let all_shards = codec.encode(&data).unwrap();
        assert_eq!(all_shards.len(), 6);

        // Simulate losing 1 shard (index 0, in parity group 0)
        let mut shards: Vec<Option<Vec<u8>>> = all_shards
            .into_iter()
            .enumerate()
            .map(|(i, s)| if i == 0 { None } else { Some(s) })
            .collect();

        codec.reconstruct(&mut shards).unwrap();
        assert_eq!(shards[0].as_ref().unwrap(), &data[0]);
    }

    #[test]
    fn test_encode_buffer() {
        let codec = FecCodec::new(4, 2).unwrap();
        let data = b"Hello, GhostLink!";
        let shards = codec.encode_buffer(data).unwrap();
        assert_eq!(shards.len(), 6);
    }

    #[test]
    fn test_too_many_missing() {
        let codec = FecCodec::new(4, 2).unwrap();
        let data = vec![
            b"a".to_vec(),
            b"b".to_vec(),
            b"c".to_vec(),
            b"d".to_vec(),
        ];
        let all_shards = codec.encode(&data).unwrap();

        // Lose 3 shards (more than parity_shards = 2)
        let mut shards: Vec<Option<Vec<u8>>> = all_shards
            .into_iter()
            .enumerate()
            .map(|(i, s)| if i < 3 { None } else { Some(s) })
            .collect();

        assert!(codec.reconstruct(&mut shards).is_err());
    }

    #[test]
    fn test_two_missing_same_group() {
        // Two missing shards in the same parity group cannot be recovered
        let codec = FecCodec::new(4, 2).unwrap();
        let data = vec![
            b"a".to_vec(), // group 0
            b"b".to_vec(), // group 1
            b"c".to_vec(), // group 0
            b"d".to_vec(), // group 1
        ];
        let all_shards = codec.encode(&data).unwrap();

        // Lose data[0] and data[2] (both in parity group 0)
        let mut shards: Vec<Option<Vec<u8>>> = all_shards
            .into_iter()
            .enumerate()
            .map(|(i, s)| if i == 0 || i == 2 { None } else { Some(s) })
            .collect();

        assert!(codec.reconstruct(&mut shards).is_err());
    }

    #[test]
    fn test_two_missing_different_groups() {
        // Two missing shards in different parity groups CAN be recovered
        let codec = FecCodec::new(4, 2).unwrap();
        let data = vec![
            b"aaaa".to_vec(), // group 0
            b"bbbb".to_vec(), // group 1
            b"cccc".to_vec(), // group 0
            b"dddd".to_vec(), // group 1
        ];
        let all_shards = codec.encode(&data).unwrap();

        // Lose data[0] (group 0) and data[1] (group 1)
        let mut shards: Vec<Option<Vec<u8>>> = all_shards
            .into_iter()
            .enumerate()
            .map(|(i, s)| if i == 0 || i == 1 { None } else { Some(s) })
            .collect();

        codec.reconstruct(&mut shards).unwrap();
        assert_eq!(shards[0].as_ref().unwrap(), &data[0]);
        assert_eq!(shards[1].as_ref().unwrap(), &data[1]);
    }
}
