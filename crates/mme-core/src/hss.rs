//! Thread-safe local Home Subscriber Server (HSS) backed by `DashMap<Imsi, SubscriberRecord>`.
//!
//! Handles live subscriber CRUD, EPS AKA authentication vector generation (Milenage & XOR),
//! automatic `OP -> OPc` derivation, 48-bit SQN progression (`+32`), and `AUTS` resynchronization.

use dashmap::DashMap;
use mme_common::{AuthAlgorithm, Imsi, SubscriberRecord};
use mme_crypto::{
    compute_opc, generate_eps_auth_vector, milenage_resync, random_rand, sqn_from_bytes,
    xor_resync, AuthVector, CryptoError, MAX_SQN,
};

use crate::error::CoreError;

/// Standard 3GPP TS 33.102 SQN increment step (`1 << 5 = 32`, advancing `SEQ` by 1 with 5-bit `IND`).
pub const SQN_STEP: u64 = 32;

/// Thread-safe in-memory Local HSS supporting live CRUD and EPS AKA vector generation.
#[derive(Debug, Default)]
pub struct LocalHss {
    subscribers: DashMap<Imsi, SubscriberRecord>,
}

impl LocalHss {
    /// Creates an empty [`LocalHss`].
    pub fn new() -> Self {
        Self {
            subscribers: DashMap::new(),
        }
    }

    /// Creates a [`LocalHss`] populated with validated subscriber records.
    pub fn from_records(records: Vec<SubscriberRecord>) -> Result<Self, CoreError> {
        let hss = Self::new();
        for rec in records {
            hss.upsert(rec)?;
        }
        Ok(hss)
    }

    /// Looks up a subscriber record by [`Imsi`].
    pub fn get(&self, imsi: &Imsi) -> Option<SubscriberRecord> {
        self.subscribers.get(imsi).map(|r| r.value().clone())
    }

    /// Validates and inserts (or replaces) a subscriber record, returning any previous record.
    pub fn upsert(
        &self,
        mut record: SubscriberRecord,
    ) -> Result<Option<SubscriberRecord>, CoreError> {
        record.validate().map_err(|e| CoreError::InvalidSubscriber {
            imsi: record.imsi.to_string(),
            reason: e.to_string(),
        })?;
        // Pre-compute OPc from OP if Milenage subscriber only supplied OP.
        if record.auth_algo == AuthAlgorithm::Milenage && record.opc.is_none() {
            if let Some(op) = record.op {
                record.opc = Some(compute_opc(&record.k, &op));
            }
        }
        Ok(self.subscribers.insert(record.imsi.clone(), record))
    }

    /// Removes a subscriber record by [`Imsi`], returning it if present.
    pub fn remove(&self, imsi: &Imsi) -> Option<SubscriberRecord> {
        self.subscribers.remove(imsi).map(|(_, rec)| rec)
    }

    /// Lists all subscriber records sorted by ascending [`Imsi`].
    pub fn list(&self) -> Vec<SubscriberRecord> {
        let mut records: Vec<SubscriberRecord> = self
            .subscribers
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        records.sort_by(|a, b| a.imsi.cmp(&b.imsi));
        records
    }

    /// Returns the number of registered subscribers.
    pub fn len(&self) -> usize {
        self.subscribers.len()
    }

    /// Returns `true` if no subscribers are registered.
    pub fn is_empty(&self) -> bool {
        self.subscribers.is_empty()
    }

    /// Generates an EPS AKA [`AuthVector`] for `imsi` and serving network `sn_id` (3-byte PLMN TBCD).
    ///
    /// - Automatically computes and caches `OPc = E_K(OP) XOR OP` if `opc` is `None` and `op` is set.
    /// - Advances the stored 48-bit `SQN` by [`SQN_STEP`] (`32`, modulo `2^48`) per 3GPP TS 33.102
    ///   before generating the vector so every fresh vector has a strictly increasing `SQN`.
    /// - Uses `custom_rand` when supplied (for deterministic test vectors) or generates a random
    ///   128-bit `RAND`.
    pub fn generate_auth_vector(
        &self,
        imsi: &Imsi,
        sn_id: [u8; 3],
        custom_rand: Option<[u8; 16]>,
    ) -> Result<AuthVector, CoreError> {
        let mut entry = self
            .subscribers
            .get_mut(imsi)
            .ok_or_else(|| CoreError::SubscriberNotFound {
                imsi: imsi.to_string(),
            })?;
        let rec = entry.value_mut();

        let opc = match rec.auth_algo {
            AuthAlgorithm::Milenage => {
                if let Some(opc) = rec.opc {
                    Some(opc)
                } else if let Some(op) = rec.op {
                    let derived = compute_opc(&rec.k, &op);
                    rec.opc = Some(derived);
                    Some(derived)
                } else {
                    return Err(CoreError::Crypto(CryptoError::MissingOpc));
                }
            }
            AuthAlgorithm::Xor => None,
        };

        let next_sqn = rec.sqn.wrapping_add(SQN_STEP) & MAX_SQN;
        let rand = custom_rand.unwrap_or_else(random_rand);

        let av = generate_eps_auth_vector(
            rec.auth_algo,
            &rec.k,
            opc.as_ref(),
            rand,
            next_sqn,
            rec.amf,
            sn_id,
        )?;
        rec.sqn = next_sqn;
        Ok(av)
    }

    /// Verifies a 14-byte `AUTS` resynchronization token from `Authentication Failure (Synch failure)`
    /// via `milenage_resync` or `xor_resync`.
    ///
    /// On valid `MAC-S`, updates the subscriber's stored `sqn` to the recovered `SQN_MS` and returns
    /// it. The subsequent call to [`Self::generate_auth_vector`] will increment `sqn` by `+32`,
    /// yielding a fresh `SQN > SQN_MS` accepted by the USIM.
    pub fn resync_sqn(
        &self,
        imsi: &Imsi,
        rand: &[u8; 16],
        auts: &[u8; 14],
    ) -> Result<u64, CoreError> {
        let mut entry = self
            .subscribers
            .get_mut(imsi)
            .ok_or_else(|| CoreError::SubscriberNotFound {
                imsi: imsi.to_string(),
            })?;
        let rec = entry.value_mut();

        let sqn_ms_bytes = match rec.auth_algo {
            AuthAlgorithm::Milenage => {
                let opc = if let Some(opc) = rec.opc {
                    opc
                } else if let Some(op) = rec.op {
                    let derived = compute_opc(&rec.k, &op);
                    rec.opc = Some(derived);
                    derived
                } else {
                    return Err(CoreError::Crypto(CryptoError::MissingOpc));
                };
                milenage_resync(&rec.k, &opc, rand, auts)?
            }
            AuthAlgorithm::Xor => xor_resync(&rec.k, rand, auts)?,
        };

        let sqn_ms = sqn_from_bytes(&sqn_ms_bytes);
        rec.sqn = sqn_ms;
        Ok(sqn_ms)
    }
}

#[cfg(test)]
mod tests {
    use mme_common::{PlmnId, Qci};
    use mme_crypto::{milenage_f1_star, milenage_f5_star, sqn_to_bytes};

    use super::*;

    fn sample_milenage_sub(imsi: &str) -> SubscriberRecord {
        SubscriberRecord {
            imsi: Imsi::new(imsi).expect("valid imsi"),
            auth_algo: AuthAlgorithm::Milenage,
            k: [
                0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2,
                0x38, 0xa6, 0xbc,
            ],
            opc: None,
            op: Some([
                0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7,
                0x2c, 0xb3, 0x18,
            ]),
            amf: [0x80, 0x00],
            sqn: 32,
            apn: "internet".to_string(),
            default_qci: Qci::DEFAULT_INTERNET,
            ue_ambr_dl: 5_000_000_000,
            ue_ambr_ul: 1_000_000_000,
            allow_endc: true,
        }
    }

    #[test]
    fn crud_auth_vector_and_sqn_resync_milenage() {
        let sub = sample_milenage_sub("001010000000001");
        let imsi = sub.imsi.clone();
        let hss = LocalHss::from_records(vec![sub.clone()]).expect("create hss");
        assert_eq!(hss.len(), 1);
        assert!(!hss.is_empty());

        // OPc should have been pre-derived from OP
        let stored = hss.get(&imsi).expect("sub exists");
        let expected_opc = compute_opc(&sub.k, &sub.op.expect("op"));
        assert_eq!(stored.opc, Some(expected_opc));

        let sn_id = PlmnId::parse("001", "01").expect("plmn").to_tbcd_bytes();
        let rand = [0x23u8; 16];
        let av1 = hss
            .generate_auth_vector(&imsi, sn_id, Some(rand))
            .expect("av1");
        assert_eq!(av1.rand, rand);
        assert_eq!(av1.xres.len(), 8);
        assert_eq!(hss.get(&imsi).expect("sub").sqn, 64);

        // Simulate USIM ahead at SQN_MS = 0x1000 sending AUTS
        let sqn_ms: u64 = 0x1000;
        let sqn_ms_bytes = sqn_to_bytes(sqn_ms).expect("sqn bytes");
        let ak_star = milenage_f5_star(&sub.k, &expected_opc, &rand);
        let mac_s = milenage_f1_star(&sub.k, &expected_opc, &rand, &sqn_ms_bytes, &[0x00, 0x00]);
        let mut auts = [0u8; 14];
        for i in 0..6 {
            auts[i] = sqn_ms_bytes[i] ^ ak_star[i];
        }
        auts[6..14].copy_from_slice(&mac_s);

        let recovered = hss.resync_sqn(&imsi, &rand, &auts).expect("resync ok");
        assert_eq!(recovered, sqn_ms);
        assert_eq!(hss.get(&imsi).expect("sub").sqn, sqn_ms);

        // Next auth vector advances SQN to sqn_ms + 32
        let _av2 = hss
            .generate_auth_vector(&imsi, sn_id, Some([0x44; 16]))
            .expect("av2");
        assert_eq!(hss.get(&imsi).expect("sub").sqn, sqn_ms + 32);

        // Tampered AUTS must fail MAC-S verification and leave SQN untouched
        let mut bad_auts = auts;
        bad_auts[13] ^= 0x01;
        assert!(matches!(
            hss.resync_sqn(&imsi, &rand, &bad_auts),
            Err(CoreError::Crypto(CryptoError::MacMismatch))
        ));
        assert_eq!(hss.get(&imsi).expect("sub").sqn, sqn_ms + 32);

        // Remove subscriber
        assert!(hss.remove(&imsi).is_some());
        assert!(hss.is_empty());
    }

    #[test]
    fn xor_subscriber_auth_and_resync() {
        let imsi = Imsi::new("001010000000002").expect("imsi");
        let k = [0x11u8; 16];
        let hss = LocalHss::new();
        hss.upsert(SubscriberRecord {
            imsi: imsi.clone(),
            auth_algo: AuthAlgorithm::Xor,
            k,
            opc: None,
            op: None,
            amf: [0x80, 0x00],
            sqn: 0,
            apn: "ims".to_string(),
            default_qci: Qci::IMS_SIGNALING,
            ue_ambr_dl: 100_000_000,
            ue_ambr_ul: 50_000_000,
            allow_endc: false,
        })
        .expect("upsert xor");

        let sn_id = PlmnId::parse("001", "01").expect("plmn").to_tbcd_bytes();
        let rand = [0x22u8; 16];
        let av = hss
            .generate_auth_vector(&imsi, sn_id, Some(rand))
            .expect("xor av");
        assert_eq!(av.xres.len(), 16);
        assert_eq!(hss.get(&imsi).expect("sub").sqn, 32);

        // Build valid XOR AUTS for SQN_MS = 0x200
        let sqn_ms: u64 = 0x200;
        let sqn_ms_bytes = sqn_to_bytes(sqn_ms).expect("sqn");
        let mut xdout = [0u8; 16];
        for i in 0..16 {
            xdout[i] = k[i] ^ rand[i];
        }
        let mut auts = [0u8; 14];
        for i in 0..6 {
            auts[i] = sqn_ms_bytes[i] ^ xdout[3 + i];
            auts[6 + i] = xdout[i] ^ sqn_ms_bytes[i];
        }
        auts[12] = xdout[6];
        auts[13] = xdout[7];

        assert_eq!(
            hss.resync_sqn(&imsi, &rand, &auts).expect("xor resync"),
            sqn_ms
        );
    }
}
