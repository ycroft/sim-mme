//! Local HSS subscriber record model, pure-Rust CSV loader/writer, and in-memory store.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CommonError;
use crate::types::{AuthAlgorithm, Imsi, Qci};

/// Expected CSV column header for `subscribers.csv`.
pub const SUBSCRIBER_CSV_HEADER: &str =
    "imsi,auth_algo,k,opc,op,amf,sqn,apn,default_qci,ue_ambr_dl,ue_ambr_ul,allow_endc";

const EXPECTED_COLUMNS: [&str; 12] = [
    "imsi",
    "auth_algo",
    "k",
    "opc",
    "op",
    "amf",
    "sqn",
    "apn",
    "default_qci",
    "ue_ambr_dl",
    "ue_ambr_ul",
    "allow_endc",
];

/// Local HSS subscription profile for a single USIM / IMSI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriberRecord {
    pub imsi: Imsi,
    pub auth_algo: AuthAlgorithm,
    pub k: [u8; 16],
    pub opc: Option<[u8; 16]>,
    pub op: Option<[u8; 16]>,
    pub amf: [u8; 2],
    pub sqn: u64,
    pub apn: String,
    pub default_qci: Qci,
    pub ue_ambr_dl: u64,
    pub ue_ambr_ul: u64,
    pub allow_endc: bool,
}

impl SubscriberRecord {
    /// Maximum 48-bit AKA sequence number (`2^48 - 1`, 3GPP TS 33.102).
    pub const MAX_SQN: u64 = 0x0000_FFFF_FFFF_FFFF;

    /// Validates semantic invariants on this subscriber record.
    pub fn validate(&self) -> Result<(), CommonError> {
        if self.auth_algo == AuthAlgorithm::Milenage && self.opc.is_none() && self.op.is_none() {
            return Err(CommonError::SubscriberCsv {
                line: 0,
                reason: format!(
                    "IMSI '{}' uses Milenage and must provide at least one of 'opc' or 'op'",
                    self.imsi
                ),
            });
        }
        if self.sqn > Self::MAX_SQN {
            return Err(CommonError::SubscriberCsv {
                line: 0,
                reason: format!(
                    "IMSI '{}' SQN {} exceeds 48-bit maximum ({:#x})",
                    self.imsi,
                    self.sqn,
                    Self::MAX_SQN
                ),
            });
        }
        if self.apn.trim().is_empty() {
            return Err(CommonError::SubscriberCsv {
                line: 0,
                reason: format!("IMSI '{}' APN cannot be empty", self.imsi),
            });
        }
        if self.ue_ambr_dl == 0 || self.ue_ambr_ul == 0 {
            return Err(CommonError::SubscriberCsv {
                line: 0,
                reason: format!(
                    "IMSI '{}' UE-AMBR DL/UL must both be greater than 0",
                    self.imsi
                ),
            });
        }
        Ok(())
    }

    /// Formats this subscriber record as a single CSV data line matching [`SUBSCRIBER_CSV_HEADER`].
    pub fn to_csv_row(&self) -> String {
        let k_hex = hex::encode(self.k);
        let opc_hex = self.opc.map(hex::encode).unwrap_or_default();
        let op_hex = self.op.map(hex::encode).unwrap_or_default();
        let amf_hex = hex::encode(self.amf);
        format!(
            "{},{},{},{},{},{},{},{},{},{},{},{}",
            self.imsi,
            self.auth_algo,
            k_hex,
            opc_hex,
            op_hex,
            amf_hex,
            self.sqn,
            self.apn,
            self.default_qci.value(),
            self.ue_ambr_dl,
            self.ue_ambr_ul,
            self.allow_endc
        )
    }
}

/// Loads and parses subscriber records from a CSV file on disk.
pub fn load_subscribers_csv(path: impl AsRef<Path>) -> Result<Vec<SubscriberRecord>, CommonError> {
    let path_ref = path.as_ref();
    let content = std::fs::read_to_string(path_ref).map_err(|source| CommonError::SubscriberIo {
        path: path_ref.display().to_string(),
        source,
    })?;
    parse_subscribers_csv(&content)
}

/// Parses subscriber records from a CSV string with strict header & field validation.
///
/// Empty lines and lines starting with `#` are ignored.
pub fn parse_subscribers_csv(content: &str) -> Result<Vec<SubscriberRecord>, CommonError> {
    let mut header_seen = false;
    let mut records = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if !header_seen {
            if cols.len() != EXPECTED_COLUMNS.len()
                || !cols
                    .iter()
                    .zip(EXPECTED_COLUMNS.iter())
                    .all(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
            {
                return Err(CommonError::SubscriberCsv {
                    line: line_no,
                    reason: format!(
                        "invalid CSV header; expected '{}', got '{}'",
                        SUBSCRIBER_CSV_HEADER, line
                    ),
                });
            }
            header_seen = true;
            continue;
        }

        if cols.len() != EXPECTED_COLUMNS.len() {
            return Err(CommonError::SubscriberCsv {
                line: line_no,
                reason: format!(
                    "expected {} columns, found {}",
                    EXPECTED_COLUMNS.len(),
                    cols.len()
                ),
            });
        }

        let imsi = Imsi::new(cols[0]).map_err(|e| CommonError::SubscriberCsv {
            line: line_no,
            reason: e.to_string(),
        })?;
        let auth_algo = AuthAlgorithm::from_str(cols[1]).map_err(|e| CommonError::SubscriberCsv {
            line: line_no,
            reason: e.to_string(),
        })?;
        let k = decode_fixed_hex::<16>(cols[2], "k").map_err(|e| CommonError::SubscriberCsv {
            line: line_no,
            reason: e.to_string(),
        })?;
        let opc = decode_optional_hex::<16>(cols[3], "opc").map_err(|e| {
            CommonError::SubscriberCsv {
                line: line_no,
                reason: e.to_string(),
            }
        })?;
        let op = decode_optional_hex::<16>(cols[4], "op").map_err(|e| {
            CommonError::SubscriberCsv {
                line: line_no,
                reason: e.to_string(),
            }
        })?;
        let amf = decode_fixed_hex::<2>(cols[5], "amf").map_err(|e| CommonError::SubscriberCsv {
            line: line_no,
            reason: e.to_string(),
        })?;
        let sqn = parse_sqn(cols[6]).map_err(|reason| CommonError::SubscriberCsv {
            line: line_no,
            reason,
        })?;
        let apn = cols[7].to_string();
        let qci_raw: u8 = cols[8].parse().map_err(|_| CommonError::SubscriberCsv {
            line: line_no,
            reason: format!("invalid default_qci '{}'", cols[8]),
        })?;
        let default_qci = Qci::new(qci_raw).map_err(|e| CommonError::SubscriberCsv {
            line: line_no,
            reason: e.to_string(),
        })?;
        let ue_ambr_dl: u64 = cols[9].parse().map_err(|_| CommonError::SubscriberCsv {
            line: line_no,
            reason: format!("invalid ue_ambr_dl '{}'", cols[9]),
        })?;
        let ue_ambr_ul: u64 = cols[10].parse().map_err(|_| CommonError::SubscriberCsv {
            line: line_no,
            reason: format!("invalid ue_ambr_ul '{}'", cols[10]),
        })?;
        let allow_endc = parse_bool(cols[11]).map_err(|reason| CommonError::SubscriberCsv {
            line: line_no,
            reason,
        })?;

        let record = SubscriberRecord {
            imsi,
            auth_algo,
            k,
            opc,
            op,
            amf,
            sqn,
            apn,
            default_qci,
            ue_ambr_dl,
            ue_ambr_ul,
            allow_endc,
        };
        if let Err(err) = record.validate() {
            return Err(CommonError::SubscriberCsv {
                line: line_no,
                reason: err.to_string(),
            });
        }
        records.push(record);
    }

    if !header_seen {
        return Err(CommonError::SubscriberCsv {
            line: 1,
            reason: "subscriber CSV is empty or missing header".to_string(),
        });
    }

    Ok(records)
}

/// Writes subscriber records to a CSV file (creating parent directories if needed).
pub fn write_subscribers_csv(
    path: impl AsRef<Path>,
    records: &[SubscriberRecord],
) -> Result<(), CommonError> {
    let path_ref = path.as_ref();
    if let Some(parent) = path_ref.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| CommonError::SubscriberIo {
                path: path_ref.display().to_string(),
                source,
            })?;
        }
    }

    let mut out = String::with_capacity(SUBSCRIBER_CSV_HEADER.len() + records.len() * 140);
    out.push_str(SUBSCRIBER_CSV_HEADER);
    out.push('\n');
    for record in records {
        out.push_str(&record.to_csv_row());
        out.push('\n');
    }

    std::fs::write(path_ref, out).map_err(|source| CommonError::SubscriberIo {
        path: path_ref.display().to_string(),
        source,
    })
}

/// Decodes a fixed-size hex string (optionally prefixed with `0x` / `0X`).
pub fn decode_fixed_hex<const N: usize>(input: &str, field: &str) -> Result<[u8; N], CommonError> {
    let stripped = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    if stripped.len() != N * 2 {
        return Err(CommonError::InvalidHex {
            field: field.to_string(),
            reason: format!(
                "expected {} hex characters ({} bytes), got {}",
                N * 2,
                N,
                stripped.len()
            ),
        });
    }
    let mut buf = [0u8; N];
    hex::decode_to_slice(stripped, &mut buf).map_err(|e| CommonError::InvalidHex {
        field: field.to_string(),
        reason: e.to_string(),
    })?;
    Ok(buf)
}

fn decode_optional_hex<const N: usize>(
    input: &str,
    field: &str,
) -> Result<Option<[u8; N]>, CommonError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        decode_fixed_hex::<N>(trimmed, field).map(Some)
    }
}

fn parse_sqn(input: &str) -> Result<u64, String> {
    let trimmed = input.trim();
    let val = if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid hex SQN '{trimmed}'"))?
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid decimal SQN '{trimmed}'"))?
    };
    if val > SubscriberRecord::MAX_SQN {
        return Err(format!(
            "SQN {val} exceeds 48-bit maximum ({:#x})",
            SubscriberRecord::MAX_SQN
        ));
    }
    Ok(val)
}

fn parse_bool(input: &str) -> Result<bool, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!("invalid boolean '{other}' for allow_endc")),
    }
}

/// In-memory local HSS subscriber store indexed by [`Imsi`].
#[derive(Debug, Clone, Default)]
pub struct SubscriberStore {
    records: BTreeMap<Imsi, SubscriberRecord>,
}

impl SubscriberStore {
    /// Creates an empty `SubscriberStore`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates a `SubscriberStore` from a list of records, rejecting duplicate IMSIs.
    pub fn from_records(records: Vec<SubscriberRecord>) -> Result<Self, CommonError> {
        let mut map = BTreeMap::new();
        for record in records {
            record.validate()?;
            if map.contains_key(&record.imsi) {
                return Err(CommonError::DuplicateSubscriber {
                    imsi: record.imsi.to_string(),
                });
            }
            map.insert(record.imsi.clone(), record);
        }
        Ok(Self { records: map })
    }

    /// Loads a `SubscriberStore` directly from a CSV file on disk.
    pub fn from_csv(path: impl AsRef<Path>) -> Result<Self, CommonError> {
        let records = load_subscribers_csv(path)?;
        Self::from_records(records)
    }

    /// Looks up a subscriber by IMSI.
    pub fn get(&self, imsi: &Imsi) -> Option<&SubscriberRecord> {
        self.records.get(imsi)
    }

    /// Looks up a mutable subscriber record by IMSI (e.g., to update `SQN` after AUTS resync).
    pub fn get_mut(&mut self, imsi: &Imsi) -> Option<&mut SubscriberRecord> {
        self.records.get_mut(imsi)
    }

    /// Inserts or replaces a subscriber record.
    pub fn insert(&mut self, record: SubscriberRecord) -> Result<Option<SubscriberRecord>, CommonError> {
        record.validate()?;
        Ok(self.records.insert(record.imsi.clone(), record))
    }

    /// Removes a subscriber by IMSI.
    pub fn remove(&mut self, imsi: &Imsi) -> Option<SubscriberRecord> {
        self.records.remove(imsi)
    }

    /// Returns the number of subscribers in the store.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the store contains no subscribers.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Iterates over all subscriber records in ascending IMSI order.
    pub fn iter(&self) -> impl Iterator<Item = &SubscriberRecord> {
        self.records.values()
    }

    /// Advances a subscriber's 48-bit SQN by `step` (wrapping modulo `2^48`) and returns the new value.
    pub fn advance_sqn(&mut self, imsi: &Imsi, step: u64) -> Result<u64, CommonError> {
        let rec = self
            .records
            .get_mut(imsi)
            .ok_or_else(|| CommonError::SubscriberNotFound {
                imsi: imsi.to_string(),
            })?;
        rec.sqn = rec.sqn.wrapping_add(step) & SubscriberRecord::MAX_SQN;
        Ok(rec.sqn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CSV: &str = "\
# Comment line
imsi,auth_algo,k,opc,op,amf,sqn,apn,default_qci,ue_ambr_dl,ue_ambr_ul,allow_endc
001010000000001,milenage,465b5ce8b199b49faa5f0a2ee238a6bc,cd63cb71954a9f4e48a5994e37a02baf,,8000,32,internet,9,5000000000,1000000000,true
001010000000002,xor,00112233445566778899aabbccddeeff,,,8000,0x40,ims,5,100000000,50000000,false
";

    #[test]
    fn parse_and_store_subscribers() {
        let records = parse_subscribers_csv(SAMPLE_CSV).expect("valid CSV");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].auth_algo, AuthAlgorithm::Milenage);
        assert!(records[0].opc.is_some());
        assert!(records[0].op.is_none());
        assert_eq!(records[0].amf, [0x80, 0x00]);
        assert_eq!(records[0].sqn, 32);
        assert!(records[0].allow_endc);

        assert_eq!(records[1].auth_algo, AuthAlgorithm::Xor);
        assert_eq!(records[1].sqn, 0x40);
        assert!(!records[1].allow_endc);

        let mut store = SubscriberStore::from_records(records).expect("unique records");
        let imsi1 = Imsi::new("001010000000001").unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(&imsi1).unwrap().apn, "internet");
        assert_eq!(store.advance_sqn(&imsi1, 32).unwrap(), 64);
    }

    #[test]
    fn reject_duplicate_imsi_and_missing_opc_op() {
        let missing_op = "\
imsi,auth_algo,k,opc,op,amf,sqn,apn,default_qci,ue_ambr_dl,ue_ambr_ul,allow_endc
001010000000001,milenage,465b5ce8b199b49faa5f0a2ee238a6bc,,,8000,32,internet,9,1000000,1000000,true
";
        assert!(parse_subscribers_csv(missing_op).is_err());

        let dup = "\
imsi,auth_algo,k,opc,op,amf,sqn,apn,default_qci,ue_ambr_dl,ue_ambr_ul,allow_endc
001010000000001,xor,465b5ce8b199b49faa5f0a2ee238a6bc,,,8000,32,internet,9,1000000,1000000,true
001010000000001,xor,465b5ce8b199b49faa5f0a2ee238a6bc,,,8000,32,internet,9,1000000,1000000,true
";
        let records = parse_subscribers_csv(dup).unwrap();
        assert!(SubscriberStore::from_records(records).is_err());
    }

    #[test]
    fn csv_roundtrip_preserves_records() {
        let original = parse_subscribers_csv(SAMPLE_CSV).unwrap();
        let mut rendered = String::from(SUBSCRIBER_CSV_HEADER);
        rendered.push('\n');
        for rec in &original {
            rendered.push_str(&rec.to_csv_row());
            rendered.push('\n');
        }
        let reparsed = parse_subscribers_csv(&rendered).unwrap();
        assert_eq!(original, reparsed);
    }
}
