//! Virtual USIM + 3GPP TS 24.301 NAS Security State Machine (`SimUeConfig` & `SimUe`).
//!
//! Performs real 3GPP EPS AKA (`Milenage` TS 35.206 or Test USIM `XOR` TS 34.108),
//! constant-time `AUTN` MAC-A verification, real `AUTS` (`(SQN_MS XOR AK*) || MAC-S`)
//! generation on SQN out-of-sync, TS 33.401 KDF derivation (`K_ASME`, `K_NASenc`, `K_NASint`,
//! `K_eNB`), NAS Security Mode Command (`SecHdr = 3`) MAC-I verification, Security Mode Complete
//! (`SecHdr = 4`), encrypted Attach Accept/Complete (`SecHdr = 2`), Service Request Short MAC
//! (`SecHdr = 12`), and protected MO Detach Request.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};

use bytes::Bytes;
use mme_common::{
    AuthAlgorithm, Ebi, EnbUeS1apId, Guti, Imsi, MmeUeS1apId, SubscriberRecord, Teid,
};
use mme_crypto::{
    compute_opc, derive_kasme, derive_kenb, derive_knas_enc, derive_knas_int, milenage_f1_f5,
    milenage_f1_star, milenage_f5_star, sqn_from_bytes, sqn_to_bytes, xor_auth, MAX_SQN,
};
use mme_nas::{
    pco_ids, ActivateDedicatedEpsBearerContextAccept, ActivateDefaultEpsBearerContextAccept,
    AttachComplete, AttachRequest, DeactivateEpsBearerContextAccept, DetachRequestMo, DetachType,
    EmmCause, EmmMessage, EpsAttachType, EpsMobileIdentity, EsmInformationResponse, EsmMessage,
    IdentityResponse, IdentityType, NasPdu, NasSecurityState, PcoEntry, PdnAddress,
    PdnConnectivityRequest, PdnRequestType, PdnType, PlainNasMessage, ProtocolConfigurationOptions,
    SecurityHeaderType, SecurityModeComplete, UeAdditionalSecurityCapability, UeNetworkCapability,
};
use mme_s1ap::UeSecurityCapabilities;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::SimEnbError;

/// Default EEA capability bitmask advertising EEA0, 128-EEA1, 128-EEA2, and 128-EEA3 (`0xF0`).
pub const ALL_EEA_MASK: u8 = 0xF0;

/// Default EIA capability bitmask advertising EIA0, 128-EIA1, 128-EIA2, and 128-EIA3 (`0xF0`).
pub const ALL_EIA_MASK: u8 = 0xF0;

/// Default 5G NR security capability bitmask (`5G-EA0..3` + `5G-IA0..3`) for EN-DC capable UEs.
pub const DEFAULT_NR_SEC_CAP: [u8; 4] = [0xF0, 0x00, 0xF0, 0x00];

/// Default 16-digit IMEISV returned when the MME requests IMEISV in Security Mode Command.
pub const DEFAULT_IMEISV: &str = "3569380356438001";

/// Static USIM and capability configuration for a simulated UE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimUeConfig {
    /// Subscriber IMSI (6..=15 digits).
    pub imsi: Imsi,
    /// EPS AKA authentication algorithm (`Milenage` or `Xor`).
    pub auth_algo: AuthAlgorithm,
    /// 128-bit permanent subscriber key `K`.
    pub k: [u8; 16],
    /// 128-bit operator variant key `OPc` (required when `auth_algo == AuthAlgorithm::Milenage`).
    pub opc: Option<[u8; 16]>,
    /// 16-bit Authentication Management Field `AMF`.
    pub amf: [u8; 2],
    /// Initial 48-bit USIM sequence number `SQN_MS`.
    pub sqn: u64,
    /// Advertise 5G NSA EN-DC Dual Connectivity with NR (`DCNR`) capability.
    pub dcnr_capable: bool,
    /// Supported EPS encryption algorithm bitmask (`bit 7 = EEA0 .. bit 4 = EEA3`, e.g., `0xF0`).
    pub supported_eea: u8,
    /// Supported EPS integrity algorithm bitmask (`bit 7 = EIA0 .. bit 4 = EIA3`, e.g., `0xF0`).
    pub supported_eia: u8,
    /// Access Point Name requested in `PDN Connectivity Request` (e.g., `"internet"`).
    pub apn: String,
    /// Optional 5G NR security capability bitmasks (`[5G-EA0..7, 5G-EA8..15, 5G-IA0..7, 5G-IA8..15]`).
    /// Defaults to [`DEFAULT_NR_SEC_CAP`] when `dcnr_capable` is `true`.
    pub nr_security_cap: Option<[u8; 4]>,
    /// Optional 16-digit IMEISV reported when requested in `SecurityModeCommand` or `IdentityRequest`.
    pub imeisv: Option<String>,
}

impl SimUeConfig {
    /// Constructs a `SimUeConfig` directly from a local HSS [`SubscriberRecord`].
    ///
    /// If `rec.opc` is `None` and `rec.op` is `Some`, derives `OPc = E_K(OP) XOR OP` automatically.
    pub fn from_subscriber(rec: &SubscriberRecord) -> Self {
        let opc = rec.opc.or_else(|| rec.op.map(|op| compute_opc(&rec.k, &op)));
        Self {
            imsi: rec.imsi.clone(),
            auth_algo: rec.auth_algo,
            k: rec.k,
            opc,
            amf: rec.amf,
            sqn: rec.sqn,
            dcnr_capable: rec.allow_endc,
            supported_eea: ALL_EEA_MASK,
            supported_eia: ALL_EIA_MASK,
            apn: rec.apn.clone(),
            nr_security_cap: if rec.allow_endc {
                Some(DEFAULT_NR_SEC_CAP)
            } else {
                None
            },
            imeisv: Some(DEFAULT_IMEISV.to_string()),
        }
    }
}

/// Outcome of USIM EPS AKA verification in [`SimUe::handle_auth_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// `AUTN` MAC-A verified and `SQN_NW >= SQN_MS`: carries `AuthenticationResponse` (`RES`).
    Success(EmmMessage),
    /// `AUTN` MAC-A verified but `SQN_NW < SQN_MS`: carries `AuthenticationFailure` with `AUTS`.
    Resync(EmmMessage),
}

impl AuthOutcome {
    /// Encodes the contained plain EMM response (`AuthenticationResponse` or `AuthenticationFailure`)
    /// into NAS wire bytes.
    pub fn encode(&self) -> Result<Bytes, SimEnbError> {
        match self {
            Self::Success(msg) | Self::Resync(msg) => Ok(msg.encode()?),
        }
    }

    /// Returns a reference to the inner [`EmmMessage`].
    pub fn message(&self) -> &EmmMessage {
        match self {
            Self::Success(msg) | Self::Resync(msg) => msg,
        }
    }

    /// Returns `true` if authentication succeeded without requiring SQN resynchronization.
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }

    /// Returns `true` if SQN resynchronization (`AUTS`) was triggered.
    pub const fn is_resync(&self) -> bool {
        matches!(self, Self::Resync(_))
    }
}

/// Active secondary/dedicated EPS bearer state tracked on [`SimUe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimBearer {
    /// Dedicated EPS Bearer Identity (`5..=15`).
    pub ebi: Ebi,
    /// Linked Default EPS Bearer Identity (`5..=15`).
    pub linked_ebi: Ebi,
    /// QCI advertised in `EPS Quality of Service` (e.g., `1` for VoLTE, `5` for IMS).
    pub qci: Option<u8>,
    /// Local eNB downlink GTP-U TEID allocated for this dedicated bearer.
    pub local_dl_teid: Option<Teid>,
    /// MME/SGW S1-U uplink socket address for this dedicated bearer.
    pub mme_ul_addr: Option<SocketAddr>,
    /// MME/SGW S1-U uplink TEID for this dedicated bearer.
    pub mme_ul_teid: Option<Teid>,
}

/// Simulated UE combining a virtual USIM, EMM/ESM state, NAS security context, and S1-U tunnel state.
#[derive(Debug, Clone)]
pub struct SimUe {
    /// Static subscriber and capability configuration.
    pub config: SimUeConfig,
    /// Current 48-bit USIM sequence number `SQN_MS` (mutated on successful AKA).
    pub sqn: u64,
    /// eNB-allocated 24-bit `eNB-UE-S1AP-ID`.
    pub enb_ue_s1ap_id: EnbUeS1apId,
    /// MME-allocated 32-bit `MME-UE-S1AP-ID` (assigned during Initial Attach / Service Request).
    pub mme_ue_s1ap_id: Option<MmeUeS1apId>,
    /// Globally Unique Temporary Identifier assigned in `Attach Accept`.
    pub guti: Option<Guti>,
    /// UE IPv4 address assigned in `Activate Default EPS Bearer Context Request`.
    pub ue_ip: Option<Ipv4Addr>,
    /// Primary IPv4 DNS server extracted from PCO/ePCO.
    pub dns_primary: Option<Ipv4Addr>,
    /// Secondary IPv4 DNS server extracted from PCO/ePCO.
    pub dns_secondary: Option<Ipv4Addr>,
    /// IPv4 Link MTU extracted from PCO/ePCO.
    pub mtu: Option<u16>,
    /// `RestrictDCNR` flag received in `Attach Accept`'s `EPS Network Feature Support` IE.
    pub restrict_dcnr: Option<bool>,
    /// Active default EPS Bearer Identity (normally `Ebi(5)`).
    pub default_ebi: Ebi,
    /// Active secondary/dedicated EPS bearers keyed by EBI.
    pub dedicated_bearers: BTreeMap<Ebi, SimBearer>,
    /// Procedure Transaction Identity used in the latest ESM request.
    pub last_pti: u8,
    /// Current 3-bit NAS Key Set Identifier (`0..=7`, `7` = no key available).
    pub ksi: u8,
    /// 256-bit `K_ASME` derived during EPS AKA.
    pub kasme: Option<[u8; 32]>,
    /// 256-bit `K_eNB` derived from `K_ASME` and `UL_NAS_COUNT` (or updated NH after handover).
    pub kenb: Option<[u8; 32]>,
    /// Active EPS NAS security state (`K_NASenc`, `K_NASint`, algorithms, UL/DL NAS COUNTs).
    pub nas_sec: Option<NasSecurityState>,
    /// MME/SGW S1-U uplink socket address received in `InitialContextSetupRequest`.
    pub mme_ul_addr: Option<SocketAddr>,
    /// MME/SGW S1-U uplink TEID received in `InitialContextSetupRequest`.
    pub mme_ul_teid: Option<Teid>,
    /// Local MeNB downlink GTP-U TEID allocated for this UE's default bearer.
    pub local_dl_teid: Teid,
    /// `true` once EN-DC Option 3x split bearer switch to SgNB has been confirmed.
    pub is_endc_active: bool,
    /// SgNB S1-U downlink address when EN-DC is active.
    pub sgnb_dl_addr: Option<SocketAddr>,
    /// SgNB S1-U downlink TEID when EN-DC is active.
    pub sgnb_dl_teid: Option<Teid>,
}

impl SimUe {
    /// Creates a new `SimUe` with the given configuration, `eNB-UE-S1AP-ID`, and local MeNB DL TEID.
    pub fn new(config: SimUeConfig, enb_ue_s1ap_id: EnbUeS1apId, local_dl_teid: Teid) -> Self {
        let initial_sqn = config.sqn & MAX_SQN;
        Self {
            config,
            sqn: initial_sqn,
            enb_ue_s1ap_id,
            mme_ue_s1ap_id: None,
            guti: None,
            ue_ip: None,
            dns_primary: None,
            dns_secondary: None,
            mtu: None,
            restrict_dcnr: None,
            default_ebi: Ebi::DEFAULT,
            dedicated_bearers: BTreeMap::new(),
            last_pti: 1,
            ksi: 7,
            kasme: None,
            kenb: None,
            nas_sec: None,
            mme_ul_addr: None,
            mme_ul_teid: None,
            local_dl_teid,
            is_endc_active: false,
            sgnb_dl_addr: None,
            sgnb_dl_teid: None,
        }
    }

    /// Returns the subscriber IMSI.
    pub fn imsi(&self) -> &Imsi {
        &self.config.imsi
    }

    /// Maps the UE's NAS `supported_eea` / `supported_eia` bitmasks into S1AP `UESecurityCapabilities`
    /// per 3GPP TS 36.413 §9.2.1.40 (bit 15 = 128-EEA1/EIA1, bit 14 = 128-EEA2/EIA2, bit 13 = 128-EEA3/EIA3).
    pub fn ue_security_capabilities(&self) -> UeSecurityCapabilities {
        // NAS octet bit 7 = EEA0, bit 6 = EEA1, bit 5 = EEA2, bit 4 = EEA3.
        // S1AP 16-bit BIT STRING omits EEA0: bit 15 = EEA1, bit 14 = EEA2, bit 13 = EEA3.
        let enc = u16::from(self.config.supported_eea & 0x7F) << 9;
        let int = u16::from(self.config.supported_eia & 0x7F) << 9;
        UeSecurityCapabilities {
            encryption_algorithms: enc,
            integrity_algorithms: int,
        }
    }

    /// Builds a plain NAS `AttachRequest` carrying:
    /// - Subscriber IMSI
    /// - `UeNetworkCapability` with `supported_eea`, `supported_eia`, and `dcnr` flag
    /// - Optional `UeAdditionalSecurityCapability` (`5G-EA` / `5G-IA`, IEI `0x6f`) when EN-DC capable
    /// - Embedded `PDN Connectivity Request` (IPv4, Initial Request, configured APN, DNS+MTU PCO query)
    pub fn build_attach_request(&self) -> Result<Bytes, SimEnbError> {
        let mut pco = ProtocolConfigurationOptions::new();
        // Request IPv4 DNS Server Address and IPv4 Link MTU in PCO (TS 24.008 §10.5.6.3).
        pco.entries.push(PcoEntry {
            id: pco_ids::DNS_IPV4,
            data: Vec::new(),
        });
        pco.entries.push(PcoEntry {
            id: pco_ids::IPV4_LINK_MTU,
            data: Vec::new(),
        });

        let pdn_req = PdnConnectivityRequest {
            ebi: 0,
            pti: self.last_pti,
            request_type: PdnRequestType::InitialRequest,
            pdn_type: PdnType::Ipv4,
            esm_info_transfer_flag: None,
            apn: Some(self.config.apn.clone()),
            pco: Some(pco),
            device_properties: None,
            epco: None,
        };
        let esm_bytes = EsmMessage::PdnConnectivityRequest(pdn_req).encode()?;

        let mut ue_net_cap = UeNetworkCapability::from_algorithms(
            self.config.supported_eea,
            self.config.supported_eia,
        );
        if self.config.dcnr_capable {
            ue_net_cap.set_dcnr(true);
        }

        let add_sec_cap = if self.config.dcnr_capable {
            Some(UeAdditionalSecurityCapability::new(
                self.config.nr_security_cap.unwrap_or(DEFAULT_NR_SEC_CAP),
            ))
        } else {
            self.config
                .nr_security_cap
                .map(UeAdditionalSecurityCapability::new)
        };

        let attach_req = AttachRequest {
            attach_type: EpsAttachType::EpsAttach,
            ksi: 7, // No key available on initial attach
            mobile_identity: EpsMobileIdentity::Imsi(self.config.imsi.clone()),
            ue_network_capability: ue_net_cap,
            esm_message_container: esm_bytes.to_vec(),
            old_p_tmsi_signature: None,
            additional_guti: None,
            last_visited_registered_tai: None,
            drx_parameter: None,
            ms_network_capability: None,
            old_lai: None,
            tmsi_status: None,
            ms_classmark_2: None,
            ms_classmark_3: None,
            supported_codecs: None,
            additional_update_type: None,
            voice_domain_preference: None,
            device_properties: None,
            old_guti_type: None,
            ms_network_feature_support: None,
            ue_additional_security_capability: add_sec_cap,
        };

        Ok(EmmMessage::AttachRequest(attach_req).encode()?)
    }

    /// Processes an EPS AKA `Authentication Request` challenge `(rand, autn)` for serving network
    /// `sn_id` (3-byte PLMN TBCD):
    /// 1. Recovers `AK` and unmasks `SQN_NW = AUTN[0..6] XOR AK`.
    /// 2. Computes expected `MAC-A` (`Milenage` or `XOR`) and verifies it in constant time.
    /// 3. If `SQN_NW < self.sqn`, generates a spec-compliant 14-byte `AUTS = (SQN_MS XOR AK*) || MAC-S`
    ///    and returns [`AuthOutcome::Resync`] containing `EmmMessage::AuthenticationFailure`.
    /// 4. Otherwise derives `K_ASME`, updates `self.sqn = SQN_NW`, and returns [`AuthOutcome::Success`]
    ///    containing `EmmMessage::AuthenticationResponse`.
    pub fn handle_auth_request(
        &mut self,
        rand: [u8; 16],
        autn: [u8; 16],
        sn_id: [u8; 3],
    ) -> Result<AuthOutcome, SimEnbError> {
        let mut sqn_xor_ak = [0u8; 6];
        sqn_xor_ak.copy_from_slice(&autn[0..6]);
        let amf = [autn[6], autn[7]];
        let mut rx_mac_a = [0u8; 8];
        rx_mac_a.copy_from_slice(&autn[8..16]);

        match self.config.auth_algo {
            AuthAlgorithm::Milenage => {
                let opc = self.config.opc.ok_or(SimEnbError::MissingOpc)?;
                // f2..f5 (AK, RES, CK, IK) depend only on (K, OPc, RAND), so evaluate once to get AK.
                let probe = milenage_f1_f5(&self.config.k, &opc, &rand, &[0u8; 6], &amf);
                let mut sqn_nw_bytes = [0u8; 6];
                for i in 0..6 {
                    sqn_nw_bytes[i] = sqn_xor_ak[i] ^ probe.ak[i];
                }

                // Re-evaluate f1 (MAC-A) with the recovered SQN_NW and received AMF.
                let full = milenage_f1_f5(&self.config.k, &opc, &rand, &sqn_nw_bytes, &amf);
                if !ct_eq(&full.mac_a, &rx_mac_a) {
                    return Err(SimEnbError::AuthMacFailure);
                }

                let sqn_nw = sqn_from_bytes(&sqn_nw_bytes);
                if sqn_nw < self.sqn {
                    let sqn_ms_bytes = sqn_to_bytes(self.sqn)?;
                    let ak_star = milenage_f5_star(&self.config.k, &opc, &rand);
                    let mac_s =
                        milenage_f1_star(&self.config.k, &opc, &rand, &sqn_ms_bytes, &[0x00, 0x00]);
                    let mut auts = [0u8; 14];
                    for i in 0..6 {
                        auts[i] = sqn_ms_bytes[i] ^ ak_star[i];
                    }
                    auts[6..14].copy_from_slice(&mac_s);

                    return Ok(AuthOutcome::Resync(EmmMessage::AuthenticationFailure {
                        cause: EmmCause::SYNCH_FAILURE,
                        auts: Some(auts),
                    }));
                }

                let kasme = derive_kasme(&full.ck, &full.ik, &sn_id, &sqn_xor_ak);
                self.kasme = Some(kasme);
                self.sqn = sqn_nw;

                Ok(AuthOutcome::Success(EmmMessage::AuthenticationResponse {
                    res: full.res.to_vec(),
                }))
            }
            AuthAlgorithm::Xor => {
                // In TS 34.108 §8.1.2, XDOUT = K XOR RAND and AK = XDOUT[3..9].
                let probe = xor_auth(&self.config.k, &rand, &[0u8; 6], &amf);
                let mut sqn_nw_bytes = [0u8; 6];
                for i in 0..6 {
                    sqn_nw_bytes[i] = sqn_xor_ak[i] ^ probe.ak[i];
                }

                let full = xor_auth(&self.config.k, &rand, &sqn_nw_bytes, &amf);
                if !ct_eq(&full.mac_a, &rx_mac_a) {
                    return Err(SimEnbError::AuthMacFailure);
                }

                let sqn_nw = sqn_from_bytes(&sqn_nw_bytes);
                if sqn_nw < self.sqn {
                    let sqn_ms_bytes = sqn_to_bytes(self.sqn)?;
                    // TS 34.108 §8.1.2 XOR resync: dummy AMF = 0x0000, AK* = XDOUT[3..9].
                    let resync_out = xor_auth(&self.config.k, &rand, &sqn_ms_bytes, &[0x00, 0x00]);
                    let mut auts = [0u8; 14];
                    for i in 0..6 {
                        auts[i] = sqn_ms_bytes[i] ^ resync_out.ak[i];
                    }
                    auts[6..14].copy_from_slice(&resync_out.mac_a);

                    return Ok(AuthOutcome::Resync(EmmMessage::AuthenticationFailure {
                        cause: EmmCause::SYNCH_FAILURE,
                        auts: Some(auts),
                    }));
                }

                let kasme = derive_kasme(&full.ck, &full.ik, &sn_id, &sqn_xor_ak);
                self.kasme = Some(kasme);
                self.sqn = sqn_nw;

                Ok(AuthOutcome::Success(EmmMessage::AuthenticationResponse {
                    res: full.res.to_vec(),
                }))
            }
        }
    }

    /// Processes a Downlink `Security Mode Command` (`SecHdr = 3`):
    /// - Decodes the plaintext inner `SecurityModeCommand` to read selected EEA/EIA algorithms & KSI.
    /// - Derives `K_NASenc` and `K_NASint` from `self.kasme` via TS 33.401 Annex A.7.
    /// - Verifies the `SecHdr = 3` 32-bit `MAC-I` over `wire_nas` using `mme-crypto`.
    /// - Initializes `self.nas_sec`, derives initial `K_eNB` (`UL_NAS_COUNT = 0`), and returns
    ///   an encrypted + integrity-protected `SecurityModeComplete` (`SecHdr = 4`).
    pub fn handle_security_mode_command(&mut self, wire_nas: &[u8]) -> Result<Bytes, SimEnbError> {
        let kasme = self.kasme.ok_or(SimEnbError::SecurityContextNotReady)?;

        let outer = NasPdu::decode(wire_nas)?;
        let env = match outer {
            NasPdu::Protected(env)
                if env.security_header == SecurityHeaderType::IntegrityProtectedNewSecCtx =>
            {
                env
            }
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "Protected SecurityModeCommand (SecHdr=3)".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        let smc = match env.decode_plain_inner()? {
            PlainNasMessage::Emm(EmmMessage::SecurityModeCommand(smc)) => smc,
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EmmMessage::SecurityModeCommand".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        // Warn (without rejecting) if replayed capabilities differ from UE's configured EEA/EIA mask.
        if smc.replayed_ue_security_capabilities.raw.len() >= 2 {
            let replayed_eea = smc.replayed_ue_security_capabilities.raw[0];
            let replayed_eia = smc.replayed_ue_security_capabilities.raw[1];
            if replayed_eea != self.config.supported_eea || replayed_eia != self.config.supported_eia
            {
                warn!(
                    imsi = %self.config.imsi,
                    expected_eea = format_args!("{:#04x}", self.config.supported_eea),
                    replayed_eea = format_args!("{:#04x}", replayed_eea),
                    expected_eia = format_args!("{:#04x}", self.config.supported_eia),
                    replayed_eia = format_args!("{:#04x}", replayed_eia),
                    "replayed UE security capabilities differ from configured UE capabilities"
                );
            }
        }

        let ciphering = smc.selected_algorithms.ciphering;
        let integrity = smc.selected_algorithms.integrity;
        let ksi = smc.ksi & 0x07;

        let knas_enc = derive_knas_enc(&kasme, ciphering);
        let knas_int = derive_knas_int(&kasme, integrity);
        let mut sec = NasSecurityState::new(knas_enc, knas_int, ciphering, integrity, ksi);

        // Cryptographically verify the SecHdr=3 Downlink MAC-I and advance dl_count.
        sec.unprotect_dl(wire_nas)?;

        // Derive initial K_eNB using UL_NAS_COUNT = 0 (before SecurityModeComplete increments ul_count).
        let kenb = derive_kenb(&kasme, sec.ul_count);

        let imeisv = if smc.imeisv_request == Some(1) {
            let digits = self
                .config
                .imeisv
                .clone()
                .unwrap_or_else(|| DEFAULT_IMEISV.to_string());
            Some(EpsMobileIdentity::Imeisv(digits))
        } else {
            None
        };

        let complete_plain = EmmMessage::SecurityModeComplete(SecurityModeComplete {
            imeisv,
            replayed_nas_message_container: None,
        })
        .encode()?;

        let protected = sec.protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx,
            &complete_plain,
        )?;

        self.ksi = ksi;
        self.kenb = Some(kenb);
        self.nas_sec = Some(sec);

        Ok(protected)
    }

    /// Processes a Downlink `Attach Accept` (`SecHdr = 2`):
    /// - Verifies MAC-I and decrypts using `self.nas_sec`.
    /// - Extracts `GUTI`, `ue_ip`, PCO/ePCO `dns_primary`/`dns_secondary`/`mtu`, and `restrict_dcnr`.
    /// - Returns an encrypted + integrity-protected `Attach Complete` (`SecHdr = 2`) carrying
    ///   `Activate Default EPS Bearer Context Accept`.
    pub fn handle_attach_accept(&mut self, wire_nas: &[u8]) -> Result<Bytes, SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;

        let unprotected = sec.unprotect_dl(wire_nas)?;
        if unprotected.security_header != SecurityHeaderType::IntegrityProtectedAndCiphered
            || !unprotected.mac_verified
        {
            return Err(SimEnbError::UnexpectedNas {
                expected: "Protected AttachAccept (SecHdr=2)".to_string(),
                actual: format!("{:?}", unprotected.security_header),
            });
        }

        let accept = match unprotected.pdu {
            PlainNasMessage::Emm(EmmMessage::AttachAccept(a)) => a,
            PlainNasMessage::Emm(EmmMessage::AttachReject(rej)) => {
                return Err(SimEnbError::AttachRejected {
                    cause: rej.emm_cause,
                });
            }
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EmmMessage::AttachAccept".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        if let Some(EpsMobileIdentity::Guti(guti)) = accept.guti {
            self.guti = Some(guti);
        }
        self.restrict_dcnr = accept
            .eps_network_feature_support
            .map(|nfs| nfs.restrict_dcnr);

        let esm = accept.decode_esm()?;
        let act_req = match esm {
            EsmMessage::ActivateDefaultEpsBearerContextRequest(req) => req,
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EsmMessage::ActivateDefaultEpsBearerContextRequest".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        self.default_ebi = Ebi::new(act_req.ebi)?;
        match act_req.pdn_address {
            PdnAddress::Ipv4(ip) | PdnAddress::Ipv4v6 { ipv4: ip, .. } => {
                self.ue_ip = Some(ip);
            }
            PdnAddress::Ipv6(_) => {}
        }

        if let Some(pco) = act_req.pco.as_ref().or(act_req.epco.as_ref()) {
            let dns_servers = pco.dns_ipv4_servers();
            self.dns_primary = dns_servers.first().copied();
            self.dns_secondary = dns_servers.get(1).copied();
            self.mtu = pco.ipv4_mtu();
        }

        let esm_accept =
            EsmMessage::ActivateDefaultEpsBearerContextAccept(ActivateDefaultEpsBearerContextAccept {
                ebi: self.default_ebi.value(),
                pti: 0,
                pco: None,
                epco: None,
            })
            .encode()?;

        let attach_complete_plain = EmmMessage::AttachComplete(AttachComplete {
            esm_message_container: esm_accept.to_vec(),
        })
        .encode()?;

        let protected = sec.protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            &attach_complete_plain,
        )?;
        Ok(protected)
    }

    /// Builds a cryptographically signed short-header `Service Request` (`SecHdr = 12`, 4 bytes)
    /// containing 3-bit KSI, 5-bit Short SN, and 16-bit Short MAC via [`NasSecurityState::build_service_request`].
    pub fn build_service_request(&mut self) -> Result<Bytes, SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;
        let sr_count = sec.ul_count;
        let sr_msg = sec.build_service_request()?;
        if let Some(kasme) = self.kasme {
            self.kenb = Some(derive_kenb(&kasme, sr_count));
        }
        Ok(sr_msg.encode()?)
    }

    /// Builds an encrypted + integrity-protected UE-originating `DetachRequestMo` (`SecHdr = 2`).
    pub fn build_detach_request(&mut self, switch_off: bool) -> Result<Bytes, SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;

        let mobile_identity = self
            .guti
            .map(EpsMobileIdentity::Guti)
            .unwrap_or_else(|| EpsMobileIdentity::Imsi(self.config.imsi.clone()));

        let detach_plain = EmmMessage::DetachRequestMo(DetachRequestMo {
            detach_type: DetachType {
                switch_off,
                type_of_detach: DetachType::MO_EPS_DETACH,
            },
            ksi: self.ksi & 0x07,
            mobile_identity,
        })
        .encode()?;

        let protected = sec.protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            &detach_plain,
        )?;
        Ok(protected)
    }

    /// Builds a plain `IdentityResponse` matching the requested [`IdentityType`].
    pub fn build_identity_response(&self, id_type: IdentityType) -> Result<Bytes, SimEnbError> {
        let mobile_identity = match id_type {
            IdentityType::Imsi => EpsMobileIdentity::Imsi(self.config.imsi.clone()),
            IdentityType::Imeisv => EpsMobileIdentity::Imeisv(
                self.config
                    .imeisv
                    .clone()
                    .unwrap_or_else(|| DEFAULT_IMEISV.to_string()),
            ),
            IdentityType::Imei => {
                let digits = self
                    .config
                    .imeisv
                    .as_deref()
                    .unwrap_or(DEFAULT_IMEISV);
                let imei15 = digits.get(..15).unwrap_or("356938035643800").to_string();
                EpsMobileIdentity::Imei(imei15)
            }
            IdentityType::Tmsi => self
                .guti
                .map(EpsMobileIdentity::Guti)
                .unwrap_or_else(|| EpsMobileIdentity::Imsi(self.config.imsi.clone())),
        };
        Ok(EmmMessage::IdentityResponse(IdentityResponse { mobile_identity }).encode()?)
    }

    /// Builds a protected `EsmInformationResponse` carrying the UE's configured APN and DNS/MTU PCO query.
    pub fn build_esm_information_response(
        &mut self,
        ebi: u8,
        pti: u8,
    ) -> Result<Bytes, SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;
        let mut pco = ProtocolConfigurationOptions::new();
        pco.entries.push(PcoEntry {
            id: pco_ids::DNS_IPV4,
            data: Vec::new(),
        });
        pco.entries.push(PcoEntry {
            id: pco_ids::IPV4_LINK_MTU,
            data: Vec::new(),
        });
        let plain = EsmMessage::EsmInformationResponse(EsmInformationResponse {
            ebi,
            pti,
            apn: Some(self.config.apn.clone()),
            pco: Some(pco),
            epco: None,
        })
        .encode()?;
        Ok(sec.protect_ul(SecurityHeaderType::IntegrityProtectedAndCiphered, &plain)?)
    }

    /// Processes a Downlink `Activate Dedicated EPS Bearer Context Request` (`SecHdr = 2`):
    /// - Verifies MAC-I and decrypts using `self.nas_sec`.
    /// - Records the dedicated EPS bearer in `self.dedicated_bearers`.
    /// - Returns `(ebi, encrypted ActivateDedicatedEpsBearerContextAccept)` (`SecHdr = 2`).
    pub fn handle_activate_dedicated_bearer(
        &mut self,
        wire_nas: &[u8],
    ) -> Result<(Ebi, Bytes), SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;

        let unprotected = sec.unprotect_dl(wire_nas)?;
        if unprotected.security_header != SecurityHeaderType::IntegrityProtectedAndCiphered
            || !unprotected.mac_verified
        {
            return Err(SimEnbError::UnexpectedNas {
                expected: "Protected ActivateDedicatedEpsBearerContextRequest (SecHdr=2)"
                    .to_string(),
                actual: format!("{:?}", unprotected.security_header),
            });
        }

        let req = match unprotected.pdu {
            PlainNasMessage::Esm(EsmMessage::ActivateDedicatedEpsBearerContextRequest(req)) => req,
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EsmMessage::ActivateDedicatedEpsBearerContextRequest".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        let ebi = Ebi::new(req.ebi)?;
        let linked_ebi = Ebi::new(req.linked_ebi)?;

        let entry = self.dedicated_bearers.entry(ebi).or_insert(SimBearer {
            ebi,
            linked_ebi,
            qci: Some(req.eps_qos.qci),
            local_dl_teid: None,
            mme_ul_addr: None,
            mme_ul_teid: None,
        });
        entry.linked_ebi = linked_ebi;
        entry.qci = Some(req.eps_qos.qci);

        let accept_plain = EsmMessage::ActivateDedicatedEpsBearerContextAccept(
            ActivateDedicatedEpsBearerContextAccept {
                ebi: ebi.value(),
                pti: 0,
                pco: None,
                epco: None,
            },
        )
        .encode()?;

        let protected = sec.protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            &accept_plain,
        )?;
        Ok((ebi, protected))
    }

    /// Processes a Downlink `Deactivate EPS Bearer Context Request` (`SecHdr = 2`):
    /// - Verifies MAC-I and decrypts using `self.nas_sec`.
    /// - Removes the bearer from `self.dedicated_bearers` (if present).
    /// - Returns `(ebi, encrypted DeactivateEpsBearerContextAccept)` (`SecHdr = 2`).
    pub fn handle_deactivate_bearer(
        &mut self,
        wire_nas: &[u8],
    ) -> Result<(Ebi, Bytes), SimEnbError> {
        let sec = self
            .nas_sec
            .as_mut()
            .ok_or(SimEnbError::SecurityContextNotReady)?;

        let unprotected = sec.unprotect_dl(wire_nas)?;
        if unprotected.security_header != SecurityHeaderType::IntegrityProtectedAndCiphered
            || !unprotected.mac_verified
        {
            return Err(SimEnbError::UnexpectedNas {
                expected: "Protected DeactivateEpsBearerContextRequest (SecHdr=2)".to_string(),
                actual: format!("{:?}", unprotected.security_header),
            });
        }

        let req = match unprotected.pdu {
            PlainNasMessage::Esm(EsmMessage::DeactivateEpsBearerContextRequest(req)) => req,
            other => {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EsmMessage::DeactivateEpsBearerContextRequest".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        };

        let ebi = Ebi::new(req.ebi)?;
        self.dedicated_bearers.remove(&ebi);

        let accept_plain =
            EsmMessage::DeactivateEpsBearerContextAccept(DeactivateEpsBearerContextAccept {
                ebi: ebi.value(),
                pti: 0,
                pco: None,
                epco: None,
            })
            .encode()?;

        let protected = sec.protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            &accept_plain,
        )?;
        Ok((ebi, protected))
    }
}

#[inline]
fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
