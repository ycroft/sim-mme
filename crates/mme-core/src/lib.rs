//! `mme-core` — MME control-plane orchestration, eNB/UE/E-RAB FSMs, EN-DC Option 3x,
//! UE IPv4 pool, local HSS, and native Fault/PCAP integration.
//!
//! Covers:
//! - [`MmeEngine`]: Async per-eNB SCTP signaling runtime driving S1AP/NAS/GTP-U procedures,
//!   4-layer `mme-fault` hooks, native `mme-pcap` recording, and `SignalingEvent` streaming.
//! - [`LocalHss`]: Thread-safe `DashMap`-backed subscriber store with Milenage/XOR EPS AKA
//!   vector generation and `AUTS` SQN resynchronization.
//! - [`IpPool`]: Thread-safe UE IPv4 CIDR allocator skipping network, gateway (`.1`), and broadcast.
//! - [`context`]: Live eNB, UE EMM, and E-RAB bearer contexts plus serializable summaries.

pub mod context;
pub mod engine;
pub mod error;
pub mod events;
pub mod hss;
pub mod ip_pool;

pub use context::{
    BearerContext, EmmState, EnbHandle, EnbState, EnbSummary, OutboundSctpCmd, PendingAuth,
    UeContext, UeSummary,
};
pub use engine::{format_enb_id, MmeEngine};
pub use error::CoreError;
pub use events::{current_timestamp_ns, SignalingEvent};
pub use hss::{LocalHss, SQN_STEP};
pub use ip_pool::IpPool;

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for diagnostics.
pub fn health_status() -> &'static str {
    "mme-core: MME FSM, EN-DC Option 3x, Local HSS, and Fault/PCAP engine ready (M1)"
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    use mme_common::{
        AuthAlgorithm, CipheringAlgorithm, Ebi, Imsi, IntegrityAlgorithm, MmeConfig, PlmnId, Qci,
        SubscriberRecord, Tai, Teid,
    };
    use mme_crypto::{
        compute_opc, derive_kasme, derive_kenb, derive_knas_enc, derive_knas_int, milenage_f1_f5,
        milenage_f1_star, milenage_f5_star, sqn_to_bytes,
    };
    use mme_fault::{FaultAction, FaultMatcher, FaultRule, HitRange, HookPoint};
    use mme_gtpu::{GtpuMessageType, GtpuPacket, GtpuUserPlane};
    use mme_nas::{
        emm_msg_type, ActivateDefaultEpsBearerContextAccept, AttachComplete, AttachRequest,
        DetachRequestMo, DetachType, EmmCause, EmmMessage, EpsAttachType, EpsMobileIdentity,
        EpsUpdateType, EpsUpdateTypeValue, EsmMessage, NasPdu as NasWirePdu, NasSecurityState,
        PdnAddress, PdnConnectivityRequest, PdnRequestType, PdnType, PlainNasMessage,
        SecurityHeaderType, SecurityModeComplete, TrackingAreaUpdateRequest,
        UeAdditionalSecurityCapability, UeNetworkCapability,
    };
    use mme_s1ap::{
        Cause, CauseRadioNetwork, DownlinkNasTransport, ERabModificationConfirm,
        ERabModificationIndication, ERabSetupItemCtxtSuRes, ERabToBeModifiedItemBearerModInd,
        ERabToBeSwitchedDlItem, EnbId, EutranCgi, GlobalEnbId, GtpTeid, InitialContextSetupRequest,
        InitialContextSetupResponse, InitialUeMessage, NasPdu as S1apNasPdu, Paging, PagingDrx,
        PathSwitchRequest, PathSwitchRequestAcknowledge, Reset, ResetAcknowledge, ResetType,
        RrcEstablishmentCause, S1SetupRequest, S1SetupResponse, S1apPdu, SupportedTaItem,
        TransportLayerAddress, UeContextReleaseCommand, UeContextReleaseComplete,
        UeContextReleaseRequest, UplinkNasTransport,
    };
    use mme_transport::{
        MemoryHub, SctpAssociation, SctpMessage, UserspaceSctpClient, UserspaceSctpConfig,
        UserspaceSctpListener,
    };
    use tokio::net::UdpSocket;
    use tokio::sync::watch;

    use super::*;

    fn test_config(pcap_dir: &std::path::Path) -> MmeConfig {
        let toml = format!(
            r#"
[mme]
name = "mme-sim-core-test"
plmn = {{ mcc = "001", mnc = "01" }}
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1, 7]

[s1_mme]
bind_addr = "127.0.0.1"
port = 36412
sctp_backend = "memory"

[s1_u]
bind_addr = "127.0.0.1"
port = 2152
ue_ipv4_cidr = "10.45.0.0/24"
dns_primary = "8.8.8.8"
dns_secondary = "1.1.1.1"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2", "EEA1", "EEA3", "EEA0"]
integrity_order = ["EIA2", "EIA1", "EIA3", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = false

[pcap]
enabled = true
output_dir = "{}"
gtpu_mode = "headers_only"

[subscribers]
file = "config/subscribers.csv"
"#,
            pcap_dir.display().to_string().replace('\\', "\\\\")
        );
        MmeConfig::from_toml_str(&toml).expect("valid test config")
    }

    fn test_subscriber(imsi_str: &str, allow_endc: bool, ue_ambr_dl: u64) -> SubscriberRecord {
        let k = [
            0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38,
            0xa6, 0xbc,
        ];
        let op = [
            0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c,
            0xb3, 0x18,
        ];
        SubscriberRecord {
            imsi: Imsi::new(imsi_str).expect("valid imsi"),
            auth_algo: AuthAlgorithm::Milenage,
            k,
            opc: Some(compute_opc(&k, &op)),
            op: None,
            amf: [0x80, 0x00],
            sqn: 32,
            apn: "internet".to_string(),
            default_qci: Qci::DEFAULT_INTERNET,
            ue_ambr_dl,
            ue_ambr_ul: 1_000_000_000,
            allow_endc,
        }
    }

    async fn recv_s1ap(assoc: &dyn SctpAssociation) -> S1apPdu {
        let msg = tokio::time::timeout(Duration::from_secs(3), assoc.recv())
            .await
            .expect("timed out waiting for S1AP PDU")
            .expect("sctp recv ok");
        S1apPdu::decode(&msg.payload).expect("valid S1AP PDU")
    }

    async fn send_s1ap(assoc: &dyn SctpAssociation, stream_id: u16, pdu: &S1apPdu) {
        let wire = pdu.encode().expect("encode S1AP PDU");
        assoc
            .send(SctpMessage::s1ap(stream_id, wire))
            .await
            .expect("sctp send ok");
    }

    fn make_endc_attach_request(imsi: &Imsi) -> AttachRequest {
        let pdn_req = EsmMessage::PdnConnectivityRequest(PdnConnectivityRequest {
            ebi: 0,
            pti: 7,
            request_type: PdnRequestType::InitialRequest,
            pdn_type: PdnType::Ipv4,
            esm_info_transfer_flag: None,
            apn: Some("internet".to_string()),
            pco: None,
            device_properties: None,
            epco: None,
        });
        let mut ue_net_cap = UeNetworkCapability::from_algorithms(0xF0, 0xF0); // EEA0..3, EIA0..3
        ue_net_cap.set_dcnr(true);
        AttachRequest {
            attach_type: EpsAttachType::EpsAttach,
            ksi: 7,
            mobile_identity: EpsMobileIdentity::Imsi(imsi.clone()),
            ue_network_capability: ue_net_cap,
            esm_message_container: pdn_req.encode().expect("pdn encode").to_vec(),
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
            ue_additional_security_capability: Some(UeAdditionalSecurityCapability::new([
                0xF0, 0x00, 0xF0, 0x00,
            ])),
        }
    }

    #[test]
    fn health_marker_and_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MmeEngine>();
        assert_send_sync::<LocalHss>();
        assert_send_sync::<IpPool>();
        assert_eq!(CRATE_NAME, "mme-core");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }

    #[tokio::test]
    async fn full_attach_endc_option3x_idle_paging_service_req_tau_handover_detach_and_pcap() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-core-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let tai = Tai::new(plmn, 1);
        let ecgi = EutranCgi {
            plmn,
            cell_id: 0x0010201,
        };
        let sub = test_subscriber("001010000000001", true, 12_000_000_000); // > 10 Gbps triggers ExtendedBitRate
        let imsi = sub.imsi.clone();
        let opc = sub.opc.expect("opc");

        // Bind real local UDP GTP-U user plane
        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );

        let cfg = test_config(&tmp_dir);
        let engine = MmeEngine::new(cfg, vec![sub.clone()], Arc::clone(&gtpu)).expect("new engine");
        let mut events_rx = engine.subscribe_events();

        // Start a PCAPNG session to verify S1AP + decrypted Plain NAS mirroring
        let pcap_session = engine
            .pcap()
            .start_session("e2e_endc_attach")
            .expect("start pcap");

        // Set up pure-Rust Userspace SCTP over in-memory carrier
        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
        let enb1_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001));
        let mme_carrier = hub.bind(mme_addr);
        let enb1_carrier = hub.bind(enb1_addr);

        let sctp_cfg = UserspaceSctpConfig::default();
        let listener = UserspaceSctpListener::bind(mme_carrier, sctp_cfg.clone())
            .expect("sctp listener");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_engine = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = serve_engine
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        let enb1 = UserspaceSctpClient::connect(enb1_carrier, mme_addr, sctp_cfg)
            .await
            .expect("enb1 connect");

        // 1. S1 Setup
        let s1_req = S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(0x00102),
            },
            enb_name: Some("MeNB-01".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V128,
        };
        send_s1ap(&enb1, 0, &s1_req.to_pdu()).await;
        let s1_resp = S1SetupResponse::from_pdu(&recv_s1ap(&enb1).await).expect("S1SetupResponse");
        assert_eq!(s1_resp.mme_name.as_deref(), Some("mme-sim-core-test"));
        assert_eq!(engine.list_enbs().len(), 1);
        assert_eq!(engine.list_enbs()[0].state, EnbState::Operational);
        assert_eq!(engine.list_enbs()[0].enb_id, "0x00102");

        // 2. InitialUEMessage (AttachRequest with DCNR=1 & 5G NR Sec Caps)
        let attach_req = make_endc_attach_request(&imsi);
        let init_ue = InitialUeMessage {
            enb_ue_s1ap_id: 100,
            nas_pdu: S1apNasPdu::new(
                EmmMessage::AttachRequest(attach_req)
                    .encode()
                    .expect("encode attach"),
            ),
            tai,
            eutran_cgi: ecgi,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
            s_tmsi: None,
            gummei: None,
        };
        send_s1ap(&enb1, 1, &init_ue.to_pdu()).await;

        // Expect DownlinkNASTransport(AuthenticationRequest)
        let dl_auth =
            DownlinkNasTransport::from_pdu(&recv_s1ap(&enb1).await).expect("DL AuthReq");
        let mme_ue_id = dl_auth.mme_ue_s1ap_id;
        let (rand, autn) = match NasWirePdu::decode(dl_auth.nas_pdu.as_bytes()).expect("nas") {
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
                rand,
                autn,
                ..
            })) => (rand, autn),
            other => panic!("expected AuthenticationRequest, got {other:?}"),
        };

        // 3. Test AUTS SQN Resync: USIM claims SQN_MS = 0x2000 and sends AuthenticationFailure(SynchFailure, AUTS)
        let sqn_ms: u64 = 0x2000;
        let sqn_ms_bytes = sqn_to_bytes(sqn_ms).expect("sqn");
        let ak_star = milenage_f5_star(&sub.k, &opc, &rand);
        let mac_s = milenage_f1_star(&sub.k, &opc, &rand, &sqn_ms_bytes, &[0x00, 0x00]);
        let mut auts = [0u8; 14];
        for i in 0..6 {
            auts[i] = sqn_ms_bytes[i] ^ ak_star[i];
        }
        auts[6..14].copy_from_slice(&mac_s);

        let auth_fail = UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: 100,
            nas_pdu: S1apNasPdu::new(
                EmmMessage::AuthenticationFailure {
                    cause: EmmCause::SYNCH_FAILURE,
                    auts: Some(auts),
                }
                .encode()
                .expect("auth fail"),
            ),
            eutran_cgi: ecgi,
            tai,
        };
        send_s1ap(&enb1, 1, &auth_fail.to_pdu()).await;

        // Expect fresh AuthenticationRequest with SQN = sqn_ms + 32
        let dl_auth2 =
            DownlinkNasTransport::from_pdu(&recv_s1ap(&enb1).await).expect("DL AuthReq 2");
        let (rand2, autn2) = match NasWirePdu::decode(dl_auth2.nas_pdu.as_bytes()).expect("nas") {
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
                rand,
                autn,
                ..
            })) => (rand, autn),
            other => panic!("expected resynced AuthenticationRequest, got {other:?}"),
        };
        assert_ne!(autn, autn2);
        assert_eq!(engine.hss().get(&imsi).expect("sub").sqn, sqn_ms + 32);

        // 4. USIM computes RES and K_ASME for the resynced challenge
        let sqn2_bytes = sqn_to_bytes(sqn_ms + 32).expect("sqn2");
        let mil = milenage_f1_f5(&sub.k, &opc, &rand2, &sqn2_bytes, &sub.amf);
        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn2_bytes[i] ^ mil.ak[i];
        }
        assert_eq!(&autn2[0..6], &sqn_xor_ak);
        let kasme = derive_kasme(&mil.ck, &mil.ik, &plmn.to_tbcd_bytes(), &sqn_xor_ak);

        let auth_resp = UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: 100,
            nas_pdu: S1apNasPdu::new(
                EmmMessage::AuthenticationResponse {
                    res: mil.res.to_vec(),
                }
                .encode()
                .expect("auth resp"),
            ),
            eutran_cgi: ecgi,
            tai,
        };
        send_s1ap(&enb1, 1, &auth_resp.to_pdu()).await;

        // 5. Expect DownlinkNASTransport(SecurityModeCommand, SecHdr=3)
        let dl_smc = DownlinkNasTransport::from_pdu(&recv_s1ap(&enb1).await).expect("DL SMC");
        let smc_env = match NasWirePdu::decode(dl_smc.nas_pdu.as_bytes()).expect("smc decode") {
            NasWirePdu::Protected(env) => env,
            other => panic!("expected protected SMC, got {other:?}"),
        };
        assert_eq!(
            smc_env.security_header,
            SecurityHeaderType::IntegrityProtectedNewSecCtx
        );
        let smc_plain = match smc_env.decode_plain_inner().expect("plain smc") {
            PlainNasMessage::Emm(EmmMessage::SecurityModeCommand(m)) => m,
            other => panic!("expected SecurityModeCommand, got {other:?}"),
        };
        assert_eq!(smc_plain.selected_algorithms.ciphering, CipheringAlgorithm::Eea2);
        assert_eq!(smc_plain.selected_algorithms.integrity, IntegrityAlgorithm::Eia2);
        assert!(smc_plain.replayed_ue_additional_security_capability.is_some());

        // UE initializes NAS security context & verifies SMC MAC
        let mut ue_sec = NasSecurityState::new(
            derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
            derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
            CipheringAlgorithm::Eea2,
            IntegrityAlgorithm::Eia2,
            smc_plain.ksi,
        );
        let verified_smc = ue_sec
            .unprotect_dl(dl_smc.nas_pdu.as_bytes())
            .expect("SMC MAC valid");
        assert!(verified_smc.mac_verified);

        // UE replies with protected SecurityModeComplete (SecHdr=4)
        let smc_comp_plain = EmmMessage::SecurityModeComplete(SecurityModeComplete {
            imeisv: None,
            replayed_nas_message_container: None,
        })
        .encode()
        .expect("encode smc comp");
        let smc_comp_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx,
                &smc_comp_plain,
            )
            .expect("protect smc comp");

        send_s1ap(
            &enb1,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 100,
                nas_pdu: S1apNasPdu::new(smc_comp_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;

        // 6. Expect InitialContextSetupRequest with K_eNB, Extended UE-AMBR, NR Sec Caps, and encrypted AttachAccept
        let icsr =
            InitialContextSetupRequest::from_pdu(&recv_s1ap(&enb1).await).expect("ICSR");
        assert_eq!(icsr.security_key.0, derive_kenb(&kasme, 0));
        assert_eq!(icsr.ue_ambr.extended_dl, Some(12_000_000_000));
        assert!(icsr.nr_ue_security_capabilities.is_some());
        assert!(icsr.handover_restriction_list.is_none());
        assert_eq!(icsr.e_rabs_to_be_setup.len(), 1);
        let erab_req = &icsr.e_rabs_to_be_setup[0];
        let ul_teid = Teid(erab_req.gtp_teid.value());
        let attach_accept_wire = erab_req.nas_pdu.as_ref().expect("AttachAccept NAS");
        let unprot_aa = ue_sec
            .unprotect_dl(attach_accept_wire)
            .expect("decrypt AttachAccept");
        assert!(unprot_aa.mac_verified);
        let attach_accept = match unprot_aa.pdu {
            PlainNasMessage::Emm(EmmMessage::AttachAccept(aa)) => aa,
            other => panic!("expected AttachAccept, got {other:?}"),
        };
        assert!(
            !attach_accept
                .eps_network_feature_support
                .expect("nfs")
                .restrict_dcnr
        );
        let def_bearer_req = match attach_accept.decode_esm().expect("esm") {
            EsmMessage::ActivateDefaultEpsBearerContextRequest(r) => r,
            other => panic!("expected ActivateDefaultEpsBearerContextRequest, got {other:?}"),
        };
        let assigned_guti = match attach_accept.guti.expect("GUTI") {
            EpsMobileIdentity::Guti(g) => g,
            other => panic!("expected GUTI, got {other:?}"),
        };
        assert_eq!(
            def_bearer_req.pdn_address,
            PdnAddress::Ipv4(Ipv4Addr::new(10, 45, 0, 2))
        );
        let pco = def_bearer_req.pco.expect("PCO");
        assert_eq!(
            pco.dns_ipv4_servers(),
            vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]
        );
        assert_eq!(pco.ipv4_mtu(), Some(1400));

        // 7. eNB sends InitialContextSetupResponse with MeNB DL IP & TEID
        let menb_dl_teid = Teid(0x1111_2222);
        send_s1ap(
            &enb1,
            1,
            &InitialContextSetupResponse {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 100,
                e_rabs_setup: vec![ERabSetupItemCtxtSuRes {
                    e_rab_id: Ebi::DEFAULT.value(),
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                    gtp_teid: GtpTeid(menb_dl_teid.value()),
                }],
                e_rabs_failed_to_setup: None,
            }
            .to_pdu(),
        )
        .await;

        // 8. UE sends encrypted AttachComplete
        let act_acc = EsmMessage::ActivateDefaultEpsBearerContextAccept(
            ActivateDefaultEpsBearerContextAccept {
                ebi: Ebi::DEFAULT.value(),
                pti: 0,
                pco: None,
                epco: None,
            },
        )
        .encode()
        .expect("act acc");
        let attach_comp_plain = EmmMessage::AttachComplete(AttachComplete {
            esm_message_container: act_acc.to_vec(),
        })
        .encode()
        .expect("attach comp");
        let attach_comp_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &attach_comp_plain,
            )
            .expect("protect attach comp");
        send_s1ap(
            &enb1,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 100,
                nas_pdu: S1apNasPdu::new(attach_comp_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;

        // Wait briefly for state transition
        tokio::time::sleep(Duration::from_millis(50)).await;
        let ue_snap = engine.get_ue(&imsi).expect("ue exists");
        assert_eq!(ue_snap.emm_state, EmmState::RegisteredConnected);
        assert_eq!(ue_snap.ue_ip, Some(Ipv4Addr::new(10, 45, 0, 2)));
        assert_eq!(
            gtpu.tunnels()
                .lookup_by_ul_teid(ul_teid.value())
                .expect("tunnel")
                .peer_dl_teid,
            menb_dl_teid
        );

        // 9. 5G NSA EN-DC Option 3x: E-RABModificationIndication -> switches GTP-U to SgNB & emits End Markers
        let sgnb_ip = Ipv4Addr::new(127, 0, 0, 2);
        let sgnb_dl_teid = Teid(0x5555_6666);
        let mod_ind = ERabModificationIndication {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: 100,
            e_rabs_to_be_modified: vec![ERabToBeModifiedItemBearerModInd {
                e_rab_id: Ebi::DEFAULT.value(),
                transport_layer_address: TransportLayerAddress::from_ipv4(sgnb_ip),
                dl_gtp_teid: GtpTeid(sgnb_dl_teid.value()),
            }],
            e_rabs_not_to_be_modified: None,
        };
        send_s1ap(&enb1, 1, &mod_ind.to_pdu()).await;
        let mod_conf =
            ERabModificationConfirm::from_pdu(&recv_s1ap(&enb1).await).expect("ERabModConf");
        assert_eq!(mod_conf.e_rabs_modified.expect("modified").len(), 1);

        let tunnel_after_endc = gtpu
            .tunnels()
            .lookup_by_ul_teid(ul_teid.value())
            .expect("tunnel");
        assert_eq!(tunnel_after_endc.peer_dl_addr.ip(), IpAddr::V4(sgnb_ip));
        assert_eq!(tunnel_after_endc.peer_dl_teid, sgnb_dl_teid);
        assert!(tunnel_after_endc.counters.snapshot().end_markers_sent >= 2);
        assert!(engine.get_ue(&imsi).expect("ue").bearers[0].is_endc_sgnb);

        // 10. UE Context Release -> RegisteredIdle
        send_s1ap(
            &enb1,
            1,
            &UeContextReleaseRequest {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 100,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UserInactivity),
            }
            .to_pdu(),
        )
        .await;
        let rel_cmd =
            UeContextReleaseCommand::from_pdu(&recv_s1ap(&enb1).await).expect("ReleaseCmd");
        assert_eq!(rel_cmd.cause, Cause::RadioNetwork(CauseRadioNetwork::UserInactivity));
        send_s1ap(
            &enb1,
            1,
            &UeContextReleaseComplete {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 100,
                criticality_diagnostics: None,
            }
            .to_pdu(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            engine.get_ue(&imsi).expect("ue").emm_state,
            EmmState::RegisteredIdle
        );

        // 11. Active MME-initiated Paging
        engine.trigger_paging(&imsi).await.expect("trigger paging");
        let paging = Paging::from_pdu(&recv_s1ap(&enb1).await).expect("Paging");
        assert_eq!(paging.tai_list, vec![tai]);

        // 12. Service Request (Short MAC verified) -> re-establishes radio bearer via InitialContextSetupRequest
        let sr = ue_sec.build_service_request().expect("build SR");
        send_s1ap(
            &enb1,
            1,
            &InitialUeMessage {
                enb_ue_s1ap_id: 101,
                nas_pdu: S1apNasPdu::new(sr.encode().expect("sr encode")),
                tai,
                eutran_cgi: ecgi,
                rrc_establishment_cause: RrcEstablishmentCause::MtAccess,
                s_tmsi: Some(assigned_guti.s_tmsi()),
                gummei: None,
            }
            .to_pdu(),
        )
        .await;
        let sr_icsr =
            InitialContextSetupRequest::from_pdu(&recv_s1ap(&enb1).await).expect("SR ICSR");
        assert_eq!(sr_icsr.enb_ue_s1ap_id, 101);
        assert_eq!(engine.get_ue(&imsi).expect("ue").emm_state, EmmState::RegisteredConnected);

        // 13. Tracking Area Update (TAU) -> protected TrackingAreaUpdateAccept
        let tau_req = EmmMessage::TrackingAreaUpdateRequest(TrackingAreaUpdateRequest {
            eps_update_type: EpsUpdateType {
                active_flag: false,
                update_type: EpsUpdateTypeValue::TaUpdating,
            },
            ksi: 0,
            old_guti: EpsMobileIdentity::Guti(assigned_guti),
            non_current_native_ksi: None,
            gprs_ciphering_key_seq_num: None,
            old_p_tmsi_signature: None,
            additional_guti: None,
            nonce_ue: None,
            ue_network_capability: None,
            last_visited_registered_tai: Some(tai),
            drx_parameter: None,
            ue_radio_capability_info_update_needed: None,
            eps_bearer_context_status: None,
            ms_network_capability: None,
            old_lai: None,
            tmsi_status: None,
            additional_update_type: None,
            voice_domain_preference: None,
            old_guti_type: None,
            device_properties: None,
            ms_network_feature_support: None,
            ue_additional_security_capability: None,
        });
        send_s1ap(
            &enb1,
            1,
            &InitialUeMessage {
                enb_ue_s1ap_id: 101,
                nas_pdu: S1apNasPdu::new(tau_req.encode().expect("tau encode")),
                tai,
                eutran_cgi: ecgi,
                rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
                s_tmsi: Some(assigned_guti.s_tmsi()),
                gummei: None,
            }
            .to_pdu(),
        )
        .await;
        let dl_tau = DownlinkNasTransport::from_pdu(&recv_s1ap(&enb1).await).expect("DL TAU");
        let unprot_tau = ue_sec
            .unprotect_dl(dl_tau.nas_pdu.as_bytes())
            .expect("decrypt TAU Accept");
        assert!(matches!(
            unprot_tau.pdu,
            PlainNasMessage::Emm(EmmMessage::TrackingAreaUpdateAccept(_))
        ));

        // 14. X2 Handover (PathSwitchRequest) -> NCC incremented + new NH + GTP-U switched
        let target_dl_teid = Teid(0x7777_8888);
        send_s1ap(
            &enb1,
            1,
            &PathSwitchRequest {
                enb_ue_s1ap_id: 202,
                e_rabs_to_be_switched_dl: vec![ERabToBeSwitchedDlItem {
                    e_rab_id: Ebi::DEFAULT.value(),
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                    gtp_teid: GtpTeid(target_dl_teid.value()),
                }],
                source_mme_ue_s1ap_id: mme_ue_id,
                eutran_cgi: ecgi,
                tai,
                ue_security_capabilities: icsr.ue_security_capabilities,
            }
            .to_pdu(),
        )
        .await;
        let ps_ack =
            PathSwitchRequestAcknowledge::from_pdu(&recv_s1ap(&enb1).await).expect("PS Ack");
        assert_eq!(ps_ack.security_context.next_hop_chaining_count, 1);
        assert_eq!(
            gtpu.tunnels()
                .lookup_by_ul_teid(ul_teid.value())
                .expect("tunnel")
                .peer_dl_teid,
            target_dl_teid
        );

        // 15. MO Detach (normal, switch_off=false) -> DetachAccept + UEContextReleaseCommand + IP/tunnel freed
        let detach_plain = EmmMessage::DetachRequestMo(DetachRequestMo {
            detach_type: DetachType {
                switch_off: false,
                type_of_detach: DetachType::MO_EPS_DETACH,
            },
            ksi: 0,
            mobile_identity: EpsMobileIdentity::Guti(assigned_guti),
        })
        .encode()
        .expect("detach encode");
        let detach_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &detach_plain,
            )
            .expect("protect detach");
        send_s1ap(
            &enb1,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 202,
                nas_pdu: S1apNasPdu::new(detach_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;

        let dl_det_acc =
            DownlinkNasTransport::from_pdu(&recv_s1ap(&enb1).await).expect("DetachAccept");
        let unprot_det = ue_sec
            .unprotect_dl(dl_det_acc.nas_pdu.as_bytes())
            .expect("decrypt DetachAccept");
        assert_eq!(
            unprot_det.pdu,
            PlainNasMessage::Emm(EmmMessage::DetachAccept)
        );
        let det_rel_cmd =
            UeContextReleaseCommand::from_pdu(&recv_s1ap(&enb1).await).expect("Detach RelCmd");
        assert_eq!(det_rel_cmd.cause, Cause::Nas(mme_s1ap::CauseNas::Detach));
        assert_eq!(engine.ip_pool().allocated_count(), 0);
        assert!(gtpu.tunnels().is_empty());
        assert_eq!(
            engine.get_ue(&imsi).expect("ue").emm_state,
            EmmState::Deregistered
        );

        // 16. eNB Reset -> ResetAcknowledge
        send_s1ap(
            &enb1,
            0,
            &Reset {
                cause: Cause::Misc(mme_s1ap::CauseMisc::HardwareFailure),
                reset_type: ResetType::S1Interface,
            }
            .to_pdu(),
        )
        .await;
        let _reset_ack =
            ResetAcknowledge::from_pdu(&recv_s1ap(&enb1).await).expect("ResetAcknowledge");

        // Verify signaling events were broadcast
        let mut received_events = 0usize;
        while events_rx.try_recv().is_ok() {
            received_events += 1;
        }
        assert!(received_events >= 10, "expected >= 10 signaling events");

        // Verify PCAPNG recorded both S1AP frames and decrypted plaintext NAS frames
        let pcap_stats = engine
            .pcap()
            .stop_session(&pcap_session.id)
            .await
            .expect("stop pcap");
        assert!(pcap_stats.s1ap_packets >= 20);
        assert!(pcap_stats.plain_nas_packets >= 8);

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn fault_injection_auth_bad_mac_and_dl_drop_and_end_marker_on_real_udp() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-core-fault-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let tai = Tai::new(plmn, 1);
        let ecgi = EutranCgi { plmn, cell_id: 1 };
        let sub = test_subscriber("001010000000009", false, 500_000_000); // allow_endc = false
        let imsi = sub.imsi.clone();
        let opc = sub.opc.expect("opc");

        // Bind a mock MeNB GTP-U UDP socket to verify End Marker isn't needed here, just test faults
        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );

        let engine = MmeEngine::new(test_config(&tmp_dir), vec![sub.clone()], Arc::clone(&gtpu))
            .expect("engine");

        // Install AuthBadMac rule on hit 1 only (auto-recovers on hit 2!)
        engine
            .faults()
            .upsert_rule(FaultRule {
                id: "corrupt-auth-mac-once".to_string(),
                enabled: true,
                priority: 100,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    imsi: Some(imsi.to_string()),
                    nas_msg_type: Some(emm_msg_type::AUTHENTICATION_REQUEST),
                    nth_hit: Some(HitRange::single(1)),
                    ..Default::default()
                },
                actions: vec![FaultAction::AuthBadMac],
            })
            .expect("install fault rule");

        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36413));
        let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40002));
        let listener = UserspaceSctpListener::bind(hub.bind(mme_addr), UserspaceSctpConfig::default())
            .expect("listener");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_engine = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = serve_engine
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        let enb = UserspaceSctpClient::connect(
            hub.bind(enb_addr),
            mme_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect");

        // S1 Setup
        send_s1ap(
            &enb,
            0,
            &S1SetupRequest {
                global_enb_id: GlobalEnbId {
                    plmn,
                    enb_id: EnbId::Macro(0x00200),
                },
                enb_name: None,
                supported_tas: vec![SupportedTaItem {
                    tac: 1,
                    broadcast_plmns: vec![plmn],
                }],
                default_paging_drx: PagingDrx::V64,
            }
            .to_pdu(),
        )
        .await;
        let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb).await).expect("S1SetupResponse");

        // Attach Request #1 -> AuthBadMac must corrupt AUTN[15]
        let attach1 = make_endc_attach_request(&imsi);
        send_s1ap(
            &enb,
            1,
            &InitialUeMessage {
                enb_ue_s1ap_id: 1,
                nas_pdu: S1apNasPdu::new(
                    EmmMessage::AttachRequest(attach1).encode().expect("enc"),
                ),
                tai,
                eutran_cgi: ecgi,
                rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
                s_tmsi: None,
                gummei: None,
            }
            .to_pdu(),
        )
        .await;

        let dl_auth = DownlinkNasTransport::from_pdu(&recv_s1ap(&enb).await).expect("auth");
        let (rand, autn) = match NasWirePdu::decode(dl_auth.nas_pdu.as_bytes()).expect("nas") {
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
                rand,
                autn,
                ..
            })) => (rand, autn),
            other => panic!("expected AuthReq, got {other:?}"),
        };

        // Compute real MAC-A for SQN=64 -> AUTN[15] should be XOR 0xFF from real MAC-A[7]
        let sqn_bytes = sqn_to_bytes(64).expect("sqn");
        let mil = milenage_f1_f5(&sub.k, &opc, &rand, &sqn_bytes, &sub.amf);
        assert_eq!(autn[15], mil.mac_a[7] ^ 0xFF);
        assert_eq!(&autn[8..15], &mil.mac_a[0..7]);

        // Test live security order update
        engine
            .update_security_order(
                vec![CipheringAlgorithm::Eea1, CipheringAlgorithm::Eea0],
                vec![IntegrityAlgorithm::Eia1, IntegrityAlgorithm::Eia0],
            )
            .expect("update security order");
        assert_eq!(
            engine.config().security.ciphering_order[0],
            CipheringAlgorithm::Eea1
        );

        // Quick smoke check for EndMarker packet reception when switch_dl_endpoint_with_end_marker runs
        let menb_udp = UdpSocket::bind("127.0.0.1:0").await.expect("menb udp");
        let menb_addr = menb_udp.local_addr().expect("menb addr");
        let ul_teid = gtpu.tunnels().allocate_teid();
        gtpu.tunnels()
            .create_tunnel(mme_gtpu::TunnelEntry::new(
                ul_teid,
                menb_addr,
                Teid(0xDEAD_BEEF),
                IpAddr::V4(Ipv4Addr::new(10, 45, 0, 99)),
                imsi.clone(),
                Ebi::DEFAULT,
                Qci::DEFAULT_INTERNET,
                mme_gtpu::UserPlaneMode::BuiltinGenerator,
            ))
            .expect("create tunnel");
        gtpu.switch_dl_endpoint_with_end_marker(
            ul_teid,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2152)),
            Teid(0xCAFE_BABE),
            1,
        )
        .await
        .expect("switch");
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), menb_udp.recv_from(&mut buf))
            .await
            .expect("recv end marker")
            .expect("udp ok");
        let em = GtpuPacket::decode(&buf[..n]).expect("decode gtpu");
        assert_eq!(em.header.msg_type, GtpuMessageType::EndMarker);
        assert_eq!(em.header.teid, Teid(0xDEAD_BEEF));

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn active_mme_triggers_and_dl_drop_fault() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-core-triggers-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let tai = Tai::new(plmn, 1);
        let ecgi = EutranCgi { plmn, cell_id: 2 };
        let sub = test_subscriber("001010000000010", false, 500_000_000); // allow_endc = false
        let imsi = sub.imsi.clone();
        let opc = sub.opc.expect("opc");

        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );

        let engine = MmeEngine::new(test_config(&tmp_dir), vec![sub.clone()], Arc::clone(&gtpu))
            .expect("engine");
        let mut events_rx = engine.subscribe_events();

        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36414));
        let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40003));
        let listener =
            UserspaceSctpListener::bind(hub.bind(mme_addr), UserspaceSctpConfig::default())
                .expect("listener");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_engine = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = serve_engine
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        let enb = UserspaceSctpClient::connect(
            hub.bind(enb_addr),
            mme_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect");

        // 1. S1 Setup
        send_s1ap(
            &enb,
            0,
            &S1SetupRequest {
                global_enb_id: GlobalEnbId {
                    plmn,
                    enb_id: EnbId::Macro(0x00303),
                },
                enb_name: Some("eNB-Triggers".to_string()),
                supported_tas: vec![SupportedTaItem {
                    tac: 1,
                    broadcast_plmns: vec![plmn],
                }],
                default_paging_drx: PagingDrx::V64,
            }
            .to_pdu(),
        )
        .await;
        let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb).await).expect("S1SetupResponse");

        // 2. Attach -> Auth -> SMC -> ICSR (verify restrict_dcnr=true + HandoverRestrictionList)
        let attach_req = make_endc_attach_request(&imsi);
        send_s1ap(
            &enb,
            1,
            &InitialUeMessage {
                enb_ue_s1ap_id: 50,
                nas_pdu: S1apNasPdu::new(
                    EmmMessage::AttachRequest(attach_req).encode().expect("enc"),
                ),
                tai,
                eutran_cgi: ecgi,
                rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
                s_tmsi: None,
                gummei: None,
            }
            .to_pdu(),
        )
        .await;

        let dl_auth = DownlinkNasTransport::from_pdu(&recv_s1ap(&enb).await).expect("auth");
        let mme_ue_id = dl_auth.mme_ue_s1ap_id;
        let rand = match NasWirePdu::decode(dl_auth.nas_pdu.as_bytes()).expect("nas") {
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
                rand,
                ..
            })) => rand,
            other => panic!("expected AuthReq, got {other:?}"),
        };

        let sqn_bytes = sqn_to_bytes(64).expect("sqn");
        let mil = milenage_f1_f5(&sub.k, &opc, &rand, &sqn_bytes, &sub.amf);
        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn_bytes[i] ^ mil.ak[i];
        }
        let kasme = derive_kasme(&mil.ck, &mil.ik, &plmn.to_tbcd_bytes(), &sqn_xor_ak);

        send_s1ap(
            &enb,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 50,
                nas_pdu: S1apNasPdu::new(
                    EmmMessage::AuthenticationResponse {
                        res: mil.res.to_vec(),
                    }
                    .encode()
                    .expect("auth resp"),
                ),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;

        let dl_smc = DownlinkNasTransport::from_pdu(&recv_s1ap(&enb).await).expect("smc");
        let mut ue_sec = NasSecurityState::new(
            derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
            derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
            CipheringAlgorithm::Eea2,
            IntegrityAlgorithm::Eia2,
            0,
        );
        assert!(ue_sec
            .unprotect_dl(dl_smc.nas_pdu.as_bytes())
            .expect("unprotect smc")
            .mac_verified);

        let smc_comp_plain = EmmMessage::SecurityModeComplete(SecurityModeComplete {
            imeisv: None,
            replayed_nas_message_container: None,
        })
        .encode()
        .expect("smc comp");
        let smc_comp_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx,
                &smc_comp_plain,
            )
            .expect("protect smc comp");
        send_s1ap(
            &enb,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 50,
                nas_pdu: S1apNasPdu::new(smc_comp_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;

        let icsr = InitialContextSetupRequest::from_pdu(&recv_s1ap(&enb).await).expect("ICSR");
        assert!(icsr
            .handover_restriction_list
            .as_ref()
            .expect("HRL when allow_endc=false")
            .nr_restriction_in_eps_as_secondary_rat);
        assert!(icsr.nr_ue_security_capabilities.is_none());
        let aa_wire = icsr.e_rabs_to_be_setup[0]
            .nas_pdu
            .as_ref()
            .expect("AttachAccept");
        let unprot_aa = ue_sec.unprotect_dl(aa_wire).expect("decrypt AttachAccept");
        let assigned_guti = match unprot_aa.pdu {
            PlainNasMessage::Emm(EmmMessage::AttachAccept(aa)) => {
                assert!(aa
                    .eps_network_feature_support
                    .expect("nfs")
                    .restrict_dcnr);
                match aa.guti.expect("GUTI") {
                    EpsMobileIdentity::Guti(g) => g,
                    other => panic!("expected GUTI, got {other:?}"),
                }
            }
            other => panic!("expected AttachAccept, got {other:?}"),
        };

        // AttachComplete -> RegisteredConnected
        let act_acc = EsmMessage::ActivateDefaultEpsBearerContextAccept(
            ActivateDefaultEpsBearerContextAccept {
                ebi: Ebi::DEFAULT.value(),
                pti: 0,
                pco: None,
                epco: None,
            },
        )
        .encode()
        .expect("act acc");
        let attach_comp_plain = EmmMessage::AttachComplete(AttachComplete {
            esm_message_container: act_acc.to_vec(),
        })
        .encode()
        .expect("attach comp");
        let attach_comp_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &attach_comp_plain,
            )
            .expect("protect");
        send_s1ap(
            &enb,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 50,
                nas_pdu: S1apNasPdu::new(attach_comp_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            engine.get_ue(&imsi).expect("ue").emm_state,
            EmmState::RegisteredConnected
        );

        // 3. Active trigger_ue_context_release
        engine
            .trigger_ue_context_release(&imsi, Cause::RadioNetwork(CauseRadioNetwork::UserInactivity))
            .await
            .expect("trigger release");
        let rel_cmd =
            UeContextReleaseCommand::from_pdu(&recv_s1ap(&enb).await).expect("RelCmd");
        assert_eq!(
            rel_cmd.cause,
            Cause::RadioNetwork(CauseRadioNetwork::UserInactivity)
        );
        send_s1ap(
            &enb,
            1,
            &UeContextReleaseComplete {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 50,
                criticality_diagnostics: None,
            }
            .to_pdu(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            engine.get_ue(&imsi).expect("ue").emm_state,
            EmmState::RegisteredIdle
        );

        // 4. Reconnect via ServiceRequest so we can test trigger_mt_detach
        let sr = ue_sec.build_service_request().expect("build sr");
        send_s1ap(
            &enb,
            1,
            &InitialUeMessage {
                enb_ue_s1ap_id: 51,
                nas_pdu: S1apNasPdu::new(sr.encode().expect("sr enc")),
                tai,
                eutran_cgi: ecgi,
                rrc_establishment_cause: RrcEstablishmentCause::MoData,
                s_tmsi: Some(assigned_guti.s_tmsi()),
                gummei: None,
            }
            .to_pdu(),
        )
        .await;
        let _sr_icsr =
            InitialContextSetupRequest::from_pdu(&recv_s1ap(&enb).await).expect("SR ICSR");

        // 5. Active trigger_mt_detach -> DetachRequestMt -> UE replies DetachAccept -> ReleaseCommand
        engine
            .trigger_mt_detach(&imsi, Some(EmmCause::IMPLICITLY_DETACHED))
            .await
            .expect("trigger mt detach");
        let dl_mt_det =
            DownlinkNasTransport::from_pdu(&recv_s1ap(&enb).await).expect("DetachRequestMt");
        let unprot_mt = ue_sec
            .unprotect_dl(dl_mt_det.nas_pdu.as_bytes())
            .expect("decrypt MT DetachRequest");
        assert!(matches!(
            unprot_mt.pdu,
            PlainNasMessage::Emm(EmmMessage::DetachRequestMt(_))
        ));

        let det_acc_plain = EmmMessage::DetachAccept.encode().expect("detach accept");
        let det_acc_wire = ue_sec
            .protect_ul(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &det_acc_plain,
            )
            .expect("protect detach accept");
        send_s1ap(
            &enb,
            1,
            &UplinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: 51,
                nas_pdu: S1apNasPdu::new(det_acc_wire),
                eutran_cgi: ecgi,
                tai,
            }
            .to_pdu(),
        )
        .await;
        let mt_rel =
            UeContextReleaseCommand::from_pdu(&recv_s1ap(&enb).await).expect("MT Detach RelCmd");
        assert_eq!(mt_rel.cause, Cause::Nas(mme_s1ap::CauseNas::Detach));
        assert_eq!(engine.ip_pool().allocated_count(), 0);
        assert!(gtpu.tunnels().is_empty());
        assert_eq!(
            engine.get_ue(&imsi).expect("ue").emm_state,
            EmmState::Deregistered
        );

        // 6. Active trigger_enb_reset -> Reset(S1Interface) & UE contexts cleaned
        engine
            .trigger_enb_reset("0x00303")
            .await
            .expect("trigger enb reset");
        let reset_pdu = Reset::from_pdu(&recv_s1ap(&enb).await).expect("MME Reset");
        assert_eq!(reset_pdu.reset_type, ResetType::S1Interface);
        assert!(engine.list_ues().is_empty());

        // 7. Install DlTypedS1ap Drop rule for ResetAcknowledge and verify drop + fault event
        engine
            .faults()
            .upsert_rule(FaultRule {
                id: "drop-reset-ack".to_string(),
                enabled: true,
                priority: 100,
                hook_point: HookPoint::DlTypedS1ap,
                matcher: FaultMatcher {
                    s1ap_procedure_code: Some(mme_s1ap::ProcedureCode::Reset.as_u8()),
                    s1ap_pdu_choice: Some("successful_outcome".to_string()),
                    ..Default::default()
                },
                actions: vec![FaultAction::Drop],
            })
            .expect("install drop rule");
        send_s1ap(
            &enb,
            0,
            &Reset {
                cause: Cause::Misc(mme_s1ap::CauseMisc::HardwareFailure),
                reset_type: ResetType::S1Interface,
            }
            .to_pdu(),
        )
        .await;
        // Must NOT receive ResetAcknowledge within 150ms because DlTypedS1ap dropped it
        assert!(
            tokio::time::timeout(Duration::from_millis(150), enb.recv())
                .await
                .is_err()
        );
        let mut saw_fault_event = false;
        while let Ok(ev) = events_rx.try_recv() {
            if ev.topic == "fault" {
                saw_fault_event = true;
            }
        }
        assert!(saw_fault_event, "expected fault SignalingEvent on DL drop");

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
