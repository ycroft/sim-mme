//! Comprehensive 3GPP golden test vector verification for `mme-crypto`.
//!
//! Loads all 5 JSON vector suites from `kb/vectors/crypto/` and asserts bit-for-bit equality
//! on every single test vector, plus XOR auth, AUTS SQN resynchronization, Service Request
//! Short MAC, and EEA0/EIA0 null behavior.

use std::path::PathBuf;

use mme_common::{AuthAlgorithm, CipheringAlgorithm, IntegrityAlgorithm};
use mme_crypto::{
    compute_opc, derive_kasme, derive_kenb, derive_knas_enc, derive_knas_int, derive_nh,
    eea1_cipher, eea2_cipher, eea2_iv, eea3_cipher, eea3_iv, eia1_mac, eia2_mac, eia3_iv,
    eia3_mac, generate_eps_auth_vector, kdf, milenage_f1_f5, milenage_f1_star, milenage_f5_star,
    milenage_resync, nas_cipher, nas_integrity_mac, nas_short_mac, sqn_from_bytes, xor_resync,
    zuc_keystream, CryptoError, NasDirection, Snow3g,
};
use serde::Deserialize;

fn vector_path(filename: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../kb/vectors/crypto")
        .join(filename)
}

fn decode_hex_vec(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in golden test vector")
}

fn decode_hex_arr<const N: usize>(s: &str) -> [u8; N] {
    let bytes = decode_hex_vec(s);
    bytes
        .try_into()
        .expect("hex string length matches fixed array")
}

fn parse_u32_hex(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).expect("valid hex u32")
}

fn parse_u8_hex(s: &str) -> u8 {
    u8::from_str_radix(s.trim_start_matches("0x"), 16).expect("valid hex u8")
}

// ============================================================================
// 1. MILENAGE (TS 35.207 / TS 35.208 — all 4 test sets)
// ============================================================================

#[derive(Deserialize)]
struct MilenageFile {
    vectors: Vec<MilenageVector>,
}

#[derive(Deserialize)]
struct MilenageVector {
    name: String,
    inputs: MilenageInputs,
    outputs: MilenageOutputs,
}

#[derive(Deserialize)]
struct MilenageInputs {
    k: String,
    op: String,
    rand: String,
    sqn: String,
    amf: String,
}

#[derive(Deserialize)]
struct MilenageOutputs {
    opc: String,
    f1_mac_a: String,
    f1_star_mac_s: String,
    f2_res: String,
    f3_ck: String,
    f4_ik: String,
    f5_ak: String,
    f5_star_ak_star: String,
    sqn_xor_ak: String,
    autn: String,
    auts: String,
}

#[test]
fn verify_all_milenage_ts35207_vectors() {
    let raw = std::fs::read_to_string(vector_path("milenage_ts35207.json"))
        .expect("read milenage_ts35207.json");
    let suite: MilenageFile = serde_json::from_str(&raw).expect("parse milenage_ts35207.json");
    assert_eq!(suite.vectors.len(), 4);

    for v in &suite.vectors {
        let k: [u8; 16] = decode_hex_arr(&v.inputs.k);
        let op: [u8; 16] = decode_hex_arr(&v.inputs.op);
        let rand: [u8; 16] = decode_hex_arr(&v.inputs.rand);
        let sqn: [u8; 6] = decode_hex_arr(&v.inputs.sqn);
        let amf: [u8; 2] = decode_hex_arr(&v.inputs.amf);

        let opc = compute_opc(&k, &op);
        assert_eq!(
            opc,
            decode_hex_arr::<16>(&v.outputs.opc),
            "{}: OPc mismatch",
            v.name
        );

        let out = milenage_f1_f5(&k, &opc, &rand, &sqn, &amf);
        assert_eq!(
            out.mac_a,
            decode_hex_arr::<8>(&v.outputs.f1_mac_a),
            "{}: MAC-A mismatch",
            v.name
        );
        assert_eq!(
            out.res,
            decode_hex_arr::<8>(&v.outputs.f2_res),
            "{}: RES mismatch",
            v.name
        );
        assert_eq!(
            out.ck,
            decode_hex_arr::<16>(&v.outputs.f3_ck),
            "{}: CK mismatch",
            v.name
        );
        assert_eq!(
            out.ik,
            decode_hex_arr::<16>(&v.outputs.f4_ik),
            "{}: IK mismatch",
            v.name
        );
        assert_eq!(
            out.ak,
            decode_hex_arr::<6>(&v.outputs.f5_ak),
            "{}: AK mismatch",
            v.name
        );

        let mac_s = milenage_f1_star(&k, &opc, &rand, &sqn, &amf);
        assert_eq!(
            mac_s,
            decode_hex_arr::<8>(&v.outputs.f1_star_mac_s),
            "{}: MAC-S mismatch",
            v.name
        );

        let ak_star = milenage_f5_star(&k, &opc, &rand);
        assert_eq!(
            ak_star,
            decode_hex_arr::<6>(&v.outputs.f5_star_ak_star),
            "{}: AK* mismatch",
            v.name
        );

        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn[i] ^ out.ak[i];
        }
        assert_eq!(
            sqn_xor_ak,
            decode_hex_arr::<6>(&v.outputs.sqn_xor_ak),
            "{}: SQN^AK mismatch",
            v.name
        );

        let mut auts_expected = [0u8; 14];
        for i in 0..6 {
            auts_expected[i] = sqn[i] ^ ak_star[i];
        }
        auts_expected[6..14].copy_from_slice(&mac_s);
        assert_eq!(
            auts_expected,
            decode_hex_arr::<14>(&v.outputs.auts),
            "{}: AUTS mismatch",
            v.name
        );

        // Verify generate_eps_auth_vector matches AUTN, XRES, CK, IK, K_ASME
        let sn_id = [0x00, 0xF1, 0x10]; // MCC=001, MNC=01
        let av = generate_eps_auth_vector(
            AuthAlgorithm::Milenage,
            &k,
            Some(&opc),
            rand,
            sqn_from_bytes(&sqn),
            amf,
            sn_id,
        )
        .expect("generate_eps_auth_vector succeeds");
        assert_eq!(
            av.autn,
            decode_hex_arr::<16>(&v.outputs.autn),
            "{}: AUTN mismatch",
            v.name
        );
        assert_eq!(av.xres, out.res.to_vec());
        assert_eq!(av.ck, out.ck);
        assert_eq!(av.ik, out.ik);
        assert_eq!(av.kasme, derive_kasme(&out.ck, &out.ik, &sn_id, &sqn_xor_ak));
    }
}

// ============================================================================
// 2. KDF (TS 33.401 Annex A — all 10 vectors)
// ============================================================================

#[derive(Deserialize)]
struct KdfFile {
    vectors: Vec<KdfVector>,
}

#[derive(Deserialize)]
struct KdfVector {
    name: String,
    fc: String,
    key: String,
    params: Vec<KdfParam>,
    output_256: String,
    output_128_truncated: Option<String>,
}

#[derive(Deserialize)]
struct KdfParam {
    value: String,
    length_bytes: usize,
}

#[test]
fn verify_all_kdf_ts33401_vectors() {
    let raw =
        std::fs::read_to_string(vector_path("kdf_ts33401.json")).expect("read kdf_ts33401.json");
    let suite: KdfFile = serde_json::from_str(&raw).expect("parse kdf_ts33401.json");
    assert_eq!(suite.vectors.len(), 10);

    // 1) Generic KDF check on all 10 vectors
    for v in &suite.vectors {
        let key = decode_hex_vec(&v.key);
        let fc = parse_u8_hex(&v.fc);
        let param_vecs: Vec<Vec<u8>> = v
            .params
            .iter()
            .map(|p| {
                let b = decode_hex_vec(&p.value);
                assert_eq!(b.len(), p.length_bytes);
                b
            })
            .collect();
        let param_slices: Vec<&[u8]> = param_vecs.iter().map(Vec::as_slice).collect();

        let out = kdf(&key, fc, &param_slices);
        assert_eq!(
            out,
            decode_hex_arr::<32>(&v.output_256),
            "{}: KDF output_256 mismatch",
            v.name
        );
        if let Some(trunc) = &v.output_128_truncated {
            assert_eq!(
                &out[16..32],
                &decode_hex_arr::<16>(trunc)[..],
                "{}: KDF output_128_truncated mismatch",
                v.name
            );
        }
    }

    // 2) Typed wrapper checks matching all 10 vectors
    let ck_ik = decode_hex_vec(&suite.vectors[0].key);
    let ck: [u8; 16] = ck_ik[0..16].try_into().unwrap();
    let ik: [u8; 16] = ck_ik[16..32].try_into().unwrap();
    let sn_id: [u8; 3] = decode_hex_arr(&suite.vectors[0].params[0].value);
    let sqn_xor_ak: [u8; 6] = decode_hex_arr(&suite.vectors[0].params[1].value);
    let kasme = derive_kasme(&ck, &ik, &sn_id, &sqn_xor_ak);
    assert_eq!(kasme, decode_hex_arr::<32>(&suite.vectors[0].output_256));

    assert_eq!(
        derive_knas_enc(&kasme, CipheringAlgorithm::Eea1),
        decode_hex_arr::<16>(suite.vectors[1].output_128_truncated.as_deref().unwrap())
    );
    assert_eq!(
        derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
        decode_hex_arr::<16>(suite.vectors[2].output_128_truncated.as_deref().unwrap())
    );
    assert_eq!(
        derive_knas_enc(&kasme, CipheringAlgorithm::Eea3),
        decode_hex_arr::<16>(suite.vectors[3].output_128_truncated.as_deref().unwrap())
    );

    assert_eq!(
        derive_knas_int(&kasme, IntegrityAlgorithm::Eia1),
        decode_hex_arr::<16>(suite.vectors[4].output_128_truncated.as_deref().unwrap())
    );
    assert_eq!(
        derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
        decode_hex_arr::<16>(suite.vectors[5].output_128_truncated.as_deref().unwrap())
    );
    assert_eq!(
        derive_knas_int(&kasme, IntegrityAlgorithm::Eia3),
        decode_hex_arr::<16>(suite.vectors[6].output_128_truncated.as_deref().unwrap())
    );

    let kenb = derive_kenb(&kasme, 0);
    assert_eq!(kenb, decode_hex_arr::<32>(&suite.vectors[7].output_256));

    let nh1 = derive_nh(&kasme, &kenb);
    assert_eq!(nh1, decode_hex_arr::<32>(&suite.vectors[8].output_256));

    let nh2 = derive_nh(&kasme, &nh1);
    assert_eq!(nh2, decode_hex_arr::<32>(&suite.vectors[9].output_256));
}

// ============================================================================
// 3. AES 128-EEA2 & 128-EIA2 (TS 33.401 Annex B)
// ============================================================================

#[derive(Deserialize)]
struct AesFile {
    eea2_vectors: Vec<Eea2Vector>,
    eia2_vectors: Vec<Eia2Vector>,
}

#[derive(Deserialize)]
struct Eea2Vector {
    name: String,
    inputs: Eea2Inputs,
    outputs: Eea2Outputs,
}

#[derive(Deserialize)]
struct Eea2Inputs {
    key: String,
    count: String,
    bearer: u8,
    direction: u8,
    plaintext: String,
    length_bytes: usize,
}

#[derive(Deserialize)]
struct Eea2Outputs {
    iv: String,
    keystream: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Eia2Vector {
    name: String,
    inputs: Eia2Inputs,
    outputs: Eia2Outputs,
}

#[derive(Deserialize)]
struct Eia2Inputs {
    key: String,
    count: String,
    bearer: u8,
    direction: u8,
    message: String,
    length_bytes: usize,
}

#[derive(Deserialize)]
struct Eia2Outputs {
    mac_i: String,
}

#[test]
fn verify_all_aes_eea2_eia2_vectors() {
    let raw = std::fs::read_to_string(vector_path("aes_eea2_eia2_ts33401.json"))
        .expect("read aes_eea2_eia2_ts33401.json");
    let suite: AesFile = serde_json::from_str(&raw).expect("parse aes_eea2_eia2_ts33401.json");
    assert_eq!(suite.eea2_vectors.len(), 3);
    assert_eq!(suite.eia2_vectors.len(), 3);

    for v in &suite.eea2_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let pt = decode_hex_vec(&v.inputs.plaintext);
        assert_eq!(pt.len(), v.inputs.length_bytes);

        let iv = eea2_iv(count, v.inputs.bearer, v.inputs.direction);
        assert_eq!(iv, decode_hex_arr::<16>(&v.outputs.iv), "{}: IV mismatch", v.name);

        let ks = eea2_cipher(&key, count, v.inputs.bearer, v.inputs.direction, &vec![0u8; pt.len()]);
        assert_eq!(ks, decode_hex_vec(&v.outputs.keystream), "{}: keystream mismatch", v.name);

        let ct = eea2_cipher(&key, count, v.inputs.bearer, v.inputs.direction, &pt);
        assert_eq!(ct, decode_hex_vec(&v.outputs.ciphertext), "{}: ciphertext mismatch", v.name);

        // Verify dispatcher roundtrip
        let ct2 = nas_cipher(
            CipheringAlgorithm::Eea2,
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            &pt,
        );
        assert_eq!(ct2, ct);
        let dec = nas_cipher(
            CipheringAlgorithm::Eea2,
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            &ct2,
        );
        assert_eq!(dec, pt);
    }

    for v in &suite.eia2_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let msg = decode_hex_vec(&v.inputs.message);
        assert_eq!(msg.len(), v.inputs.length_bytes);

        let mac = eia2_mac(&key, count, v.inputs.bearer, v.inputs.direction, &msg);
        assert_eq!(mac, decode_hex_arr::<4>(&v.outputs.mac_i), "{}: MAC-I mismatch", v.name);

        let mac2 = nas_integrity_mac(
            IntegrityAlgorithm::Eia2,
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            &msg,
        );
        assert_eq!(mac2, mac);
    }
}

// ============================================================================
// 4. SNOW 3G 128-EEA1/UEA2 & 128-EIA1/UIA2 (TS 35.215 / TS 35.218)
// ============================================================================

#[derive(Deserialize)]
struct Snow3gFile {
    eea1_uea2_vectors: Vec<Eea1Vector>,
    eia1_uia2_vectors: Vec<Eia1Vector>,
}

#[derive(Deserialize)]
struct Eea1Vector {
    name: String,
    inputs: Eea1Inputs,
    outputs: Eea1Outputs,
}

#[derive(Deserialize)]
struct Eea1Inputs {
    key: String,
    count: String,
    bearer: u8,
    direction: u8,
    length_bits: usize,
    plaintext: String,
}

#[derive(Deserialize)]
struct Eea1Outputs {
    keystream: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Eia1Vector {
    name: String,
    inputs: Eia1Inputs,
    outputs: Eia1Outputs,
}

#[derive(Deserialize)]
struct Eia1Inputs {
    key: String,
    count: String,
    bearer: Option<u8>,
    fresh: String,
    direction: u8,
    length_bits: usize,
    message: String,
}

#[derive(Deserialize)]
struct Eia1Outputs {
    z_words: Vec<String>,
    mac_i: String,
}

#[test]
fn verify_all_snow3g_ts35215_vectors() {
    let raw = std::fs::read_to_string(vector_path("snow3g_ts35215.json"))
        .expect("read snow3g_ts35215.json");
    let suite: Snow3gFile = serde_json::from_str(&raw).expect("parse snow3g_ts35215.json");
    assert_eq!(suite.eea1_uea2_vectors.len(), 2);
    assert_eq!(suite.eia1_uia2_vectors.len(), 3);

    for v in &suite.eea1_uea2_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let pt = decode_hex_vec(&v.inputs.plaintext);

        // Check full raw keystream bytes via Snow3g directly
        let iv3 = count;
        let iv2 = ((u32::from(v.inputs.bearer & 0x1F)) << 27)
            | ((u32::from(v.inputs.direction & 0x01)) << 26);
        let mut s3g = Snow3g::new(&key, iv3, iv2, count, iv2);
        let ks_words = s3g.keystream(pt.len().div_ceil(4));
        let mut ks_bytes = Vec::with_capacity(ks_words.len() * 4);
        for w in ks_words {
            ks_bytes.extend_from_slice(&w.to_be_bytes());
        }
        ks_bytes.truncate(pt.len());
        assert_eq!(
            ks_bytes,
            decode_hex_vec(&v.outputs.keystream),
            "{}: keystream mismatch",
            v.name
        );

        let ct = eea1_cipher(
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            Some(v.inputs.length_bits),
            &pt,
        );
        assert_eq!(
            ct,
            decode_hex_vec(&v.outputs.ciphertext),
            "{}: ciphertext mismatch",
            v.name
        );

        // Byte-aligned vectors also match nas_cipher dispatcher
        if v.inputs.length_bits % 8 == 0 {
            let ct2 = nas_cipher(
                CipheringAlgorithm::Eea1,
                &key,
                count,
                v.inputs.bearer,
                v.inputs.direction,
                &pt,
            );
            assert_eq!(ct2, ct);
        }
    }

    for v in &suite.eia1_uia2_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let fresh = parse_u32_hex(&v.inputs.fresh);
        let msg = decode_hex_vec(&v.inputs.message);

        // Verify the 5 internal z_words match exactly
        let iv3 = count;
        let iv2 = fresh;
        let iv1 = count ^ ((u32::from(v.inputs.direction & 0x01)) << 31);
        let iv0 = fresh ^ ((u32::from(v.inputs.direction & 0x01)) << 15);
        let mut s3g = Snow3g::new(&key, iv3, iv2, iv1, iv0);
        let actual_z: Vec<u32> = s3g.keystream(5);
        let expected_z: Vec<u32> = v.outputs.z_words.iter().map(|s| parse_u32_hex(s)).collect();
        assert_eq!(actual_z, expected_z, "{}: z_words mismatch", v.name);

        let mac = mme_crypto::uia2_mac_with_fresh(
            &key,
            count,
            fresh,
            v.inputs.direction,
            Some(v.inputs.length_bits),
            &msg,
        );
        assert_eq!(
            mac,
            decode_hex_arr::<4>(&v.outputs.mac_i),
            "{}: MAC-I mismatch",
            v.name
        );

        if let Some(bearer) = v.inputs.bearer {
            let mac_lte = eia1_mac(
                &key,
                count,
                bearer,
                v.inputs.direction,
                Some(v.inputs.length_bits),
                &msg,
            );
            assert_eq!(mac_lte, mac, "{}: LTE eia1_mac mismatch", v.name);

            if v.inputs.length_bits % 8 == 0 {
                let mac_disp = nas_integrity_mac(
                    IntegrityAlgorithm::Eia1,
                    &key,
                    count,
                    bearer,
                    v.inputs.direction,
                    &msg,
                );
                assert_eq!(mac_disp, mac);
            }
        }
    }
}

// ============================================================================
// 5. ZUC-128 Core, 128-EEA3 & 128-EIA3 (TS 35.221 / TS 35.222 / TS 35.223)
// ============================================================================

#[derive(Deserialize)]
struct ZucFile {
    zuc_core_vectors: Vec<ZucCoreVector>,
    eea3_vectors: Vec<Eea3Vector>,
    eia3_vectors: Vec<Eia3Vector>,
}

#[derive(Deserialize)]
struct ZucCoreVector {
    name: String,
    inputs: ZucCoreInputs,
    outputs: ZucCoreOutputs,
}

#[derive(Deserialize)]
struct ZucCoreInputs {
    key: String,
    iv: String,
}

#[derive(Deserialize)]
struct ZucCoreOutputs {
    z1: String,
    z2: String,
}

#[derive(Deserialize)]
struct Eea3Vector {
    name: String,
    inputs: Eea3Inputs,
    outputs: Eea3Outputs,
}

#[derive(Deserialize)]
struct Eea3Inputs {
    key: String,
    count: String,
    bearer: u8,
    direction: u8,
    length_bits: usize,
    plaintext: String,
}

#[derive(Deserialize)]
struct Eea3Outputs {
    iv: String,
    keystream: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Eia3Vector {
    name: String,
    inputs: Eia3Inputs,
    outputs: Eia3Outputs,
}

#[derive(Deserialize)]
struct Eia3Inputs {
    key: String,
    count: String,
    bearer: u8,
    direction: u8,
    length_bits: usize,
    message: String,
}

#[derive(Deserialize)]
struct Eia3Outputs {
    iv: String,
    mac_i: String,
}

#[test]
fn verify_all_zuc_ts35221_vectors() {
    let raw =
        std::fs::read_to_string(vector_path("zuc_ts35221.json")).expect("read zuc_ts35221.json");
    let suite: ZucFile = serde_json::from_str(&raw).expect("parse zuc_ts35221.json");
    assert_eq!(suite.zuc_core_vectors.len(), 2);
    assert_eq!(suite.eea3_vectors.len(), 2);
    assert_eq!(suite.eia3_vectors.len(), 2);

    for v in &suite.zuc_core_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let iv: [u8; 16] = decode_hex_arr(&v.inputs.iv);
        let ks = zuc_keystream(&key, &iv, 2);
        assert_eq!(ks[0], parse_u32_hex(&v.outputs.z1), "{}: z1 mismatch", v.name);
        assert_eq!(ks[1], parse_u32_hex(&v.outputs.z2), "{}: z2 mismatch", v.name);
    }

    for v in &suite.eea3_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let pt = decode_hex_vec(&v.inputs.plaintext);

        let iv = eea3_iv(count, v.inputs.bearer, v.inputs.direction);
        assert_eq!(iv, decode_hex_arr::<16>(&v.outputs.iv), "{}: IV mismatch", v.name);

        let ks_words = zuc_keystream(&key, &iv, pt.len().div_ceil(4));
        let mut ks_bytes = Vec::with_capacity(ks_words.len() * 4);
        for w in ks_words {
            ks_bytes.extend_from_slice(&w.to_be_bytes());
        }
        ks_bytes.truncate(pt.len());
        assert_eq!(
            ks_bytes,
            decode_hex_vec(&v.outputs.keystream),
            "{}: keystream mismatch",
            v.name
        );

        let ct = eea3_cipher(
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            Some(v.inputs.length_bits),
            &pt,
        );
        assert_eq!(
            ct,
            decode_hex_vec(&v.outputs.ciphertext),
            "{}: ciphertext mismatch",
            v.name
        );

        if v.inputs.length_bits % 8 == 0 {
            let ct2 = nas_cipher(
                CipheringAlgorithm::Eea3,
                &key,
                count,
                v.inputs.bearer,
                v.inputs.direction,
                &pt,
            );
            assert_eq!(ct2, ct);
        }
    }

    for v in &suite.eia3_vectors {
        let key: [u8; 16] = decode_hex_arr(&v.inputs.key);
        let count = parse_u32_hex(&v.inputs.count);
        let msg = decode_hex_vec(&v.inputs.message);

        let iv = eia3_iv(count, v.inputs.bearer, v.inputs.direction);
        assert_eq!(iv, decode_hex_arr::<16>(&v.outputs.iv), "{}: IV mismatch", v.name);

        let mac = eia3_mac(
            &key,
            count,
            v.inputs.bearer,
            v.inputs.direction,
            Some(v.inputs.length_bits),
            &msg,
        );
        assert_eq!(
            mac,
            decode_hex_arr::<4>(&v.outputs.mac_i),
            "{}: MAC-I mismatch",
            v.name
        );

        if v.inputs.length_bits % 8 == 0 {
            let mac2 = nas_integrity_mac(
                IntegrityAlgorithm::Eia3,
                &key,
                count,
                v.inputs.bearer,
                v.inputs.direction,
                &msg,
            );
            assert_eq!(mac2, mac);
        }
    }
}

// ============================================================================
// 6. SQN Resync (AUTS), Test USIM XOR Auth, Short MAC & Error Paths
// ============================================================================

#[test]
fn milenage_resync_valid_and_bad_mac_s_rejected() {
    let k: [u8; 16] = decode_hex_arr("465b5ce8b199b49faa5f0a2ee238a6bc");
    let op: [u8; 16] = decode_hex_arr("cdc202d5123e20f62b6d676ac72cb318");
    let opc = compute_opc(&k, &op);
    let rand: [u8; 16] = decode_hex_arr("23553cbe9637a89d218ae64dae47bf35");
    let sqn_ms: [u8; 6] = [0x00, 0x00, 0x00, 0x12, 0x34, 0x56];

    // USIM constructs AUTS = (SQN_MS ^ AK*) || f1*(K, OPc, RAND, SQN_MS, AMF=0x0000)
    let ak_star = milenage_f5_star(&k, &opc, &rand);
    let mac_s = milenage_f1_star(&k, &opc, &rand, &sqn_ms, &[0x00, 0x00]);
    let mut auts = [0u8; 14];
    for i in 0..6 {
        auts[i] = sqn_ms[i] ^ ak_star[i];
    }
    auts[6..14].copy_from_slice(&mac_s);

    let recovered = milenage_resync(&k, &opc, &rand, &auts).expect("valid AUTS");
    assert_eq!(recovered, sqn_ms);

    // Corrupt a single bit in MAC-S -> must reject with MacMismatch
    let mut bad_auts = auts;
    bad_auts[13] ^= 0x01;
    assert_eq!(
        milenage_resync(&k, &opc, &rand, &bad_auts),
        Err(CryptoError::MacMismatch)
    );

    // Corrupt a single bit in concealed SQN_MS -> MAC-S no longer matches
    let mut bad_sqn_auts = auts;
    bad_sqn_auts[0] ^= 0x80;
    assert_eq!(
        milenage_resync(&k, &opc, &rand, &bad_sqn_auts),
        Err(CryptoError::MacMismatch)
    );
}

#[test]
fn xor_test_usim_auth_vector_and_resync() {
    let k: [u8; 16] = decode_hex_arr("00112233445566778899aabbccddeeff");
    let rand: [u8; 16] = decode_hex_arr("0102030405060708090a0b0c0d0e0f10");
    let sqn: u64 = 0x0000_0000_0020;
    let amf = [0x80, 0x00];
    let sn_id = [0x00, 0xF1, 0x10];

    let av = generate_eps_auth_vector(AuthAlgorithm::Xor, &k, None, rand, sqn, amf, sn_id)
        .expect("XOR auth vector succeeds without OPc");

    // XDOUT = K ^ RAND
    let mut xdout = [0u8; 16];
    for i in 0..16 {
        xdout[i] = k[i] ^ rand[i];
    }
    assert_eq!(av.xres, xdout.to_vec());

    // CK = rotl(XDOUT, 1 byte), IK = rotl(XDOUT, 2 bytes)
    assert_eq!(av.ck[0..15], xdout[1..16]);
    assert_eq!(av.ck[15], xdout[0]);
    assert_eq!(av.ik[0..14], xdout[2..16]);
    assert_eq!(av.ik[14..16], xdout[0..2]);

    // AUTN = (SQN ^ AK) || AMF || MAC-A
    let sqn_bytes = [0x00, 0x00, 0x00, 0x00, 0x00, 0x20];
    let ak = &xdout[3..9];
    let mut sqn_xor_ak = [0u8; 6];
    for i in 0..6 {
        sqn_xor_ak[i] = sqn_bytes[i] ^ ak[i];
    }
    assert_eq!(&av.autn[0..6], &sqn_xor_ak[..]);
    assert_eq!(&av.autn[6..8], &amf[..]);
    assert_eq!(av.kasme, derive_kasme(&av.ck, &av.ik, &sn_id, &sqn_xor_ak));

    // XOR AUTS resync roundtrip & rejection
    let sqn_ms = [0x00, 0x00, 0x00, 0x00, 0x01, 0x00];
    let mut auts = [0u8; 14];
    for i in 0..6 {
        auts[i] = sqn_ms[i] ^ xdout[3 + i];
    }
    let mut cdout = [0u8; 8];
    cdout[0..6].copy_from_slice(&sqn_ms);
    for i in 0..8 {
        auts[6 + i] = xdout[i] ^ cdout[i];
    }
    assert_eq!(xor_resync(&k, &rand, &auts), Ok(sqn_ms));
    let mut bad_auts = auts;
    bad_auts[10] ^= 0x04;
    assert_eq!(xor_resync(&k, &rand, &bad_auts), Err(CryptoError::MacMismatch));
}

#[test]
fn auth_vector_error_conditions() {
    let k = [0x11; 16];
    let rand = [0x22; 16];
    let amf = [0x80, 0x00];
    let sn_id = [0x00, 0xF1, 0x10];

    // Missing OPc for Milenage
    assert_eq!(
        generate_eps_auth_vector(AuthAlgorithm::Milenage, &k, None, rand, 32, amf, sn_id),
        Err(CryptoError::MissingOpc)
    );

    // SQN exceeding 48 bits
    assert_eq!(
        generate_eps_auth_vector(
            AuthAlgorithm::Xor,
            &k,
            None,
            rand,
            0x0001_0000_0000_0000,
            amf,
            sn_id
        ),
        Err(CryptoError::InvalidSqn {
            sqn: 0x0001_0000_0000_0000
        })
    );
}

#[test]
fn service_request_short_mac_matches_2_lsb_of_full_mac() {
    let key: [u8; 16] = decode_hex_arr("3d6da7d07a29c8a36527b36eeda82364");
    let count = 0x0000_0015u32;
    let first_2_bytes = [0xC7u8, 0x25u8]; // SecHdr=12 (Service Request), PD=7 (EMM), KSI+SN

    for algo in [
        IntegrityAlgorithm::Eia0,
        IntegrityAlgorithm::Eia1,
        IntegrityAlgorithm::Eia2,
        IntegrityAlgorithm::Eia3,
    ] {
        let full = nas_integrity_mac(
            algo,
            &key,
            count,
            0,
            NasDirection::Uplink.as_u8(),
            &first_2_bytes,
        );
        let short = nas_short_mac(algo, &key, count, &first_2_bytes);
        assert_eq!(short, [full[2], full[3]], "short MAC mismatch for {algo}");
    }
}

#[test]
fn empty_and_edge_inputs_are_panic_free() {
    let key = [0x42u8; 16];

    for algo in [
        CipheringAlgorithm::Eea0,
        CipheringAlgorithm::Eea1,
        CipheringAlgorithm::Eea2,
        CipheringAlgorithm::Eea3,
    ] {
        assert!(nas_cipher(algo, &key, 0, 0, 0, &[]).is_empty());
        let sample = vec![0xA5u8; 37];
        let enc = nas_cipher(algo, &key, 0x1234_5678, 5, 1, &sample);
        let dec = nas_cipher(algo, &key, 0x1234_5678, 5, 1, &enc);
        assert_eq!(dec, sample);
    }

    for algo in [
        IntegrityAlgorithm::Eia0,
        IntegrityAlgorithm::Eia1,
        IntegrityAlgorithm::Eia2,
        IntegrityAlgorithm::Eia3,
    ] {
        let _mac = nas_integrity_mac(algo, &key, 0, 0, 0, &[]);
    }

    // Oversized bit_len > data.len() * 8 must not panic
    let small = [0xFFu8, 0x0F];
    assert_eq!(eea1_cipher(&key, 1, 0, 0, Some(999), &small).len(), 2);
    assert_eq!(eea3_cipher(&key, 1, 0, 0, Some(999), &small).len(), 2);
    let _ = eia1_mac(&key, 1, 0, 0, Some(999), &small);
    let _ = eia3_mac(&key, 1, 0, 0, Some(999), &small);

    // K_eNB* derivation smoke test
    let kenb = [0x33u8; 32];
    let kenb_star = mme_crypto::derive_kenb_star(&kenb, 123, 1850);
    assert_ne!(kenb_star, [0u8; 32]);
    assert_ne!(kenb_star, kenb);
}
