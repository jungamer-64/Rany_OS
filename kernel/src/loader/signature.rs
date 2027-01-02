// ============================================================================
// src/loader/signature.rs - Cell Signature Verification
// 設計書 3.3: コンパイラ署名とロード時検証
// ============================================================================
//!
//! # セル署名検証システム
//!
//! ExoRustのセキュリティモデルにおいて、セルの署名検証は重要な役割を果たす。
//!
//! ## 署名フロー
//! 1. コンパイラがセルをビルド時に署名を生成
//! 2. ローダーがセルをロード時に署名を検証
//! 3. 検証失敗時はロードを拒否
//!
//! ## セキュリティ考慮事項
//! - Ed25519署名による改竄検出
//! - 公開鍵ホワイトリストによる信頼チェーン
//! - 開発モードでも署名構造の検証は実行
#![allow(unexpected_cfgs)]

use super::LoadError;
use crate::sync::PoisonLock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

/// 署名セクションの名前（ELFセクション）
use super::ArtifactBytes;

const SIGNATURE_SECTION_NAME: &[u8] = b".exorust_sig";

/// 署名のマジックナンバー
const SIGNATURE_MAGIC: [u8; 8] = *b"EXORSIG\0";

/// 署名バージョン
const SIGNATURE_VERSION: u32 = 1;

/// Ed25519署名サイズ
const ED25519_SIGNATURE_SIZE: usize = 64;

/// Ed25519公開鍵サイズ
const ED25519_PUBLIC_KEY_SIZE: usize = 32;

/// Built-in trusted key for production verification.
const BUILTIN_TRUSTED_KEY: [u8; ED25519_PUBLIC_KEY_SIZE] =
    *include_bytes!("../../../keys/kernel_pub.key");

/// Trusted key level used for signature-chain enforcement.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyLevel {
    Platform = 0,
    Kernel = 1,
    Driver = 2,
    Application = 3,
}

impl KeyLevel {
    #[inline]
    fn required_parent(self) -> Option<Self> {
        match self {
            Self::Platform => None,
            // Current deployment bootstraps kernel keys directly from built-in trust.
            Self::Kernel => None,
            Self::Driver => Some(Self::Kernel),
            Self::Application => Some(Self::Driver),
        }
    }
}

/// Logical key identifier used in trust-chain and revocation tracking.
pub type KeyId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrustedKeyRecord {
    key_id: KeyId,
    public_key: [u8; ED25519_PUBLIC_KEY_SIZE],
    level: KeyLevel,
    issuer: Option<KeyId>,
}

/// Revocation set for keys and signed cell hashes.
#[derive(Debug, Default, Clone)]
pub struct RevocationSet {
    revoked_key_ids: BTreeSet<KeyId>,
    revoked_cell_hashes: BTreeSet<[u8; 32]>,
}

impl RevocationSet {
    pub fn revoke_key(&mut self, key_id: KeyId) {
        self.revoked_key_ids.insert(key_id);
    }

    pub fn revoke_cell_hash(&mut self, hash: [u8; 32]) {
        self.revoked_cell_hashes.insert(hash);
    }

    #[inline]
    pub fn is_key_revoked(&self, key_id: KeyId) -> bool {
        self.revoked_key_ids.contains(&key_id)
    }

    #[inline]
    pub fn is_cell_hash_revoked(&self, hash: &[u8; 32]) -> bool {
        self.revoked_cell_hashes.contains(hash)
    }
}

#[inline]
fn key_id_from_public_key(key: &[u8; ED25519_PUBLIC_KEY_SIZE]) -> KeyId {
    let mut id = [0u8; 8];
    id.copy_from_slice(&key[..8]);
    u64::from_le_bytes(id)
}

// ============================================================================
// 署名情報
// ============================================================================

/// セルの署名情報
#[derive(Debug, Clone)]
pub struct CellSignature {
    /// 署名バージョン
    pub version: u32,
    /// セルがunsafeコードを含むかどうか
    pub contains_unsafe: bool,
    /// セルがフレームワークAPIのみを使用しているか
    pub uses_framework_only: bool,
    /// コンパイラバージョン
    pub compiler_version: String,
    /// ビルドタイムスタンプ
    pub build_timestamp: u64,
    /// 署名ハッシュ（SHA-256）
    pub hash: [u8; 32],
    /// 署名データ（Ed25519）
    pub signature: Vec<u8>,
    /// 公開鍵
    pub public_key: [u8; 32],
}

impl Default for CellSignature {
    fn default() -> Self {
        Self {
            version: SIGNATURE_VERSION,
            contains_unsafe: false,
            uses_framework_only: true,
            compiler_version: String::new(),
            build_timestamp: 0,
            hash: [0; 32],
            signature: Vec::new(),
            public_key: [0; 32],
        }
    }
}

impl CellSignature {
    /// 署名が有効な形式かどうか（暗号検証の前のチェック）
    pub fn is_well_formed(&self) -> bool {
        self.version == SIGNATURE_VERSION
            && self.signature.len() == ED25519_SIGNATURE_SIZE
            && self.public_key != [0; 32]
    }

    /// 開発モード用の署名かどうか
    pub fn is_dev_signature(&self) -> bool {
        self.compiler_version == "dev" || self.signature.is_empty()
    }
}

// ============================================================================
// 署名ヘッダー（ELFセクション）
// ============================================================================

/// 署名ヘッダー（ELFセクション内のデータ構造）
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SignatureHeader {
    /// マジックナンバー
    pub magic: [u8; 8],
    /// バージョン
    pub version: u32,
    /// フラグ
    pub flags: u32,
    /// コンパイラバージョン文字列のオフセット
    pub compiler_version_offset: u32,
    /// コンパイラバージョン文字列の長さ
    pub compiler_version_len: u32,
    /// ビルドタイムスタンプ
    pub build_timestamp: u64,
    /// コードハッシュ
    pub hash: [u8; 32],
    /// 公開鍵
    pub public_key: [u8; 32],
    /// 署名長
    pub signature_len: u32,
    /// 予約済み
    pub reserved: u32,
}

/// 署名フラグ
pub mod flags {
    /// unsafeコードを含む
    pub const CONTAINS_UNSAFE: u32 = 1 << 0;
    /// フレームワークAPIのみを使用
    pub const FRAMEWORK_ONLY: u32 = 1 << 1;
    /// デバッグビルド
    pub const DEBUG_BUILD: u32 = 1 << 2;
    /// 開発モードビルド（署名なし許可）
    pub const DEV_MODE: u32 = 1 << 3;
}

// ============================================================================
// 署名検証器
// ============================================================================

/// 署名検証エラー
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    /// 署名形式が無効
    MalformedSignature,
    /// 公開鍵が信頼されていない
    UntrustedKey,
    /// 署名検証に失敗
    InvalidSignature,
    /// ハッシュが一致しない
    HashMismatch,
    /// バージョン不一致
    VersionMismatch,
    /// 失効済みの署名鍵
    RevokedKey,
    /// 失効済みのセルハッシュ
    RevokedCell,
    /// 信頼チェーン不整合
    InvalidTrustChain,
}

/// 署名検証器
pub struct SignatureVerifier {
    /// 信頼された公開鍵（KeyId -> record）
    trusted_keys: BTreeMap<KeyId, TrustedKeyRecord>,
    /// 公開鍵からKeyIdを逆引きする索引
    key_index: BTreeMap<[u8; ED25519_PUBLIC_KEY_SIZE], KeyId>,
    /// 開発モードを許可するか
    allow_dev_mode: bool,
    /// 失効リスト
    revocation_set: RevocationSet,
    /// 検証統計
    stats: VerifierStats,
}

/// 検証統計
#[derive(Debug, Default, Clone)]
pub struct VerifierStats {
    /// 検証試行回数
    pub verification_attempts: u64,
    /// 成功回数
    pub successful_verifications: u64,
    /// 失敗回数
    pub failed_verifications: u64,
    /// 開発モードでスキップした回数
    pub dev_mode_bypasses: u64,
}

impl SignatureVerifier {
    /// 新しい検証器を作成
    pub fn new() -> Self {
        Self {
            trusted_keys: BTreeMap::new(),
            key_index: BTreeMap::new(),
            allow_dev_mode: false,
            revocation_set: RevocationSet::default(),
            stats: VerifierStats::default(),
        }
    }

    /// 本番モードの検証器を作成
    pub fn production() -> Self {
        Self {
            trusted_keys: BTreeMap::new(),
            key_index: BTreeMap::new(),
            allow_dev_mode: false,
            revocation_set: RevocationSet::default(),
            stats: VerifierStats::default(),
        }
    }

    /// 信頼された公開鍵を追加
    pub fn add_trusted_key(&mut self, key: [u8; ED25519_PUBLIC_KEY_SIZE]) {
        let _ = self.add_trusted_key_with_level(key, KeyLevel::Kernel, None);
    }

    /// 信頼された公開鍵をレベル付きで追加
    pub fn add_trusted_key_with_level(
        &mut self,
        key: [u8; ED25519_PUBLIC_KEY_SIZE],
        level: KeyLevel,
        issuer: Option<KeyId>,
    ) -> KeyId {
        let key_id = key_id_from_public_key(&key);
        let rec = TrustedKeyRecord {
            key_id,
            public_key: key,
            level,
            issuer,
        };
        self.trusted_keys.insert(key_id, rec);
        self.key_index.insert(key, key_id);
        key_id
    }

    /// 署名鍵を失効させる
    pub fn revoke_key(&mut self, key_id: KeyId) {
        self.revocation_set.revoke_key(key_id);
    }

    /// セルハッシュを失効させる
    pub fn revoke_cell_hash(&mut self, hash: [u8; 32]) {
        self.revocation_set.revoke_cell_hash(hash);
    }

    /// 開発モードを許可/禁止
    pub fn set_dev_mode(&mut self, allow: bool) {
        self.allow_dev_mode = allow;
    }

    /// 公開鍵が信頼されているかチェック
    pub fn is_trusted_key(&self, key: &[u8; ED25519_PUBLIC_KEY_SIZE]) -> bool {
        self.key_index.contains_key(key)
    }

    fn key_id_for_public_key(&self, key: &[u8; ED25519_PUBLIC_KEY_SIZE]) -> Option<KeyId> {
        self.key_index.get(key).copied()
    }

    fn verify_trust_chain(&self, key_id: KeyId, depth: usize) -> Result<(), VerificationError> {
        if depth > 8 {
            return Err(VerificationError::InvalidTrustChain);
        }
        let Some(record) = self.trusted_keys.get(&key_id) else {
            return Err(VerificationError::UntrustedKey);
        };
        if self.revocation_set.is_key_revoked(record.key_id) {
            return Err(VerificationError::RevokedKey);
        }
        match record.level.required_parent() {
            None => Ok(()),
            Some(expected_parent_level) => {
                let issuer_id = record.issuer.ok_or(VerificationError::InvalidTrustChain)?;
                let issuer = self
                    .trusted_keys
                    .get(&issuer_id)
                    .ok_or(VerificationError::InvalidTrustChain)?;
                if issuer.level != expected_parent_level {
                    return Err(VerificationError::InvalidTrustChain);
                }
                self.verify_trust_chain(issuer_id, depth + 1)
            }
        }
    }

    /// 署名を検証
    ///
    /// # Errors
    /// Reports malformed signatures, revoked or untrusted signers, invalid trust
    /// chains, hash mismatches and cryptographic rejection. Development signatures
    /// are accepted only when the verifier's development policy is enabled.
    pub fn verify<'a>(
        &mut self,
        signature: &CellSignature,
        data: impl Into<ArtifactBytes<'a>>,
    ) -> Result<(), VerificationError> {
        self.verify_digest(signature, || data.into().hash())
    }

    fn verify_digest(
        &mut self,
        signature: &CellSignature,
        digest: impl FnOnce() -> [u8; 32],
    ) -> Result<(), VerificationError> {
        self.stats.verification_attempts += 1;

        if self.allow_dev_mode && signature.is_dev_signature() {
            self.stats.dev_mode_bypasses += 1;
            self.stats.successful_verifications += 1;
            return Ok(());
        }

        // 1. 署名形式のチェック
        if !signature.is_well_formed() {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::MalformedSignature);
        }

        if self.revocation_set.is_cell_hash_revoked(&signature.hash) {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::RevokedCell);
        }

        // 2. 公開鍵の信頼チェック
        if self.trusted_keys.is_empty() {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::UntrustedKey);
        }
        let Some(key_id) = self.key_id_for_public_key(&signature.public_key) else {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::UntrustedKey);
        };
        if let Err(e) = self.verify_trust_chain(key_id, 0) {
            self.stats.failed_verifications += 1;
            return Err(e);
        }

        // 3. ハッシュ検証
        let computed_hash = digest();
        if computed_hash != signature.hash {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::HashMismatch);
        }

        // 4. Ed25519署名検証
        if !self.verify_ed25519(&signature.public_key, &signature.hash, &signature.signature) {
            self.stats.failed_verifications += 1;
            return Err(VerificationError::InvalidSignature);
        }

        self.stats.successful_verifications += 1;
        Ok(())
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], message: &[u8; 32], signature: &[u8]) -> bool {
        if signature.len() != ED25519_SIGNATURE_SIZE {
            return false;
        }

        if public_key.iter().all(|&b| b == 0) {
            return false;
        }

        if message.iter().all(|&b| b == 0) {
            return false;
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(signature);

        crate::crypto::ed25519::verify(public_key, message, &sig_bytes)
    }

    pub fn stats(&self) -> &VerifierStats {
        &self.stats
    }
}

impl Default for SignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 署名抽出
// ============================================================================

/// Extract declared signature metadata or represent a genuinely unsigned artifact
/// for the verifier's policy decision. Parsing does not grant execution admission.
///
/// # Errors
/// Rejects malformed ELF headers, ambiguous or unbacked sections and malformed
/// signature payloads. A malformed section table never selects unsigned policy.
pub fn extract_signature<'a>(
    elf_data: impl Into<ArtifactBytes<'a>>,
) -> Result<CellSignature, LoadError> {
    let loader = super::elf::ElfLoader::new(elf_data)?;
    if let Some(sig_data) = loader
        .section_data(SIGNATURE_SECTION_NAME)
        .map_err(LoadError::InvalidSections)?
    {
        parse_signature_section(sig_data)
    } else {
        log::info!("[SIGNATURE] Warning: Loading unsigned cell (dev mode)\n");
        Ok(CellSignature {
            version: SIGNATURE_VERSION,
            contains_unsafe: false,
            uses_framework_only: true,
            compiler_version: "dev".into(),
            build_timestamp: 0,
            hash: [0; 32],
            signature: Vec::new(),
            public_key: [0; 32],
        })
    }
}

fn read_compiler_version(
    data: ArtifactBytes<'_>,
    header: &SignatureHeader,
) -> Result<String, LoadError> {
    if header.compiler_version_len > 0 {
        let start = header.compiler_version_offset as usize;
        let end = start + header.compiler_version_len as usize;
        let name = data
            .get(start..end)
            .ok_or_else(|| LoadError::InvalidFormat("Invalid compiler version offset".into()))?;
        Ok(name.name()?.into_owned())
    } else {
        Ok(String::new())
    }
}

fn parse_signature_section(data: ArtifactBytes<'_>) -> Result<CellSignature, LoadError> {
    use core::mem;

    if data.len() < mem::size_of::<SignatureHeader>() {
        return Err(LoadError::InvalidSignature);
    }

    let header: SignatureHeader = data.record(0).ok_or(LoadError::InvalidSignature)?;

    if header.magic != SIGNATURE_MAGIC {
        return Err(LoadError::InvalidSignature);
    }

    if header.version != SIGNATURE_VERSION {
        return Err(LoadError::InvalidSignature);
    }

    let compiler_version = read_compiler_version(data, &header)?;

    let sig_start = mem::size_of::<SignatureHeader>();
    let sig_end = sig_start + header.signature_len as usize;

    let signed = data
        .get(sig_start..sig_end)
        .ok_or(LoadError::InvalidSignature)?;
    let mut signature = Vec::new();
    signature
        .try_reserve_exact(signed.len())
        .map_err(|_| LoadError::OutOfMemory)?;
    for chunk in signed.chunks() {
        signature.extend_from_slice(chunk);
    }

    Ok(CellSignature {
        version: header.version,
        contains_unsafe: (header.flags & flags::CONTAINS_UNSAFE) != 0,
        uses_framework_only: (header.flags & flags::FRAMEWORK_ONLY) != 0,
        compiler_version,
        build_timestamp: header.build_timestamp,
        hash: header.hash,
        signature,
        public_key: header.public_key,
    })
}

// ============================================================================
// グローバルAPI
// ============================================================================

/// グローバル検証器
static GLOBAL_VERIFIER: PoisonLock<Option<SignatureVerifier>> = PoisonLock::new(None);

/// グローバル検証器を初期化
pub fn init_verifier() {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    if verifier.is_none() {
        let mut v = SignatureVerifier::new();
        v.add_trusted_key(BUILTIN_TRUSTED_KEY);
        *verifier = Some(v);
        log::info!("[SIGNATURE] Signature verifier initialized\n");
    }
}

/// グローバル検証器を本番モードで初期化
pub fn init_verifier_production() {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = SignatureVerifier::production();
    v.add_trusted_key(BUILTIN_TRUSTED_KEY);
    *verifier = Some(v);
    log::info!("[SIGNATURE] Signature verifier initialized (production mode)\n");
}

/// 信頼された公開鍵を追加
pub fn add_trusted_key(key: [u8; ED25519_PUBLIC_KEY_SIZE]) {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = verifier.as_mut() {
        v.add_trusted_key(key);
    }
}

/// 信頼された公開鍵をレベル付きで追加
pub fn add_trusted_key_with_level(
    key: [u8; ED25519_PUBLIC_KEY_SIZE],
    level: KeyLevel,
    issuer: Option<KeyId>,
) -> Option<KeyId> {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    verifier
        .as_mut()
        .map(|v| v.add_trusted_key_with_level(key, level, issuer))
}

/// 署名鍵を失効させる
pub fn revoke_key(key_id: KeyId) {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = verifier.as_mut() {
        v.revoke_key(key_id);
    }
}

/// セルハッシュを失効させる
pub fn revoke_cell_hash(hash: [u8; 32]) {
    let mut verifier = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = verifier.as_mut() {
        v.revoke_cell_hash(hash);
    }
}

/// 署名を検証（グローバル検証器を使用）
pub(super) fn verify_signature(
    signature: &CellSignature,
    digest: impl FnOnce() -> [u8; 32],
) -> bool {
    let mut verifier_guard = GLOBAL_VERIFIER.lock().unwrap_or_else(|e| e.into_inner());

    if verifier_guard.is_none() {
        let mut v = SignatureVerifier::production();
        v.add_trusted_key(BUILTIN_TRUSTED_KEY);
        #[cfg(any(feature = "qemu-test-export", debug_assertions))]
        {
            v.set_dev_mode(true);
        }
        *verifier_guard = Some(v);
    }

    if let Some(verifier) = verifier_guard.as_mut() {
        verifier.verify_digest(signature, digest).is_ok()
    } else {
        false
    }
}

/// Whether the active verifier policy admits unsigned or development artifacts.
///
/// Production policy rejects them. Development builds and `qemu-test-export`
/// keep the same unsigned-cell exception used by [`verify_signature`].
pub(super) fn unsigned_artifacts_admitted_by_policy() -> bool {
    let unsigned = CellSignature {
        version: SIGNATURE_VERSION,
        contains_unsafe: false,
        uses_framework_only: true,
        compiler_version: String::from("dev"),
        build_timestamp: 0,
        hash: [0; 32],
        signature: Vec::new(),
        public_key: [0; 32],
    };
    verify_signature(&unsigned, || [0; 32])
}

/// セルの署名を検証
///
/// # Errors
/// Returns extraction errors for malformed ELF/signature metadata. Verification
/// or signer-policy rejection is `Ok(false)`; `Ok(true)` includes unsigned
/// artifacts accepted by an explicitly enabled development policy.
pub fn verify_cell<'a>(elf_data: impl Into<ArtifactBytes<'a>>) -> Result<bool, LoadError> {
    let elf_data = elf_data.into();
    let signature = extract_signature(elf_data)?;
    Ok(verify_signature(&signature, || elf_data.hash()))
}

/// 検証統計を取得
pub fn get_verifier_stats() -> Option<VerifierStats> {
    GLOBAL_VERIFIER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|v| v.stats().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_signature(public_key: [u8; 32]) -> CellSignature {
        CellSignature {
            version: SIGNATURE_VERSION,
            contains_unsafe: false,
            uses_framework_only: true,
            compiler_version: String::from("test"),
            build_timestamp: 0,
            hash: [1; 32],
            signature: alloc::vec![0u8; ED25519_SIGNATURE_SIZE],
            public_key,
        }
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_revoked_key_is_rejected_before_hash_check() {
        let mut verifier = SignatureVerifier::new();
        let key = [7u8; 32];
        let key_id = verifier.add_trusted_key_with_level(key, KeyLevel::Kernel, None);
        verifier.revoke_key(key_id);

        let sig = fake_signature(key);
        let err = verifier
            .verify(&sig, b"payload")
            .expect_err("revoked key must be rejected");
        assert_eq!(err, VerificationError::RevokedKey);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn test_invalid_chain_without_kernel_issuer_is_rejected() {
        let mut verifier = SignatureVerifier::new();
        let driver_key = [9u8; 32];
        let _ = verifier.add_trusted_key_with_level(driver_key, KeyLevel::Driver, None);

        let sig = fake_signature(driver_key);
        let err = verifier
            .verify(&sig, b"payload")
            .expect_err("driver key without issuer must fail");
        assert_eq!(err, VerificationError::InvalidTrustChain);
    }
}
