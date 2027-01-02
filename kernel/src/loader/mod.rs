// ============================================================================
// src/loader/mod.rs - Cell (Module) Loader
// 設計書 3.1: 「セル (Cell)」モデルによるモジュール化
// 設計書 3.3: コンパイラ署名とロード時検証
// 設計書 3.4: ABIの安定性とType ID Check
// ============================================================================
pub mod boot_artifacts; // Boot artifact handoff からのセルロード
pub mod driver_pack;
pub mod elf;
pub mod live_update; // 新: ライブアップデート・Epoch-based Reclamation (設計書 3.5)
pub mod loop_proof;
pub mod signature;
pub mod staged_pci;
pub mod type_id;

mod artifact_bytes;
mod cell_lookup;
pub(crate) mod cell_runtime;
pub(crate) mod code;
pub use artifact_bytes::ArtifactBytes;
pub(crate) use cell_lookup::*;
pub use cell_runtime::CellRuntimeError;
pub use elf::{CellInfo, ElfLoader};
pub use live_update::{
    CompletedUpdateOutcome, LiveUpdateError, LiveUpdateManager, LiveUpdateState,
    PendingUpdateStatus, UpdateTransition, current_epoch, live_update_manager,
    poll_pending_updates,
};
pub use signature::{
    CellSignature, KeyId, KeyLevel, RevocationSet, SignatureVerifier, add_trusted_key_with_level,
    revoke_cell_hash, revoke_key, verify_cell,
};

use crate::driver_registry::{
    DriverHandle, register_abi_driver_owned_with_context,
    register_exports_driver_owned_with_context,
};
use crate::sync::PoisonLock;
use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use kernel_api::abi::driver::{
    DRIVER_ENTRY_SYMBOL, DRIVER_EXPORTS_SYMBOL, DriverContext as AbiDriverContext, DriverExportsV1,
};

#[inline]
pub(crate) fn str_eq(lhs: &str, rhs: &str) -> bool {
    let lhs_bytes = lhs.as_bytes();
    let rhs_bytes = rhs.as_bytes();
    if lhs_bytes.len() != rhs_bytes.len() {
        return false;
    }
    let mut idx = 0usize;
    // LOOP_PROOF: mode=condition; reason=Loop termination is governed by the while condition and exits when it becomes false.;
    while idx < lhs_bytes.len() {
        if lhs_bytes[idx] != rhs_bytes[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// セルの状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellState {
    /// ロード待ち
    Pending,
    /// ロード中
    Loading,
    /// ロード完了、実行可能
    Loaded,
    /// 実行中
    Running,
    /// 停止
    Stopped,
    /// エラー
    Error,
}

/// モジュール統計情報
///
/// ロードされたモジュールのパフォーマンスとリソース使用状況を追跡
#[derive(Debug, Clone, Default)]
pub struct ModuleStats {
    /// ロード時刻（TSCタイムスタンプ）
    pub load_timestamp: u64,
    /// ロードにかかった時間（TSCサイクル）
    pub load_duration_cycles: u64,
    /// シンボル数
    pub symbol_count: usize,
    /// リロケーション適用数
    pub relocation_count: usize,
    /// メモリ使用量（バイト）
    pub memory_usage: usize,
    /// セグメント数
    pub segment_count: usize,
    /// ASLRオフセット
    pub aslr_offset: usize,
    /// W^X違反のチェック回数
    pub wx_check_count: usize,
}

/// ロードされたセルの管理情報
#[derive(Debug)]
pub struct CellRegistry {
    /// セルID -> セル情報のマッピング
    cells: BTreeMap<CellId, CellEntry>,
    /// シンボルテーブル（名前 -> アドレス）
    pub symbol_table: Vec<(String, usize)>,
    /// 次のセルID
    next_id: u64,
}

/// セルID
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellId(u64);

impl CellId {
    pub const KERNEL: CellId = CellId(0);

    pub fn as_u64(&self) -> u64 {
        self.0
    }

    pub fn from_u64(id: u64) -> Self {
        Self(id)
    }
}

/// セルエントリ
#[derive(Debug)]
pub struct CellEntry {
    /// セルID
    pub id: CellId,
    pub(crate) code: alloc::sync::Arc<code::CodeGeneration>,
    pub(crate) runtime: cell_runtime::CellRuntime,
    /// セル名
    pub name: String,
    /// 状態
    pub state: CellState,
    /// ロードされたアドレス範囲
    pub load_address: usize,
    pub load_size: usize,
    /// ヒープに実際に確保した先頭（ASLR補正前）
    pub allocation_base: usize,
    /// ヒープに実際に確保したサイズ（ASLRパディング込み）
    pub allocation_size: usize,
    /// エントリポイント
    pub entry_point: Option<usize>,
    /// エクスポートされたシンボル
    /// (名前, アドレス)
    pub exports: Vec<(String, usize)>,
    /// インポートしているシンボル（依存関係）
    pub imports: Vec<String>,
    /// 依存するセル
    pub dependencies: Vec<CellId>,
    /// Safe Rustのみかどうか
    pub is_safe: bool,
    /// 署名が検証済みかどうか
    pub signature_verified: bool,
    /// 要求ケイパビリティ（マニフェスト由来、0は未指定）
    pub required_caps: u64,
    /// 登録されたドライバ（このセルに依存するドライバ）
    pub registered_drivers: Vec<DriverHandle>,
    /// 割り当てられた Protection Key
    pub pkey: Option<u8>,
    /// モジュール統計情報
    pub stats: ModuleStats,
}

impl Default for CellRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CellRegistry {
    pub const fn new() -> Self {
        Self {
            cells: BTreeMap::new(),
            symbol_table: Vec::new(),
            next_id: 1, // 0はカーネル用
        }
    }

    pub fn register_symbol(&mut self, symbol: String, addr: usize) {
        if self
            .symbol_table
            .iter()
            .any(|(name, _)| str_eq(name.as_str(), symbol.as_str()))
        {
            return;
        }
        self.symbol_table.push((symbol, addr));
    }

    fn unregister_symbol(&mut self, symbol: &str) {
        self.symbol_table
            .retain(|(name, _)| !str_eq(name.as_str(), symbol));
    }

    /// 新しいセルIDを生成
    pub fn allocate_id(&mut self) -> CellId {
        let id = CellId(self.next_id);
        self.next_id += 1;
        id
    }

    /// セルを登録
    pub fn register(&mut self, entry: CellEntry) {
        let is_shadow_staging = entry.name.starts_with("update-")
            || self.cells.values().any(|cell| cell.name == entry.name);
        if !is_shadow_staging {
            for (symbol, addr) in entry.exports.iter() {
                self.register_symbol(symbol.clone(), *addr);
            }
        }
        self.cells.insert(entry.id, entry);
    }

    /// セルを取得
    pub fn get(&self, id: CellId) -> Option<&CellEntry> {
        self.cells.get(&id)
    }

    /// セルを変更
    pub fn get_mut(&mut self, id: CellId) -> Option<&mut CellEntry> {
        self.cells.get_mut(&id)
    }

    /// シンボルを解決
    pub fn resolve_symbol(&self, name: &str) -> Option<usize> {
        if str_eq(name, kernel_api::abi::driver::KERNEL_API_SYMBOL) {
            return Some(crate::driver_registry::kernel_api_v4()
                as *const kernel_api::abi::driver::KernelApiV4
                as usize);
        }

        self.symbol_table
            .iter()
            .find_map(|(symbol, addr)| str_eq(symbol.as_str(), name).then_some(*addr))
    }

    /// Finalization and closed code admission are prerequisites for transferring
    /// allocation ownership out of the registry. Every failure retains the cell.
    fn remove_finalized(&mut self, id: CellId) -> Result<CellEntry, LoadError> {
        let has_dependents = self
            .cells
            .values()
            .any(|cell| cell.dependencies.contains(&id));
        let Entry::Occupied(occupied) = self.cells.entry(id) else {
            return Err(LoadError::CellNotFound);
        };
        let cell = occupied.get();
        if !matches!(cell.runtime, cell_runtime::CellRuntime::Finalized) {
            return Err(LoadError::Finalization(
                kernel_api::resource::domain::CodeFinalizationError::Busy,
            ));
        }
        cell.code
            .close()
            .map_err(|leases| LoadError::CodeBusy { leases })?;
        if !cell.registered_drivers.is_empty() || has_dependents {
            return Err(LoadError::UnresolvedDependency(
                "Cell ownership changed during finalization".into(),
            ));
        }
        // OccupiedEntry keeps the checked entry exclusively borrowed until its
        // removal; no lookup or fallible step follows the ownership transfer.
        let entry = occupied.remove();
        let shadow_involved = entry.name.starts_with("update-")
            || self
                .cells
                .values()
                .any(|cell| cell.name.starts_with("update-"));
        if !shadow_involved {
            for (symbol, _) in &entry.exports {
                self.unregister_symbol(symbol);
            }
        }
        Ok(entry)
    }

    /// 名前でセルを検索
    pub fn find_by_name(&self, name: &str) -> Option<&CellEntry> {
        self.cells.values().find(|c| str_eq(c.name.as_str(), name))
    }

    /// 全セルを列挙
    pub fn all_cells(&self) -> impl Iterator<Item = &CellEntry> {
        self.cells.values()
    }

    /// 特定の状態のセルを列挙
    pub fn cells_by_state(&self, state: CellState) -> impl Iterator<Item = &CellEntry> {
        self.cells.values().filter(move |c| c.state == state)
    }

    /// List all loaded cells (public API for shell)
    pub fn list(&self) -> Vec<ExoCellInfo> {
        self.cells
            .values()
            .map(|c| ExoCellInfo {
                id: c.id,
                name: c.name.clone(),
                base_address: c.load_address as u64,
                size: c.load_size,
                driver_count: c.registered_drivers.len(),
            })
            .collect()
    }
}

/// Public info about a cell for listing (Shell API)
#[derive(Debug, Clone)]
pub struct ExoCellInfo {
    pub id: CellId,
    pub name: String,
    pub base_address: u64,
    pub size: usize,
    pub driver_count: usize,
}

/// グローバルセルレジストリ
static CELL_REGISTRY: PoisonLock<CellRegistry> = PoisonLock::new(CellRegistry::new());

#[cfg(test)]
pub(crate) fn reset_for_tests() {
    let mut registry = CELL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    *registry = CellRegistry::new();
}

/// セルレジストリにアクセス
pub fn with_registry<F, R>(f: F) -> R
where
    F: FnOnce(&CellRegistry) -> R,
{
    f(&CELL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner()))
}

/// セルレジストリを変更
pub fn with_registry_mut<F, R>(f: F) -> R
where
    F: FnOnce(&mut CellRegistry) -> R,
{
    f(&mut CELL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner()))
}

pub(crate) fn record_cell_panic(cell: CellId, domain: crate::domain::DomainId) {
    with_registry(|registry| {
        if let Some(entry) = registry.get(cell) {
            entry.code.record_panic(domain);
        }
    });
}

/// Collects reports outside the cell and drops the loader lock before recovery.
pub(crate) fn take_cell_panics() -> Vec<(CellId, crate::domain::DomainId)> {
    with_registry(|registry| {
        let mut reports = Vec::new();
        for (&cell, entry) in &registry.cells {
            if !entry.code.has_pending_panic() {
                continue;
            }
            if reports.try_reserve(1).is_err() {
                break;
            }
            if let Some(domain) = entry.code.take_panic() {
                reports.push((cell, domain));
            }
        }
        reports
    })
}

/// ロードエラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// ELFフォーマットが不正
    InvalidFormat(String),
    InvalidSections(elf::SectionError),
    /// 署名が無効
    InvalidSignature,
    /// 依存関係が解決できない
    UnresolvedDependency(String),
    /// メモリ割り当て失敗
    OutOfMemory,
    /// unsafeコードが許可されていない
    UnsafeNotAllowed,
    /// すでにロード済み
    AlreadyLoaded,
    /// 【設計書 3.4】ABI非互換
    AbiIncompatible(String),
    AbiMetadataInvalid(type_id::DependencyMetadataError),
    /// ループ境界証明セクションが欠落
    LoopProofMissing,
    /// ループ境界証明セクションが不正
    LoopProofInvalid(String),
    /// セルが見つからない
    CellNotFound,
    ExecutionUnavailable,
    CodeBusy {
        leases: usize,
    },
    DriverOperation(crate::driver_registry::DriverError),
    Finalization(kernel_api::resource::domain::CodeFinalizationError),
    /// リロケーション失敗
    RelocationFailed(String),
    /// セグメント権限エラー（W^X違反など）
    InvalidPermissions(String),
}

impl core::fmt::Display for LoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LoadError::InvalidFormat(msg) => write!(f, "Invalid ELF format: {}", msg),
            LoadError::InvalidSections(error) => write!(f, "Invalid ELF sections: {error}"),
            LoadError::InvalidSignature => write!(f, "Invalid or missing signature"),
            LoadError::UnresolvedDependency(sym) => write!(f, "Unresolved dependency: {}", sym),
            LoadError::OutOfMemory => write!(f, "Out of memory"),
            LoadError::UnsafeNotAllowed => write!(f, "Unsafe code not allowed for this cell"),
            LoadError::AlreadyLoaded => write!(f, "Cell already loaded"),
            LoadError::AbiIncompatible(msg) => write!(f, "ABI incompatibility: {}", msg),
            LoadError::AbiMetadataInvalid(error) => write!(f, "Invalid ABI metadata: {error}"),
            LoadError::LoopProofMissing => {
                write!(f, "Loop proof metadata missing (.rany_loop_proof)")
            }
            LoadError::LoopProofInvalid(msg) => {
                write!(f, "Loop proof metadata invalid: {}", msg)
            }
            LoadError::CellNotFound => write!(f, "Cell not found"),
            LoadError::ExecutionUnavailable => {
                f.write_str("Cell execution context or admission is unavailable")
            }
            LoadError::CodeBusy { leases } => write!(f, "Cell code retained by {leases} leases"),
            LoadError::DriverOperation(cause) => cause.fmt(f),
            LoadError::Finalization(cause) => cause.fmt(f),
            LoadError::RelocationFailed(msg) => write!(f, "Relocation failed: {}", msg),
            LoadError::InvalidPermissions(msg) => write!(f, "Invalid permissions: {}", msg),
        }
    }
}

/// セルをロード（メインAPI）
///
/// # Errors
/// Rejects signature/unsafe policy, malformed or incompatible metadata,
/// unresolved imports and invalid image layout. Allocation or relocation errors
/// prevent registry publication; a partially prepared image has no public CellId.
pub fn load_cell<'a>(
    name: &str,
    elf_data: impl Into<ArtifactBytes<'a>>,
    allow_unsafe: bool,
) -> Result<CellId, LoadError> {
    let elf_data = elf_data.into();
    // 1. 署名の検証
    let signature = signature::extract_signature(elf_data)?;
    if !signature::verify_signature(&signature, || elf_data.hash()) {
        return Err(LoadError::InvalidSignature);
    }

    load_cell_with_flags(
        name,
        elf_data,
        allow_unsafe,
        signature.contains_unsafe,
        true,
        0,
    )
}

fn validate_driver_pack_manifest(
    manifest: &driver_pack::DriverManifestV1,
) -> Result<(), LoadError> {
    let driver_abi = manifest.driver_abi_version as u64;
    if driver_abi != kernel_api::abi::driver::DRIVER_ABI_VERSION {
        return Err(LoadError::AbiIncompatible(
            "Driver ABI version mismatch".into(),
        ));
    }

    if manifest.kernel_api_min_version > kernel_api::abi::driver::KERNEL_API_ABI_VERSION {
        return Err(LoadError::AbiIncompatible(
            "Kernel API ABI version too old".into(),
        ));
    }

    Ok(())
}

fn load_driver_pack_cell(
    name: &str,
    pack_data: ArtifactBytes<'_>,
    allow_unsafe: bool,
) -> Result<CellId, LoadError> {
    let pack = driver_pack::parse_driver_pack(pack_data)?;
    let signature_verified = driver_pack::verify_driver_pack(&pack)?;
    if !signature_verified {
        return Err(LoadError::InvalidSignature);
    }
    validate_driver_pack_manifest(&pack.manifest)?;

    let manifest_name = pack.manifest.name_str();
    let driver_name = if manifest_name.is_empty() {
        name
    } else {
        manifest_name
    };

    load_cell_with_flags(
        driver_name,
        pack.elf,
        allow_unsafe,
        pack.manifest.contains_unsafe(),
        signature_verified,
        pack.manifest.required_caps,
    )
}

/// Load a driver artifact as a Cell without registering the driver yet.
///
/// This preserves the DriverDomain lifecycle split between load and start while
/// still accepting packaged driver artifacts staged from boot artifacts or PCI
/// probing.
pub(crate) fn load_driver_artifact_cell<'a>(
    name: &str,
    data: impl Into<ArtifactBytes<'a>>,
    allow_unsafe: bool,
) -> Result<CellId, LoadError> {
    let data = data.into();
    if driver_pack::is_driver_pack(data) {
        load_driver_pack_cell(name, data, allow_unsafe)
    } else {
        load_cell(name, data, allow_unsafe)
    }
}

/// Validate ABI requirements and loop proof before allocating executable memory.
fn validate_cell_requirements(name: &str, loader: &elf::ElfLoader<'_>) -> Result<(), LoadError> {
    let dependencies = type_id::extract_type_ids(loader).map_err(|error| match error {
        type_id::DependencyMetadataError::OutOfMemory => LoadError::OutOfMemory,
        error => LoadError::AbiMetadataInvalid(error),
    })?;
    if let Some(deps) = dependencies {
        if let Err(e) = type_id::verify_cell_dependencies(&deps) {
            log::info!(
                "[Loader] Type ID verification failed for '{}': {}\n",
                name,
                e
            );
            return Err(LoadError::AbiIncompatible(alloc::format!("{}", e)));
        }
        log::info!("[Loader] Type ID verified for '{}'\n", name);
    }

    match loop_proof::verify_loop_proof_metadata(loader) {
        Ok(meta) => {
            log::info!(
                "[Loader] Loop proof verified for '{}' (version={}, flags={})\n",
                name,
                meta.version,
                meta.policy_flags
            );
        }
        Err(loop_proof::LoopProofError::MissingSection) => {
            log::warn!(
                "[Loader] Missing loop proof metadata for '{}': {}\n",
                name,
                loop_proof::LOOP_PROOF_SECTION_NAME
            );
            return Err(LoadError::LoopProofMissing);
        }
        Err(e) => {
            log::warn!(
                "[Loader] Invalid loop proof metadata for '{}': {}\n",
                name,
                e
            );
            return Err(LoadError::LoopProofInvalid(alloc::format!("{}", e)));
        }
    }
    Ok(())
}

fn copy_loader_name(source: &str) -> Result<String, LoadError> {
    let mut name = String::new();
    name.try_reserve_exact(source.len())
        .map_err(|_| LoadError::OutOfMemory)?;
    name.push_str(source);
    Ok(name)
}

fn prepare_import_names(imports: Vec<Cow<'_, str>>) -> Result<Vec<String>, LoadError> {
    let mut names = Vec::new();
    names
        .try_reserve_exact(imports.len())
        .map_err(|_| LoadError::OutOfMemory)?;
    // LOOP_PROOF: mode=bounded; reason=Each parsed import is consumed once from the finite list.;
    for import in imports {
        let name = match import {
            Cow::Owned(name) => name,
            Cow::Borrowed(source) => copy_loader_name(source)?,
        };
        names.push(name);
    }
    Ok(names)
}

fn prepare_initial_driver_handles(
    exports: &[(Cow<'_, str>, u64)],
) -> Result<Vec<DriverHandle>, LoadError> {
    let mut handles = Vec::new();
    // These symbols are alternatives for one initial registration. Prepare its
    // record before mapping, without choosing or validating an entry point.
    if exports.iter().any(|(name, _)| {
        str_eq(name.as_ref(), DRIVER_EXPORTS_SYMBOL) || str_eq(name.as_ref(), DRIVER_ENTRY_SYMBOL)
    }) {
        handles
            .try_reserve_exact(1)
            .map_err(|_| LoadError::OutOfMemory)?;
    }
    Ok(handles)
}

fn load_cell_with_flags<'a>(
    name: &str,
    elf_data: impl Into<ArtifactBytes<'a>>,
    allow_unsafe: bool,
    contains_unsafe: bool,
    signature_verified: bool,
    required_caps: u64,
) -> Result<CellId, LoadError> {
    if !signature_verified {
        return Err(LoadError::InvalidSignature);
    }
    if !allow_unsafe && contains_unsafe {
        return Err(LoadError::UnsafeNotAllowed);
    }
    let loader = elf::ElfLoader::new(elf_data)?;
    validate_cell_requirements(name, &loader)?;
    let cell_info = loader.parse()?;

    for import in &cell_info.imports {
        if with_registry(|r| r.resolve_symbol(import.as_ref())).is_none() {
            return Err(LoadError::UnresolvedDependency((*import).to_string()));
        }
    }

    let generation = alloc::sync::Arc::try_new(code::CodeGeneration::new())
        .map_err(|_| LoadError::OutOfMemory)?;
    // Mapping only needs the segment plan. Own the resolved names before
    // acquiring image resources or publishing anything in the registry.
    let imports = prepare_import_names(cell_info.imports)?;
    let name = copy_loader_name(name)?;
    let registered_drivers = prepare_initial_driver_handles(&cell_info.exports)?;
    let cell_info = CellInfo {
        imports: Vec::new(),
        ..cell_info
    };
    let loaded = loader.load(&cell_info)?;

    let resolver = |s: &str| with_registry(|r| r.resolve_symbol(s));
    loader.relocate(&loaded, resolver)?;

    let id = with_registry_mut(|r| {
        let id = r.allocate_id();
        let exports = cell_info
            .exports
            .iter()
            .map(|(n, v)| (n.to_string(), loaded.base_address + *v as usize))
            .collect();
        let entry = CellEntry {
            id,
            code: generation,
            runtime: cell_runtime::CellRuntime::Uninitialized,
            name,
            state: CellState::Loaded,
            load_address: loaded.base_address,
            load_size: loaded.size,
            allocation_base: loaded.allocation_base,
            allocation_size: loaded.allocation_size,
            entry_point: loaded.entry_point,
            exports,
            imports,
            dependencies: Vec::new(),
            is_safe: !contains_unsafe,
            signature_verified,
            required_caps,
            registered_drivers,
            pkey: loaded.pkey,
            stats: ModuleStats {
                memory_usage: loaded.size,
                segment_count: cell_info.segments.len(),
                symbol_count: cell_info.exports.len(),
                ..Default::default()
            },
        };
        r.register(entry);
        id
    });

    Ok(id)
}

/// Record a driver handle in the cell's registry entry.
fn record_driver_handle(cell_id: CellId, handle: DriverHandle) {
    with_registry_mut(|r| {
        if let Some(entry) = r.get_mut(cell_id) {
            entry.registered_drivers.push(handle);
            log::info!(
                "[Loader] Driver registered: {:?} for cell {:?}\n",
                handle,
                cell_id.as_u64()
            );
        }
    });
}

pub(crate) fn register_driver_from_cell_with_context(
    cell_id: CellId,
    ctx: AbiDriverContext,
    owner: crate::domain::DomainId,
) -> Result<DriverHandle, LoadError> {
    let _code_scope = crate::task::enter_cell_domain(owner, cell_id)
        .map_err(|_| LoadError::ExecutionUnavailable)?;
    crate::io::log::early_print("[LDR] regdrv: begin\n");
    let exports_addr = with_registry(|r| {
        let cell = r.get(cell_id)?;
        cell.exports
            .iter()
            .find(|(n, _)| str_eq(n.as_str(), DRIVER_EXPORTS_SYMBOL))
            .map(|(_, addr)| *addr)
    });

    if let Some(addr) = exports_addr {
        crate::io::log::early_print("[LDR] regdrv: exports path\n");
        let exports_ptr = addr as *const DriverExportsV1;
        match register_exports_driver_owned_with_context(exports_ptr, ctx, owner) {
            Ok(handle) => {
                crate::io::log::early_print("[LDR] regdrv: exports registered\n");
                record_driver_handle(cell_id, handle);
                return Ok(handle);
            }
            Err(cause) => return Err(LoadError::DriverOperation(cause)),
        }
    }

    let entry_addr = with_registry(|r| {
        let cell = r.get(cell_id)?;
        cell.exports
            .iter()
            .find(|(n, _)| str_eq(n.as_str(), DRIVER_ENTRY_SYMBOL))
            .map(|(_, addr)| *addr)
    });

    let entry_addr = match entry_addr {
        Some(a) => a,
        None => {
            return Err(LoadError::InvalidFormat(
                "Driver entry symbol not found".into(),
            ));
        }
    };
    crate::io::log::early_print("[LDR] regdrv: abi path\n");

    let entry_fn: kernel_api::abi::driver::DriverEntryFn =
        unsafe { core::mem::transmute(entry_addr) };

    match register_abi_driver_owned_with_context(entry_fn, ctx, owner) {
        Ok(handle) => {
            crate::io::log::early_print("[LDR] regdrv: abi registered\n");
            record_driver_handle(cell_id, handle);
            Ok(handle)
        }
        Err(cause) => Err(LoadError::DriverOperation(cause)),
    }
}

/// セルをアンロード
pub(crate) fn acquire_code_lease(id: CellId) -> Option<code::CodeLease> {
    with_registry(|registry| registry.get(id)?.code.acquire(id))
}

/// Closes admission under the registry lock. Busy retains the entry, symbols,
/// mappings and protection key; the caller may retry after existing leases end.
///
/// # Errors
/// Rejects the kernel cell, unknown cells and active dependents or drivers.
/// Finalization or code leases may keep an admitted cell busy; those failures
/// retain its resources, and retry continues after their owners finish.
pub fn unload_cell(id: CellId) -> Result<(), LoadError> {
    if id == CellId::KERNEL {
        return Err(LoadError::InvalidFormat(
            "kernel cell cannot be unloaded".into(),
        ));
    }
    with_registry(|registry| {
        if registry
            .all_cells()
            .any(|cell| cell.dependencies.contains(&id))
        {
            return Err(LoadError::UnresolvedDependency(
                "Cell has active dependents".into(),
            ));
        }
        let cell = registry.get(id).ok_or(LoadError::CellNotFound)?;
        if !cell.registered_drivers.is_empty() {
            return Err(LoadError::UnresolvedDependency(
                "Cell has registered drivers".into(),
            ));
        }
        Ok(())
    })?;
    cell_runtime::finalize(id).map_err(LoadError::Finalization)?;
    let entry = with_registry_mut(|registry| registry.remove_finalized(id))?;
    let CellEntry {
        load_address,
        load_size,
        allocation_base,
        allocation_size,
        pkey: pkey_opt,
        ..
    } = entry;

    if let Some(_pk) = pkey_opt {
        #[cfg(any(feature = "pkey_integration_test", not(any(test, feature = "bench"))))]
        crate::security::mpk::free_protection_key(_pk);
    }

    let dealloc_base = if allocation_base != 0 {
        allocation_base
    } else {
        load_address
    };
    let dealloc_size = if allocation_size != 0 {
        allocation_size
    } else {
        load_size
    };

    if dealloc_base != 0 && dealloc_size > 0 {
        unsafe {
            use alloc::alloc::{Layout, dealloc};
            let layout = Layout::from_size_align_unchecked(dealloc_size, 4096);
            dealloc(dealloc_base as *mut u8, layout);
            log::debug!(
                "[Loader] Deallocated {} bytes at {:#x} for cell {:?} (runtime base {:#x})",
                dealloc_size,
                dealloc_base,
                id.as_u64(),
                load_address
            );
        }
    }

    Ok(())
}

/// Unload a registered driver by handle.
pub(crate) fn unload_driver(handle: DriverHandle) -> Result<(), LoadError> {
    crate::driver_registry::unregister_driver(handle).map_err(LoadError::DriverOperation)?;

    let mut found = false;
    with_registry_mut(|r| {
        for entry in r.cells.values_mut() {
            if let Some(pos) = entry.registered_drivers.iter().position(|h| *h == handle) {
                entry.registered_drivers.remove(pos);
                found = true;
                log::info!(
                    "[Loader] Removed driver handle {:?} from cell {}\n",
                    handle,
                    entry.id.as_u64()
                );
                break;
            }
        }
    });

    if !found {
        return Err(LoadError::InvalidFormat(
            "Driver handle not found in any cell".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ELF_BYTES: &[u8] = b"\x7fELFdriver-pack-test";

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn import_names_outlive_borrows_and_reuse_owned_storage() {
        let source = String::from("仮想NIC");
        let owned = String::from("clock_ticks");
        let storage = owned.as_ptr();
        let imports = alloc::vec![Cow::Borrowed(source.as_str()), Cow::Owned(owned)];
        let names = prepare_import_names(imports).expect("prepare import names");
        drop(source);

        assert_eq!(names, ["仮想NIC", "clock_ticks"]);
        assert_eq!(names[1].as_ptr(), storage);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn loader_name_copy_preserves_utf8_prefix_and_empty_name() {
        let source = String::from("update-仮想NIC");
        let name = copy_loader_name(&source).expect("copy cell name");
        drop(source);

        assert_eq!(name, "update-仮想NIC");
        assert_eq!(copy_loader_name("").expect("empty name"), "");
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn initial_driver_handles_reserve_only_for_exact_entry_names() {
        let unrelated = [
            (Cow::Borrowed("DRIVER_EXPORTS_EXTRA"), 1),
            (Cow::Borrowed("_exorust_driver_entry_extra"), 2),
        ];
        for symbols in [&unrelated[..0], &unrelated[..]] {
            let handles = prepare_initial_driver_handles(symbols).expect("non-driver cell");
            assert_eq!(handles.capacity(), 0);
        }

        let exports = [
            (Cow::Borrowed(DRIVER_ENTRY_SYMBOL), 1),
            (Cow::Owned(String::from(DRIVER_EXPORTS_SYMBOL)), 2),
            (Cow::Borrowed(DRIVER_ENTRY_SYMBOL), 3),
        ];
        for symbols in [&exports[..1], &exports[1..2], &exports[..]] {
            let mut handles = prepare_initial_driver_handles(symbols).expect("driver cell");
            assert!(handles.is_empty());
            let capacity = handles.capacity();
            assert!(capacity >= 1);
            let storage = handles.as_ptr();
            handles.push(DriverHandle::from_index(7));
            assert_eq!(handles.capacity(), capacity);
            assert_eq!(handles.as_ptr(), storage);
        }
    }

    fn registry_snapshot() -> (usize, usize) {
        with_registry(|r| (r.all_cells().count(), r.symbol_table.len()))
    }

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn align_up(value: usize, align: usize) -> usize {
        (value + (align - 1)) & !(align - 1)
    }

    fn build_test_elf(loop_proof_section: Option<(&str, &[u8])>) -> Vec<u8> {
        const ELF_HEADER_SIZE: usize = 64;
        const SECTION_HEADER_SIZE: usize = 64;

        let mut shstrtab = Vec::new();
        shstrtab.push(0);
        let shstrtab_name_offset = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab");
        shstrtab.push(0);

        let (section_name, payload) = loop_proof_section.unwrap_or((".dummy", b"dummy"));
        let section_name_offset = shstrtab.len() as u32;
        shstrtab.extend_from_slice(section_name.as_bytes());
        shstrtab.push(0);

        let mut cursor = ELF_HEADER_SIZE;
        let payload_offset = align_up(cursor, 8);
        cursor = payload_offset + payload.len();
        let shstrtab_offset = align_up(cursor, 8);
        cursor = shstrtab_offset + shstrtab.len();
        let section_table_offset = align_up(cursor, 8);

        let section_count = 3usize;
        let total_size = section_table_offset + section_count * SECTION_HEADER_SIZE;
        let mut elf = vec![0u8; total_size];

        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELF64
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        write_u16(&mut elf, 0x10, 1); // ET_REL
        write_u16(&mut elf, 0x12, 0x3E); // x86_64
        write_u32(&mut elf, 0x14, 1); // EV_CURRENT
        write_u16(&mut elf, 0x34, ELF_HEADER_SIZE as u16);
        write_u64(&mut elf, 0x28, section_table_offset as u64);
        write_u16(&mut elf, 0x3A, SECTION_HEADER_SIZE as u16);
        write_u16(&mut elf, 0x3C, section_count as u16);
        write_u16(&mut elf, 0x3E, 1); // shstrtab index

        elf[payload_offset..payload_offset + payload.len()].copy_from_slice(payload);
        elf[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(&shstrtab);

        // Section #1: .shstrtab
        let sh1 = section_table_offset + SECTION_HEADER_SIZE;
        write_u32(&mut elf, sh1, shstrtab_name_offset);
        write_u32(&mut elf, sh1 + 0x04, 3); // SHT_STRTAB
        write_u64(&mut elf, sh1 + 0x18, shstrtab_offset as u64);
        write_u64(&mut elf, sh1 + 0x20, shstrtab.len() as u64);

        // Section #2: payload section
        let sh2 = section_table_offset + 2 * SECTION_HEADER_SIZE;
        write_u32(&mut elf, sh2, section_name_offset);
        write_u32(&mut elf, sh2 + 0x04, 1); // SHT_PROGBITS
        write_u64(&mut elf, sh2 + 0x18, payload_offset as u64);
        write_u64(&mut elf, sh2 + 0x20, payload.len() as u64);

        elf
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn malformed_abi_metadata_prevents_cell_admission() {
        let elf = build_test_elf(Some((".rany_type_id", b"RTID\x01\0\0\0\x01\0\0\0")));
        let loader = ElfLoader::new(&elf).unwrap();
        assert!(matches!(
            validate_cell_requirements("invalid", &loader),
            Err(LoadError::AbiMetadataInvalid(
                type_id::DependencyMetadataError::Truncated
            ))
        ));
        let empty = build_test_elf(Some((".rany_type_id", b"RTID\x01\0\0\0\0\0\0\0")));
        let loader = ElfLoader::new(&empty).unwrap();
        assert!(
            type_id::extract_type_ids(&loader)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            validate_cell_requirements("empty", &loader),
            Err(LoadError::LoopProofMissing)
        ));
        let absent = build_test_elf(None);
        assert!(
            type_id::extract_type_ids(&ElfLoader::new(&absent).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn metadata_section_reads_allow_unaligned_artifacts_and_byte_names() {
        let mut elf = build_test_elf(Some((".metadata", b"payload")));
        let table = u64::from_le_bytes(elf[0x28..0x30].try_into().unwrap()) as usize;
        let names = u64::from_le_bytes(
            elf[table + 64 + 0x18..table + 64 + 0x20]
                .try_into()
                .unwrap(),
        ) as usize;
        // ELF names are byte strings; an unrelated non-UTF8 name is valid.
        elf[names + 1] = 0xff;
        let mut unaligned = vec![0];
        unaligned.extend_from_slice(&elf);
        let loader = ElfLoader::new(&unaligned[1..]).unwrap();
        let section = loader
            .section_data(b".metadata")
            .unwrap()
            .expect("metadata");
        assert!(section.same_bytes(b"payload"));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn artifact_parser_reads_split_records_from_the_snapshot() {
        use crate::fs::{AsyncInode, AsyncMemoryInode, FileMode, Inode, MemoryInode, PAGE_SIZE};
        let elf = build_test_elf(Some((".metadata", b"payload")));
        let inode = alloc::sync::Arc::new(MemoryInode::new_file(1, FileMode::DEFAULT_FILE));
        let base = PAGE_SIZE - 9;
        inode
            .write(base as u64, &elf)
            .expect("write split ELF header");
        let wrapper = AsyncMemoryInode::new(inode.clone());
        let mut read = wrapper.read_zero_copy(base as u64, elf.len());
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let core::task::Poll::Ready(Ok(snapshot)) = read.as_mut().poll(&mut cx) else {
            panic!("MemFS completes its page snapshot immediately");
        };
        let artifact = ArtifactBytes::from(&snapshot);
        let first = inode.get_page(0).expect("file page");
        assert_eq!(
            artifact.chunks().next().unwrap().as_ptr(),
            first[base..].as_ptr()
        );
        inode.truncate(0).expect("truncate after snapshot");
        assert_eq!(artifact.hash(), crate::crypto::sha256::compute(&elf));
        let loader = ElfLoader::new(artifact).expect("split ELF header");
        let section = loader
            .section_data(b".metadata")
            .expect("valid sections")
            .expect("metadata");
        assert!(section.same_bytes(b"payload"));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn metadata_section_rejects_duplicate_names_and_unbacked_contents() {
        let mut elf = build_test_elf(Some((".metadata", b"payload")));
        let table = u64::from_le_bytes(elf[0x28..0x30].try_into().unwrap()) as usize;
        let payload_header = table + 128;
        write_u32(&mut elf, payload_header + 4, 8); // SHT_NOBITS has no file bytes.
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::NoFileData(2))
        ));
        write_u32(&mut elf, payload_header + 4, 1);
        let duplicate = elf[payload_header..payload_header + 64].to_vec();
        elf.extend_from_slice(&duplicate);
        write_u16(&mut elf, 0x3c, 4);
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::DuplicateName)
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn metadata_section_bounds_do_not_turn_corruption_into_absence() {
        let original = build_test_elf(Some((".metadata", b"payload")));
        let table = u64::from_le_bytes(original[0x28..0x30].try_into().unwrap()) as usize;
        let mut elf = original.clone();
        write_u64(&mut elf, 0x28, u64::MAX);
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::InvalidTable)
        ));
        elf.copy_from_slice(&original);
        write_u64(&mut elf, table + 128 + 0x18, u64::MAX);
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::InvalidData(2))
        ));
        elf.copy_from_slice(&original);
        write_u32(&mut elf, table + 128, u32::MAX);
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::InvalidName(2))
        ));
        elf.copy_from_slice(&original);
        let names_size = u64::from_le_bytes(
            elf[table + 64 + 0x20..table + 64 + 0x28]
                .try_into()
                .unwrap(),
        );
        write_u64(&mut elf, table + 64 + 0x20, names_size - 1);
        assert!(matches!(
            ElfLoader::new(&elf).unwrap().section_data(b".metadata"),
            Err(elf::SectionError::InvalidStringTable)
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn load_driver_pack_rejects_too_new_kernel_api_version() {
        let pack = driver_pack::build_unsigned_driver_pack(
            "test_driver",
            TEST_ELF_BYTES,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION + 1,
        );
        let before = registry_snapshot();

        match load_driver_pack_cell("test_driver", (&pack).into(), true) {
            Err(LoadError::AbiIncompatible(message))
                if signature::unsigned_artifacts_admitted_by_policy() =>
            {
                assert!(str_eq(message.as_str(), "Kernel API ABI version too old"));
            }
            Err(LoadError::InvalidSignature)
                if !signature::unsigned_artifacts_admitted_by_policy() => {}
            other => panic!("expected Kernel API ABI version rejection, got {:?}", other),
        }

        assert_eq!(registry_snapshot(), before);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn artifact_cell_path_rejects_too_new_kernel_api_version() {
        let pack = driver_pack::build_unsigned_driver_pack(
            "test_driver",
            TEST_ELF_BYTES,
            kernel_api::abi::driver::KERNEL_API_ABI_VERSION + 1,
        );
        let before = registry_snapshot();

        match load_driver_artifact_cell("test_driver", &pack, true) {
            Err(LoadError::AbiIncompatible(message))
                if signature::unsigned_artifacts_admitted_by_policy() =>
            {
                assert!(str_eq(message.as_str(), "Kernel API ABI version too old"));
            }
            Err(LoadError::InvalidSignature)
                if !signature::unsigned_artifacts_admitted_by_policy() => {}
            other => panic!("expected Kernel API ABI version rejection, got {:?}", other),
        }

        assert_eq!(registry_snapshot(), before);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn validate_requirements_rejects_missing_loop_proof_section() {
        let elf = build_test_elf(None);
        let err = validate_cell_requirements(
            "test-cell",
            &ElfLoader::new(&elf).expect("valid ELF header"),
        )
        .expect_err("missing loop proof must be rejected");
        assert!(matches!(err, LoadError::LoopProofMissing));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn validate_requirements_rejects_invalid_loop_proof_section() {
        let bad = [b'R', b'L', b'X', b'P', 1, 0, 0, 0, 0, 0, 0, 0];
        let elf = build_test_elf(Some((loop_proof::LOOP_PROOF_SECTION_NAME, &bad)));
        let err = validate_cell_requirements(
            "test-cell",
            &ElfLoader::new(&elf).expect("valid ELF header"),
        )
        .expect_err("invalid loop proof must be rejected");
        assert!(matches!(err, LoadError::LoopProofInvalid(_)));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn validate_requirements_accepts_valid_loop_proof_section() {
        let good = [b'R', b'L', b'O', b'P', 1, 0, 0, 0, 0, 0, 0, 0];
        let elf = build_test_elf(Some((loop_proof::LOOP_PROOF_SECTION_NAME, &good)));
        validate_cell_requirements(
            "test-cell",
            &ElfLoader::new(&elf).expect("valid ELF header"),
        )
        .expect("valid loop proof should pass");
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn load_cell_with_flags_rejects_missing_loop_proof_section() {
        let elf = build_test_elf(None);
        let before = registry_snapshot();
        let err = load_cell_with_flags("test-cell", &elf, true, false, true, 0)
            .expect_err("cell load path must reject missing loop proof");
        assert!(matches!(err, LoadError::LoopProofMissing));
        assert_eq!(registry_snapshot(), before);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn load_cell_with_flags_rejects_unverified_signature() {
        let elf = build_test_elf(None);
        let before = registry_snapshot();
        let err = load_cell_with_flags("test-cell", &elf, true, false, false, 0)
            .expect_err("cell load path must reject an unverified signature");
        assert!(matches!(err, LoadError::InvalidSignature));
        assert_eq!(registry_snapshot(), before);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn load_cell_rejects_malformed_signature_without_mutating_registry() {
        let elf = build_test_elf(Some((".exorust_sig", b"bad-signature")));
        let before = registry_snapshot();
        let err = load_cell("unsigned-cell", &elf, true)
            .expect_err("malformed signature section must be rejected before registration");
        assert!(matches!(err, LoadError::InvalidSignature));
        assert_eq!(registry_snapshot(), before);
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn signature_extraction_distinguishes_absence_from_table_corruption() {
        let mut elf = build_test_elf(None);
        assert!(
            signature::extract_signature(&elf)
                .unwrap()
                .is_dev_signature()
        );
        write_u64(&mut elf, 0x28, u64::MAX);
        assert!(matches!(
            signature::extract_signature(&elf),
            Err(LoadError::InvalidSections(elf::SectionError::InvalidTable))
        ));
    }

    #[cfg_attr(all(test, any(feature = "std", target_os = "linux")), test)]
    #[cfg_attr(all(test, not(any(feature = "std", target_os = "linux"))), test_case)]
    fn signature_extraction_requires_unique_file_backed_contents() {
        let mut elf = build_test_elf(Some((".exorust_sig", b"signature")));
        let table = u64::from_le_bytes(elf[0x28..0x30].try_into().unwrap()) as usize;
        let signature_header = table + 128;
        write_u32(&mut elf, signature_header + 4, 8);
        assert!(matches!(
            signature::extract_signature(&elf),
            Err(LoadError::InvalidSections(elf::SectionError::NoFileData(2)))
        ));
        write_u32(&mut elf, signature_header + 4, 1);
        let duplicate = elf[signature_header..signature_header + 64].to_vec();
        elf.extend_from_slice(&duplicate);
        write_u16(&mut elf, 0x3c, 4);
        assert!(matches!(
            signature::extract_signature(&elf),
            Err(LoadError::InvalidSections(elf::SectionError::DuplicateName))
        ));
    }
}
