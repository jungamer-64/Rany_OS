// ============================================================================
// kernel_api/src/driver.rs - Driver Trait Definition
// ============================================================================
//!
//! # Driver Interface
//!
//! This module defines the `Driver` trait that all driver cells must implement.
//! It provides a unified interface for driver lifecycle management,
//! enabling future hot-swap capabilities and dynamic driver loading.
//!
//! ## Design Rationale
//!
//! - **Uniform Interface**: All drivers expose the same lifecycle methods
//! - **Capability-Based**: Drivers request capabilities during probe
//! - **Hot-Swap Ready**: Clean start/stop semantics for dynamic loading
//! - **Zero-Copy Friendly**: Uses references where possible

use crate::abi::driver::DriverContext;
use crate::error::KapiResult;
use crate::provider::ProviderDescriptorV1;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

/// Serialized driver state carried across live updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStateBlob {
    pub version: u32,
    pub bytes: Vec<u8>,
}

impl DriverStateBlob {
    pub fn new(version: u32, bytes: Vec<u8>) -> Self {
        Self { version, bytes }
    }
}

// ============================================================================
// Driver Trait
// ============================================================================

/// すべてのドライバ（セル）が実装すべきトレイト
///
/// ドライバのライフサイクル管理を統一化し、
/// 将来のホットスワップ機能の基盤を提供する。
///
/// ## ライフサイクル
///
/// ```text
/// ┌─────────────────────────────────────────────────────┐
/// │                  Driver Lifecycle                    │
/// │                                                      │
/// │   ┌─────────┐    probe()     ┌──────────┐          │
/// │   │ Created │ ───────────── ▶│ Probed   │          │
/// │   └─────────┘                └──────────┘          │
/// │                                   │                 │
/// │                              start()               │
/// │                                   ▼                 │
/// │                              ┌──────────┐          │
/// │                              │ Running  │          │
/// │                              └──────────┘          │
/// │                                   │                 │
/// │                              stop()                │
/// │                                   ▼                 │
/// │                              ┌──────────┐          │
/// │                              │ Stopped  │          │
/// │                              └──────────┘          │
/// └─────────────────────────────────────────────────────┘
/// ```
/// Lifecycle mutation is serialized by the service host. A driver can move
/// between hosts at a completed call boundary, but its DMA owners need not allow
/// concurrent shared access to their state.
pub trait Driver: Send {
    /// ドライバ名（デバッグ・ログ用）
    ///
    /// 人間が読みやすい識別子を返す。
    fn name(&self) -> &str;

    /// ドライバのバージョン
    fn version(&self) -> DriverVersion {
        DriverVersion::new(0, 1, 0)
    }

    /// ドライバの種類
    fn driver_type(&self) -> DriverType;

    /// デバイスプローブ（初期化）
    ///
    /// デバイスの検出と初期設定を行う。
    /// 必要なケイパビリティの要求もここで行う。
    ///
    /// # Returns
    /// - `Ok(())` - プローブ成功、ドライバ使用可能
    /// - `Err(KapiError)` - プローブ失敗、ドライバは使用不可
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn probe(&mut self) -> KapiResult<()>;

    /// ドライバを開始
    ///
    /// probe() 成功後に呼ばれる。
    /// 割り込みハンドラの登録やポーリング開始など。
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn start(&mut self) -> KapiResult<()> {
        // デフォルト実装: 何もしない
        Ok(())
    }

    /// ドライバを停止
    ///
    /// ホットスワップやシャットダウン時に呼ばれる。
    /// リソースの解放、割り込みの無効化など。
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn stop(&mut self) -> KapiResult<()> {
        // デフォルト実装: 何もしない
        Ok(())
    }

    /// ドライバを削除/アンレジスター
    ///
    /// ドライバのリソース解放や、ホットアンロード時のクリーンアップを行う。
    /// デフォルトでは何もしない（`Ok(())` を返す）。
    /// # Errors
    ///
    /// Returns an error if the resource is invalid, still in use, or cannot be released.
    fn remove(&mut self) -> KapiResult<()> {
        Ok(())
    }

    /// Optional non-ISR interrupt entrypoint.
    ///
    /// The framework invokes this from a relay task, never directly from ISR
    /// context. `irq` is the vector number returned by the kernel MSI/MSI-X
    /// allocator.
    fn handle_irq(&mut self, _irq: u32) -> bool {
        false
    }

    /// Indicates whether this driver exposes a relay-safe IRQ entrypoint.
    fn has_irq_handler(&self) -> bool {
        false
    }

    /// ドライバがサポートするデバイス情報
    fn supported_devices(&self) -> &[DeviceId] {
        &[]
    }

    /// Driver-provided runtime capability descriptors exposed after start.
    fn provider_descriptors(&self) -> &[ProviderDescriptorV1] {
        &[]
    }

    /// Return the live ABI driver context when this driver is backed by the
    /// stable `DriverContext` ABI.
    fn abi_context(&self) -> Option<DriverContext> {
        None
    }

    /// Export driver-managed state for live update.
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn export_live_state(&self) -> KapiResult<Option<DriverStateBlob>> {
        Ok(None)
    }

    /// Import previously exported state into a freshly loaded driver.
    /// The caller retains its snapshot for rollback and incomplete import retries.
    /// # Errors
    ///
    /// Returns an error if the request is invalid, required resources are unavailable, or the operation fails.
    fn import_live_state(&mut self, _state: &DriverStateBlob) -> KapiResult<()> {
        Ok(())
    }
}

// ============================================================================
// Async Driver Trait
// ============================================================================

/// Retained IRQ responsibility independent of the lifecycle's mutable driver
/// borrow. Relay calls run on ordinary tasks and must finish a bounded batch.
/// Shared resources remain owned until stop has ended both DMA and callbacks.
/// Stop serializes against source access. A relay holding an unpublished
/// source must observe stopped state before touching retired device resources.
pub trait DriverIrqSource: Send + Sync {
    fn handle_irq(&self, vector: u32) -> bool;
}

/// Acquire an existing IRQ resource from a driver at a lifecycle boundary.
pub type DriverIrqSourceAcquire<T> = fn(&T) -> Option<Arc<dyn DriverIrqSource>>;

/// 非同期ドライバ（セル）のためのトレイト
///
/// `Driver`トレイトの非同期版であり、`async/await`構文を利用して
/// 初期化処理やデバイス操作を行うことができる。
///
/// # Async-First Design
/// RanyOSは非同期中心主義を採用しているため、長時間かかる初期化処理（ハードウェア待ちなど）は
/// 必ず非同期で行う必要がある。
///
/// A service host owns the instance and an operation's copied context while
/// awaiting its future. The context's `driver_data` belongs to that host and
/// must not be repurposed by the driver. Stop/remove success acknowledges that
/// all device access and deferred callbacks have ended; an incomplete operation
/// returns `Busy` and retains its resources for an explicit retry.
pub trait AsyncDriver: Send + 'static {
    /// Acquire this type's optional IRQ resource at a lifecycle boundary.
    /// The source owns the resources it accesses and may be called while the
    /// driver instance is mutably borrowed by an operation Future. Returning
    /// None means that those resources are not yet published or are stopped.
    /// Acquisition clones an existing owner; resource admission belongs to the
    /// lifecycle operation and cannot fail silently at this boundary.
    const IRQ_SOURCE: Option<DriverIrqSourceAcquire<Self>> = None;

    /// ドライバ名
    fn name(&self) -> &str;

    /// ドライバのバージョン
    fn version(&self) -> DriverVersion {
        DriverVersion::new(0, 1, 0)
    }

    /// ドライバの種類
    fn driver_type(&self) -> DriverType;

    /// 非同期プローブ
    ///
    /// デバイスの初期化を行う。
    fn probe(&mut self, ctx: &mut DriverContext) -> impl Future<Output = KapiResult<()>> + Send;

    /// 非同期開始
    ///
    /// 割り込み待ち受けやバックグラウンドタスクの起動を行う。
    /// `kernel_api::service::kernel::instance().spawn(future, options)` を使用してタスクを生成できる。
    fn start(&mut self) -> impl Future<Output = KapiResult<()>> + Send {
        core::future::ready(Ok(()))
    }

    /// 非同期停止
    fn stop(&mut self) -> impl Future<Output = KapiResult<()>> + Send {
        core::future::ready(Ok(()))
    }

    /// 非同期削除
    fn remove(&mut self) -> impl Future<Output = KapiResult<()>> + Send {
        core::future::ready(Ok(()))
    }

    /// サポートするデバイス
    fn supported_devices(&self) -> &[DeviceId] {
        &[]
    }

    /// Driver-provided runtime capability descriptors exposed after start.
    fn provider_descriptors(&self) -> &[ProviderDescriptorV1] {
        &[]
    }
}

// ============================================================================
// Driver Types and Metadata
// ============================================================================

/// ドライバのバージョン情報
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl DriverVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl core::fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// ドライバの種類
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverType {
    /// PCIデバイスドライバ
    Pci,
    /// USBデバイスドライバ
    Usb,
    /// ブロックデバイス（ストレージ）
    Block,
    /// ネットワークデバイス
    Network,
    /// HID（キーボード、マウス等）
    Hid,
    /// グラフィックス
    Graphics,
    /// シリアル/UART
    Serial,
    /// その他
    Other,
}

impl DriverType {
    /// Returns the native `DriverType` discriminant.
    /// For driver vtables, use [`crate::abi::driver::AbiDriverType`] instead.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// デバイス識別子
///
/// PCI Vendor/Device ID、USB VID/PID など
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceId {
    /// ベンダーID
    pub vendor: u16,
    /// デバイスID
    pub device: u16,
    /// サブシステムベンダーID（オプション）
    pub subsystem_vendor: Option<u16>,
    /// サブシステムデバイスID（オプション）
    pub subsystem_device: Option<u16>,
}

impl DeviceId {
    pub const fn new(vendor: u16, device: u16) -> Self {
        Self {
            vendor,
            device,
            subsystem_vendor: None,
            subsystem_device: None,
        }
    }

    pub const fn with_subsystem(
        vendor: u16,
        device: u16,
        subsystem_vendor: u16,
        subsystem_device: u16,
    ) -> Self {
        Self {
            vendor,
            device,
            subsystem_vendor: Some(subsystem_vendor),
            subsystem_device: Some(subsystem_device),
        }
    }

    /// PCI形式の文字列表現
    pub fn pci_id_string(&self) -> alloc::string::String {
        alloc::format!("{:04x}:{:04x}", self.vendor, self.device)
    }
}

// ============================================================================
// Driver Registration (for kernel use)
// ============================================================================

/// ドライバ登録情報
pub struct DriverInfo {
    /// ドライバ名
    pub name: &'static str,
    /// ドライバの種類
    pub driver_type: DriverType,
    /// サポートするデバイスID一覧
    pub supported_devices: &'static [DeviceId],
}

/// ドライバ状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverState {
    /// 登録済み（未プローブ）
    Registered,
    /// Probe has been requested and its completion has not been collected.
    Probing,
    /// プローブ成功
    Probed,
    /// State import is incomplete; startup cannot pass this boundary.
    Importing,
    /// Startup is incomplete; resources and the driver remain owned.
    Starting,
    /// 動作中
    Running,
    /// Stop has been requested but device completion is still outstanding.
    Stopping,
    /// Device stop completed; runtime resource finalization is outstanding.
    Finalizing,
    /// 停止
    Stopped,
    /// エラー
    Error,
    /// Remove has been requested but its completion is still outstanding.
    Removing,
    /// 削除済み（ドライバがアンレジスターされた、またはロード解除済み）
    Removed,
}
