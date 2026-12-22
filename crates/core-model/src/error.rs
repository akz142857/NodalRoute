use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact pipeline stage where an operation failed so the UI and CLI never swallow context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    ParseSource,
    TranslateClash,
    CompileOverride,
    SchemaGuard,
    KernelPreflight,
    MixedPortInUse,
    KernelSpawn,
    ApiProbe,
    SelectorRejected,
    Rollback,
    SystemProxyRead,
    SystemProxyAuth,
    SystemProxyWrite,
    SystemProxyRestore,
    TunInstall,
    TunStart,
    TunStop,
    TunUninstall,
    SubscriptionFetch,
    StorageIo,
    KeychainIo,
    BackupSync,
    NetProbe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortConflict {
    pub id: String,
    pub port: u16,
    pub tcp: bool,
    pub allow_lan: bool,
    pub profile_id: Option<String>,
    pub tun: bool,
}

#[derive(Debug, Error, Clone, Serialize, Deserialize)]
#[error("[{stage:?}] {message}")]
pub struct RouteError {
    pub stage: FailureStage,
    pub message: String,
    pub detail: Option<String>,
    pub recoverable: bool,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_conflict: Option<Box<PortConflict>>,
}

impl RouteError {
    pub fn new(stage: FailureStage, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
            detail: None,
            recoverable: true,
            rolled_back: false,
            code: None,
            port_conflict: None,
        }
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_rolled_back(mut self, rolled_back: bool) -> Self {
        self.rolled_back = rolled_back;
        self
    }

    pub fn non_recoverable(mut self) -> Self {
        self.recoverable = false;
        self
    }
}

pub type RouteResult<T> = Result<T, RouteError>;
