pub mod error;
pub mod local_net;
pub mod network;
pub mod observability;
pub mod probe;
pub mod profile;
pub mod redaction;
pub mod self_hosted;
pub mod service_routing;
pub mod state;

pub use error::{FailureStage, RouteError, RouteResult};
pub use local_net::{
    ArpEntry, BonjourService, DnsCompareEntry, DnsCompareReport, FirewallStatus, GatewayInfo,
    LanDevice, LanRadarReport, LocalNetworkSnapshot, MitmCheckResult, NetworkCommandResult,
    NetworkInitPreset, NetworkInterfaceInfo, NetworkToolItem, NetworkToolchainReport,
    ProcessNetSummary, RouteEntry, SecurityCheckItem, SocketEntry, SocketsSnapshot,
    StealthAuditReport, TailscalePeer, TailscalePingResult, TailscaleStatusReport,
    TlsInspectReport, TracerouteHop, TracerouteReport, WifiInfo,
};
pub use network::{
    NetworkServiceProxy, ProxyConflict, RecoveryLedger, RecoveryReport, ServiceRecoveryRecord,
};
pub use observability::{
    AppTrafficBucket, CheckStatus, ConnectionRecord, ConnectionsSnapshot, DoctorCheckItem,
    DoctorReport, LogEntry, ProxiesSnapshot, ProxyGroupInfo, ProxyNodeInfo, RuleLabInput,
    RuleLabTrace, RuleSetStatus, RuleUpdate, TrafficAppDetailSnapshot, TrafficAppKind,
    TrafficAppLiveConnection, TrafficAppTarget, TrafficBreakdownItem, TrafficChartPoint,
    TrafficHourlyPoint, TrafficLivePoint, TrafficRange, TrafficSnapshot, TrafficStatsSnapshot,
    TrafficTotals,
};
pub use probe::{
    AddressFamily, AiEndpointProbe, AiReadinessReport, AiServiceDetailReport, AiServiceReadiness,
    AutoGuardConfig, AutoGuardEvent, BgpTopologyReport, BgpUpstreamPeer,
    CloudflareDiagnosticsReport, CloudflareTierTrace, ConnectivityGroupSummary,
    ConnectivityMatrixReport, DnsResolverObservation, DnsblEntry, DualStackExitObservation,
    EXIT_EVIDENCE_SCHEMA_VERSION, EnvConsistencyCheck, EvalHistoryPoint, EvalHistorySnapshot,
    EvalStateSnapshot, EvidenceCoverage, EvidenceGranularity, EvidenceItem, EvidenceOrigin,
    EvidenceSourceRecord, ExitEvidenceSummary, ExitSummaryReport, ExternalServiceStatus,
    FamilyExitObservation, GeoSourcePoint, IpGeoSummary, IpIntelReport, LatencyTier, LeakCoverage,
    LeakDiagnosticsReport, LocationVerdict, MergedEvidenceVerdict, MergedNetworkType,
    NetworkTypeVerdict, NodeEvalStats, ObservationTarget, ObservationTargetKind, PolicyEndpointDef,
    ProxyAttributeVerdict, RdapLookupReport, ReputationVerdict, RpkiValidationState,
    RuleLabLiveProbe, SHADOW_SCORING_VERSION, ScoreBreakdown, ScoringPolicy, ScoringPolicyDocument,
    ScoringProfileMode, ServiceExitTrace, ServiceIncidentItem, ServicePolicyDef,
    ServiceResponseVerdict, ServiceStatusBoardReport, ShadowCategoryPenalty, ShadowScoreComparison,
    SiteProbeResult, SourceOutcome, SpeedTestResult, SplitExitEntry, StunObservation, TraceFailure,
};
pub use profile::{
    AppRouteAction, AppRouteRule, AppSettings, ChainProxyRule, CompilationOutput, ConfigDiffItem,
    ContextAction, ContextRule, DiffKind, DnsMode, DnsOverrideSettings, HostEntry,
    IntelApiKeysStatus, KernelSource, KernelUpdateInfo, KernelVersionRecord, OverrideKind,
    OverrideLayer, OverrideScope, ProfileMeta, ProvenanceOrigin, RuleProvenance, SniffSettings,
    SourceKind, SubscriptionUserInfo, TailscaleCoexistenceSettings, TunSettings,
    default_system_proxy_bypass, default_tun_exclude_cidrs,
};
pub use self_hosted::{
    ALLOWED_PATROL_INTERVAL_MINS, AuditFinding, AuditSeverity, AuthAuditSummary,
    CertPinApplyResult, CertPinRevokeResult, CertPinVerification, CoHostedInboundSummary, DEFAULT_PATROL_INTERVAL_MINS,
    DEFAULT_ROLLBACK_WINDOW_SECS, DEFAULT_SSH_PORT, DeploymentSummary, DiagnosisConfidence,
    DiagnosisLocalContext, DiagnosisServerSummary, DiagnosisVerdict, DropInAuditSummary,
    EndpointProbeObservation, FilePermissionSummary, FirewallSummary, HardeningActionPreview,
    HardeningApplyResult, HardeningOutcomeStatus, HardeningPreview, HardeningRollbackResult,
    IsolationSummary, ListenersSummary, ListeningPortSummary, LlmJointServiceDiagnosis,
    LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot, LocalTrustedCertPin,
    MAX_PATROL_HISTORY_PER_NODE, MAX_ROLLBACK_WINDOW_SECS, MIN_ROLLBACK_WINDOW_SECS,
    MatchedInboundSummary, MonitorSamplingState, OfficialServiceSnapshot,
    PROJECT_LOCKED_SINGBOX_VERSION, PatrolAlertState, PatrolAnomalyKind, PatrolAnomalySummary,
    PatrolBatchItemOutcome, PatrolHealthStatus, PatrolHistoryEntry, PatrolTriggerKind,
    ProbeEndpointOutcome, RemoteUpgradeAssessment, RemoteVersionComparison, SelfHostedAuditReport,
    SelfHostedEndpoint, SelfHostedFleetNodeItem, SelfHostedFleetOverview,
    SelfHostedLlmDiagnosisReport, SelfHostedMonitorSample, SelfHostedNodeRecord,
    SelfHostedNodeStatus, SelfHostedPatrolAlertEvent, SelfHostedPatrolAlertKind,
    SelfHostedPatrolAllItemResult, SelfHostedPatrolAllReport, SelfHostedPatrolNodeState,
    SelfHostedPatrolPolicy, SelfHostedProtocol, ServerConnectionMetrics, ServerNetworkMetrics,
    ServerProcessStatus, ServerResourceMetrics, ServerServiceProbeSnapshot, SshTargetConfig,
    TlsAuditSummary, TrustedCertPin, UpgradeImpactScope, UpgradePlanReadiness, VersionSummary,
    normalize_sha256_hex, validate_backup_id, validate_ssh_host, validate_ssh_user,
};
pub use service_routing::{
    NODE_IDENTITY_VERSION, NodeRef, PendingServiceRouteOp, SERVICE_CATALOG_VERSION,
    SERVICE_ROUTE_SCHEMA_VERSION, ServiceBinding, ServiceBindingTarget, ServiceRouteAction,
    ServiceRouteApplyResult, ServiceRouteCandidate, ServiceRouteCandidatesPage,
    ServiceRouteHostEvidence, ServiceRouteId, ServiceRouteItemStatus, ServiceRoutePreview,
    ServiceRouteRecoveryAction, ServiceRouteStore, ServiceRouteVerification, ServiceRoutesStatus,
};
pub use state::{KernelState, RoutingMode, RuntimeSnapshot, SystemProxyState, TunIssue, TunState};
