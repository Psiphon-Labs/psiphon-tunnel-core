/*
 * Copyright (c) 2018, Psiphon Inc.
 * All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

/*
Package parameters implements dynamic, concurrency-safe parameters that
determine Psiphon client and server behaviors.

Parameters include network timeouts, probabilities for actions, lists of
protocols, etc. Parameters are initialized with reasonable defaults. New
values may be applied, allowing the client or server to customize its
parameters from both a config file and tactics data. Sane minimum values are
enforced.

Parameters may be read and updated concurrently. The read mechanism offers a
snapshot so that related parameters, such as two Ints representing a range; or
a more complex series of related parameters; may be read in an atomic and
consistent way. For example:

	p := params.Get()
	min := p.Int("Min")
	max := p.Int("Max")
	p = nil

For long-running operations, it is recommended to set any pointer to the
snapshot to nil to allow garbage collection of old snaphots in cases where the
parameters change.

In general, parameters should be read as close to the point of use as possible
to ensure that dynamic changes to the parameter values take effect.

For duration parameters, time.ParseDuration-compatible string values are
supported when applying new values. This allows specifying durations as, for
example, "100ms" or "24h".

Values read from the parameters are not deep copies and must be treated as
read-only.
*/
package parameters

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/obfuscator"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/transforms"
	"golang.org/x/net/bpf"
)

const (
	NetworkLatencyMultiplier                                = "NetworkLatencyMultiplier"
	NetworkLatencyMultiplierMin                             = "NetworkLatencyMultiplierMin"
	NetworkLatencyMultiplierMax                             = "NetworkLatencyMultiplierMax"
	NetworkLatencyMultiplierLambda                          = "NetworkLatencyMultiplierLambda"
	TacticsWaitPeriod                                       = "TacticsWaitPeriod"
	TacticsRetryPeriod                                      = "TacticsRetryPeriod"
	TacticsRetryPeriodMax                                   = "TacticsRetryPeriodMax"
	TacticsRetryPeriodJitter                                = "TacticsRetryPeriodJitter"
	TacticsTimeout                                          = "TacticsTimeout"
	ConnectionWorkerPoolSize                                = "ConnectionWorkerPoolSize"
	PersonalPairingConnectionWorkerPoolSize                 = "PersonalPairingConnectionWorkerPoolSize"
	TunnelPoolSize                                          = "TunnelPoolSize"
	TunnelConnectTimeout                                    = "TunnelConnectTimeout"
	EstablishTunnelTimeout                                  = "EstablishTunnelTimeout"
	EstablishTunnelWorkTime                                 = "EstablishTunnelWorkTime"
	EstablishTunnelPausePeriod                              = "EstablishTunnelPausePeriod"
	EstablishTunnelNoServersPausePeriod                     = "EstablishTunnelNoServersPausePeriod"
	EstablishTunnelPausePeriodJitter                        = "EstablishTunnelPausePeriodJitter"
	EstablishTunnelServerAffinityGracePeriod                = "EstablishTunnelServerAffinityGracePeriod"
	StaggerConnectionWorkersPeriod                          = "StaggerConnectionWorkersPeriod"
	StaggerConnectionWorkersJitter                          = "StaggerConnectionWorkersJitter"
	LimitIntensiveConnectionWorkers                         = "LimitIntensiveConnectionWorkers"
	UpstreamProxyErrorMinWaitDuration                       = "UpstreamProxyErrorMinWaitDuration"
	UpstreamProxyErrorMaxWaitDuration                       = "UpstreamProxyErrorMaxWaitDuration"
	PrioritizeTunnelProtocolsProbability                    = "PrioritizeTunnelProtocolsProbability"
	PrioritizeTunnelProtocols                               = "PrioritizeTunnelProtocols"
	PrioritizeTunnelProtocolsCandidateCount                 = "PrioritizeTunnelProtocolsCandidateCount"
	InitialLimitTunnelProtocolsProbability                  = "InitialLimitTunnelProtocolsProbability"
	InitialLimitTunnelProtocols                             = "InitialLimitTunnelProtocols"
	InitialLimitTunnelProtocolsCandidateCount               = "InitialLimitTunnelProtocolsCandidateCount"
	LimitTunnelProtocolsProbability                         = "LimitTunnelProtocolsProbability"
	LimitTunnelProtocols                                    = "LimitTunnelProtocols"
	LimitTunnelDialPortNumbersProbability                   = "LimitTunnelDialPortNumbersProbability"
	LimitTunnelDialPortNumbers                              = "LimitTunnelDialPortNumbers"
	LimitTLSProfilesProbability                             = "LimitTLSProfilesProbability"
	LimitTLSProfiles                                        = "LimitTLSProfiles"
	UseOnlyCustomTLSProfiles                                = "UseOnlyCustomTLSProfiles"
	CustomTLSProfiles                                       = "CustomTLSProfiles"
	SelectRandomizedTLSProfileProbability                   = "SelectRandomizedTLSProfileProbability"
	NoDefaultTLSSessionIDProbability                        = "NoDefaultTLSSessionIDProbability"
	DisableFrontingProviderTLSProfiles                      = "DisableFrontingProviderTLSProfiles"
	LimitQUICVersionsProbability                            = "LimitQUICVersionsProbability"
	LimitQUICVersions                                       = "LimitQUICVersions"
	DisableFrontingProviderQUICVersions                     = "DisableFrontingProviderQUICVersions"
	QUICDialEarlyProbability                                = "QUICDialEarlyProbability"
	QUICObfuscatedPSKProbability                            = "QUICObfuscatedPSKProbability"
	QUICDisableClientPathMTUDiscoveryProbability            = "QUICDisableClientPathMTUDiscoveryProbability"
	FragmentorProbability                                   = "FragmentorProbability"
	FragmentorLimitProtocols                                = "FragmentorLimitProtocols"
	FragmentorMinTotalBytes                                 = "FragmentorMinTotalBytes"
	FragmentorMaxTotalBytes                                 = "FragmentorMaxTotalBytes"
	FragmentorMinWriteBytes                                 = "FragmentorMinWriteBytes"
	FragmentorMaxWriteBytes                                 = "FragmentorMaxWriteBytes"
	FragmentorMinDelay                                      = "FragmentorMinDelay"
	FragmentorMaxDelay                                      = "FragmentorMaxDelay"
	FragmentorDownstreamProbability                         = "FragmentorDownstreamProbability"
	FragmentorDownstreamLimitProtocols                      = "FragmentorDownstreamLimitProtocols"
	FragmentorDownstreamMinTotalBytes                       = "FragmentorDownstreamMinTotalBytes"
	FragmentorDownstreamMaxTotalBytes                       = "FragmentorDownstreamMaxTotalBytes"
	FragmentorDownstreamMinWriteBytes                       = "FragmentorDownstreamMinWriteBytes"
	FragmentorDownstreamMaxWriteBytes                       = "FragmentorDownstreamMaxWriteBytes"
	FragmentorDownstreamMinDelay                            = "FragmentorDownstreamMinDelay"
	FragmentorDownstreamMaxDelay                            = "FragmentorDownstreamMaxDelay"
	ObfuscatedSSHMinPadding                                 = "ObfuscatedSSHMinPadding"
	ObfuscatedSSHMaxPadding                                 = "ObfuscatedSSHMaxPadding"
	TunnelOperateShutdownTimeout                            = "TunnelOperateShutdownTimeout"
	TunnelPortForwardDialTimeout                            = "TunnelPortForwardDialTimeout"
	PacketTunnelReadTimeout                                 = "PacketTunnelReadTimeout"
	TunnelRateLimits                                        = "TunnelRateLimits"
	AdditionalCustomHeaders                                 = "AdditionalCustomHeaders"
	SpeedTestPaddingMinBytes                                = "SpeedTestPaddingMinBytes"
	SpeedTestPaddingMaxBytes                                = "SpeedTestPaddingMaxBytes"
	SpeedTestMaxSampleCount                                 = "SpeedTestMaxSampleCount"
	SSHKeepAliveSpeedTestSampleProbability                  = "SSHKeepAliveSpeedTestSampleProbability"
	SSHKeepAlivePaddingMinBytes                             = "SSHKeepAlivePaddingMinBytes"
	SSHKeepAlivePaddingMaxBytes                             = "SSHKeepAlivePaddingMaxBytes"
	SSHKeepAlivePeriodMin                                   = "SSHKeepAlivePeriodMin"
	SSHKeepAlivePeriodMax                                   = "SSHKeepAlivePeriodMax"
	SSHKeepAlivePeriodicTimeout                             = "SSHKeepAlivePeriodicTimeout"
	SSHKeepAlivePeriodicInactivePeriod                      = "SSHKeepAlivePeriodicInactivePeriod"
	SSHKeepAliveProbeTimeout                                = "SSHKeepAliveProbeTimeout"
	SSHKeepAliveProbeInactivePeriod                         = "SSHKeepAliveProbeInactivePeriod"
	SSHKeepAliveNetworkConnectivityPollingPeriod            = "SSHKeepAliveNetworkConnectivityPollingPeriod"
	SSHKeepAliveResetOnFailureProbability                   = "SSHKeepAliveResetOnFailureProbability"
	SSHKeepAliveResumeProbeTimeout                          = "SSHKeepAliveResumeProbeTimeout"
	SSHKeepAliveResumeProbeInactivePeriod                   = "SSHKeepAliveResumeProbeInactivePeriod"
	SSHKeepAliveResumeReconnectInactivePeriod               = "SSHKeepAliveResumeReconnectInactivePeriod"
	HTTPProxyOriginServerTimeout                            = "HTTPProxyOriginServerTimeout"
	HTTPProxyMaxIdleConnectionsPerHost                      = "HTTPProxyMaxIdleConnectionsPerHost"
	FetchRemoteServerListTimeout                            = "FetchRemoteServerListTimeout"
	FetchRemoteServerListRetryPeriod                        = "FetchRemoteServerListRetryPeriod"
	FetchRemoteServerListStalePeriod                        = "FetchRemoteServerListStalePeriod"
	RemoteServerListSignaturePublicKey                      = "RemoteServerListSignaturePublicKey"
	RemoteServerListURLs                                    = "RemoteServerListURLs"
	ObfuscatedServerListRootURLs                            = "ObfuscatedServerListRootURLs"
	PsiphonAPIRequestTimeout                                = "PsiphonAPIRequestTimeout"
	PsiphonAPIStatusRequestPeriodMin                        = "PsiphonAPIStatusRequestPeriodMin"
	PsiphonAPIStatusRequestPeriodMax                        = "PsiphonAPIStatusRequestPeriodMax"
	PsiphonAPIStatusRequestShortPeriodMin                   = "PsiphonAPIStatusRequestShortPeriodMin"
	PsiphonAPIStatusRequestShortPeriodMax                   = "PsiphonAPIStatusRequestShortPeriodMax"
	PsiphonAPIStatusRequestPaddingMinBytes                  = "PsiphonAPIStatusRequestPaddingMinBytes"
	PsiphonAPIStatusRequestPaddingMaxBytes                  = "PsiphonAPIStatusRequestPaddingMaxBytes"
	PsiphonAPIPersistentStatsMaxCount                       = "PsiphonAPIPersistentStatsMaxCount"
	PsiphonAPIConnectedRequestPeriod                        = "PsiphonAPIConnectedRequestPeriod"
	PsiphonAPIConnectedRequestRetryPeriod                   = "PsiphonAPIConnectedRequestRetryPeriod"
	PsiphonAPIClientEventReportDelayMin                     = "PsiphonAPIClientEventReportDelayMin"
	PsiphonAPIClientEventReportDelayMax                     = "PsiphonAPIClientEventReportDelayMax"
	PsiphonAPIClientEventReportLimit                        = "PsiphonAPIClientEventReportLimit"
	PsiphonAPIClientEventLengthLimit                        = "PsiphonAPIClientEventLengthLimit"
	FetchSplitTunnelRoutesTimeout                           = "FetchSplitTunnelRoutesTimeout"
	SplitTunnelRoutesURLFormat                              = "SplitTunnelRoutesURLFormat"
	SplitTunnelRoutesSignaturePublicKey                     = "SplitTunnelRoutesSignaturePublicKey"
	SplitTunnelDNSServer                                    = "SplitTunnelDNSServer"
	SplitTunnelClassificationTTL                            = "SplitTunnelClassificationTTL"
	SplitTunnelClassificationMaxEntries                     = "SplitTunnelClassificationMaxEntries"
	FetchUpgradeTimeout                                     = "FetchUpgradeTimeout"
	FetchUpgradeRetryPeriod                                 = "FetchUpgradeRetryPeriod"
	FetchUpgradeStalePeriod                                 = "FetchUpgradeStalePeriod"
	UpgradeDownloadURLs                                     = "UpgradeDownloadURLs"
	UpgradeDownloadClientVersionHeader                      = "UpgradeDownloadClientVersionHeader"
	UpgradeTacticsWaitPeriod                                = "UpgradeTacticsWaitPeriod"
	TotalBytesTransferredNoticePeriod                       = "TotalBytesTransferredNoticePeriod"
	TotalBytesTransferredEmitMemoryMetrics                  = "TotalBytesTransferredEmitMemoryMetrics"
	MeekDialDomainsOnly                                     = "MeekDialDomainsOnly"
	MeekLimitBufferSizes                                    = "MeekLimitBufferSizes"
	MeekCookieMaxPadding                                    = "MeekCookieMaxPadding"
	MeekFullReceiveBufferLength                             = "MeekFullReceiveBufferLength"
	MeekReadPayloadChunkLength                              = "MeekReadPayloadChunkLength"
	MeekLimitedFullReceiveBufferLength                      = "MeekLimitedFullReceiveBufferLength"
	MeekLimitedReadPayloadChunkLength                       = "MeekLimitedReadPayloadChunkLength"
	MeekMinPollInterval                                     = "MeekMinPollInterval"
	MeekMinPollIntervalJitter                               = "MeekMinPollIntervalJitter"
	MeekMaxPollInterval                                     = "MeekMaxPollInterval"
	MeekMaxPollIntervalJitter                               = "MeekMaxPollIntervalJitter"
	MeekPollIntervalMultiplier                              = "MeekPollIntervalMultiplier"
	MeekPollIntervalJitter                                  = "MeekPollIntervalJitter"
	MeekApplyPollIntervalMultiplierProbability              = "MeekApplyPollIntervalMultiplierProbability"
	MeekRoundTripRetryDeadline                              = "MeekRoundTripRetryDeadline"
	MeekRoundTripRetryMinDelay                              = "MeekRoundTripRetryMinDelay"
	MeekRoundTripRetryMaxDelay                              = "MeekRoundTripRetryMaxDelay"
	MeekRoundTripRetryMultiplier                            = "MeekRoundTripRetryMultiplier"
	MeekRoundTripTimeout                                    = "MeekRoundTripTimeout"
	MeekTrafficShapingProbability                           = "MeekTrafficShapingProbability"
	MeekTrafficShapingLimitProtocols                        = "MeekTrafficShapingLimitProtocols"
	MeekMinTLSPadding                                       = "MeekMinTLSPadding"
	MeekMaxTLSPadding                                       = "MeekMaxTLSPadding"
	MeekMinLimitRequestPayloadLength                        = "MeekMinLimitRequestPayloadLength"
	MeekMaxLimitRequestPayloadLength                        = "MeekMaxLimitRequestPayloadLength"
	MeekRedialTLSProbability                                = "MeekRedialTLSProbability"
	MeekAlternateCookieNameProbability                      = "MeekAlternateCookieNameProbability"
	MeekAlternateContentTypeProbability                     = "MeekAlternateContentTypeProbability"
	TransformHostNameProbability                            = "TransformHostNameProbability"
	PickUserAgentProbability                                = "PickUserAgentProbability"
	InitialLivenessTest                                     = "InitialLivenessTest"
	LivenessTest                                            = "LivenessTest"
	LivenessTestMinUpstreamBytes                            = "LivenessTestMinUpstreamBytes"
	LivenessTestMaxUpstreamBytes                            = "LivenessTestMaxUpstreamBytes"
	LivenessTestMinDownstreamBytes                          = "LivenessTestMinDownstreamBytes"
	LivenessTestMaxDownstreamBytes                          = "LivenessTestMaxDownstreamBytes"
	ReplayCandidateCount                                    = "ReplayCandidateCount"
	ReplayDialParametersTTL                                 = "ReplayDialParametersTTL"
	ReplayTargetUpstreamBytes                               = "ReplayTargetUpstreamBytes"
	ReplayTargetDownstreamBytes                             = "ReplayTargetDownstreamBytes"
	ReplayTargetTunnelDuration                              = "ReplayTargetTunnelDuration"
	ReplayLaterRoundMoveToFrontProbability                  = "ReplayLaterRoundMoveToFrontProbability"
	ReplayRetainFailedProbability                           = "ReplayRetainFailedProbability"
	ReplayIgnoreChangedConfigStateProbability               = "ReplayIgnoreChangedConfigStateProbability"
	ReplayBPF                                               = "ReplayBPF"
	ReplaySSH                                               = "ReplaySSH"
	ReplayObfuscatorPadding                                 = "ReplayObfuscatorPadding"
	ReplayFragmentor                                        = "ReplayFragmentor"
	ReplayTLSProfile                                        = "ReplayTLSProfile"
	ReplayFronting                                          = "ReplayFronting"
	ReplayHostname                                          = "ReplayHostname"
	ReplayQUICVersion                                       = "ReplayQUICVersion"
	ReplayObfuscatedQUIC                                    = "ReplayObfuscatedQUIC"
	ReplayObfuscatedQUICNonceTransformer                    = "ReplayObfuscatedQUICNonceTransformer"
	ReplayConjureRegistration                               = "ReplayConjureRegistration"
	ReplayConjureTransport                                  = "ReplayConjureTransport"
	ReplayLivenessTest                                      = "ReplayLivenessTest"
	ReplayUserAgent                                         = "ReplayUserAgent"
	ReplayAPIRequestPadding                                 = "ReplayAPIRequestPadding"
	ReplayHoldOffTunnel                                     = "ReplayHoldOffTunnel"
	ReplayResolveParameters                                 = "ReplayResolveParameters"
	ReplayHTTPTransformerParameters                         = "ReplayHTTPTransformerParameters"
	ReplayOSSHSeedTransformerParameters                     = "ReplayOSSHSeedTransformerParameters"
	ReplayOSSHPrefix                                        = "ReplayOSSHPrefix"
	ReplayTLSFragmentClientHello                            = "ReplayTLSFragmentClientHello"
	ReplayInproxyWebRTC                                     = "ReplayInproxyWebRTC"
	ReplayInproxySTUN                                       = "ReplayInproxySTUN"
	ReplayMeekPayloadPadding                                = "ReplayMeekPayloadPadding"
	APIRequestUpstreamPaddingMinBytes                       = "APIRequestUpstreamPaddingMinBytes"
	APIRequestUpstreamPaddingMaxBytes                       = "APIRequestUpstreamPaddingMaxBytes"
	APIRequestDownstreamPaddingMinBytes                     = "APIRequestDownstreamPaddingMinBytes"
	APIRequestDownstreamPaddingMaxBytes                     = "APIRequestDownstreamPaddingMaxBytes"
	PersistentStatsMaxStoreRecords                          = "PersistentStatsMaxStoreRecords"
	PersistentStatsMaxSendBytes                             = "PersistentStatsMaxSendBytes"
	RecordRemoteServerListPersistentStatsProbability        = "RecordRemoteServerListPersistentStatsProbability"
	RecordFailedTunnelPersistentStatsProbability            = "RecordFailedTunnelPersistentStatsProbability"
	ServerEntryMinimumAgeForPruning                         = "ServerEntryMinimumAgeForPruning"
	ApplicationParameters                                   = "ApplicationParameters"
	BPFServerTCPProgram                                     = "BPFServerTCPProgram"
	BPFServerTCPProbability                                 = "BPFServerTCPProbability"
	BPFClientTCPProgram                                     = "BPFClientTCPProgram"
	BPFClientTCPProbability                                 = "BPFClientTCPProbability"
	ServerPacketManipulationSpecs                           = "ServerPacketManipulationSpecs"
	ServerProtocolPacketManipulations                       = "ServerProtocolPacketManipulations"
	ServerPacketManipulationProbability                     = "ServerPacketManipulationProbability"
	FeedbackUploadURLs                                      = "FeedbackUploadURLs"
	FeedbackEncryptionPublicKey                             = "FeedbackEncryptionPublicKey"
	FeedbackTacticsWaitPeriod                               = "FeedbackTacticsWaitPeriod"
	FeedbackUploadMaxAttempts                               = "FeedbackUploadMaxAttempts"
	FeedbackUploadRetryMinDelaySeconds                      = "FeedbackUploadRetryMinDelaySeconds"
	FeedbackUploadRetryMaxDelaySeconds                      = "FeedbackUploadRetryMaxDelaySeconds"
	FeedbackUploadTimeoutSeconds                            = "FeedbackUploadTimeoutSeconds"
	ServerReplayPacketManipulation                          = "ServerReplayPacketManipulation"
	ServerReplayFragmentor                                  = "ServerReplayFragmentor"
	ServerReplayUnknownGeoIP                                = "ServerReplayUnknownGeoIP"
	ServerReplayTTL                                         = "ServerReplayTTL"
	ServerReplayTargetWaitDuration                          = "ServerReplayTargetWaitDuration"
	ServerReplayTargetTunnelDuration                        = "ServerReplayTargetTunnelDuration"
	ServerReplayTargetUpstreamBytes                         = "ServerReplayTargetUpstreamBytes"
	ServerReplayTargetDownstreamBytes                       = "ServerReplayTargetDownstreamBytes"
	ServerReplayFailedCountThreshold                        = "ServerReplayFailedCountThreshold"
	ServerBurstUpstreamDeadline                             = "ServerBurstUpstreamDeadline"
	ServerBurstUpstreamTargetBytes                          = "ServerBurstUpstreamTargetBytes"
	ServerBurstDownstreamDeadline                           = "ServerBurstDownstreamDeadline"
	ServerBurstDownstreamTargetBytes                        = "ServerBurstDownstreamTargetBytes"
	ClientBurstUpstreamDeadline                             = "ClientBurstUpstreamDeadline"
	ClientBurstUpstreamTargetBytes                          = "ClientBurstUpstreamTargetBytes"
	ClientBurstDownstreamDeadline                           = "ClientBurstDownstreamDeadline"
	ClientBurstDownstreamTargetBytes                        = "ClientBurstDownstreamTargetBytes"
	ConjureCachedRegistrationTTL                            = "ConjureCachedRegistrationTTL"
	ConjureAPIRegistrarURL                                  = "ConjureAPIRegistrarURL"
	ConjureAPIRegistrarBidirectionalURL                     = "ConjureAPIRegistrarBidirectionalURL"
	ConjureAPIRegistrarFrontingSpecs                        = "ConjureAPIRegistrarFrontingSpecs"
	ConjureAPIRegistrarMinDelay                             = "ConjureAPIRegistrarMinDelay"
	ConjureAPIRegistrarMaxDelay                             = "ConjureAPIRegistrarMaxDelay"
	ConjureDecoyRegistrarProbability                        = "ConjureDecoyRegistrarProbability"
	ConjureDecoyRegistrarWidth                              = "ConjureDecoyRegistrarWidth"
	ConjureDecoyRegistrarMinDelay                           = "ConjureDecoyRegistrarMinDelay"
	ConjureDecoyRegistrarMaxDelay                           = "ConjureDecoyRegistrarMaxDelay"
	ConjureEnableIPv6Dials                                  = "ConjureEnableIPv6Dials"
	ConjureEnablePortRandomization                          = "ConjureEnablePortRandomization"
	ConjureEnableRegistrationOverrides                      = "ConjureEnableRegistrationOverrides"
	ConjureLimitTransportsProbability                       = "ConjureLimitTransportsProbability"
	ConjureLimitTransports                                  = "ConjureLimitTransports"
	ConjureSTUNServerAddresses                              = "ConjureSTUNServerAddresses"
	ConjureDTLSEmptyInitialPacketProbability                = "ConjureDTLSEmptyInitialPacketProbability"
	CustomHostNameRegexes                                   = "CustomHostNameRegexes"
	CustomHostNameProbability                               = "CustomHostNameProbability"
	CustomHostNameLimitProtocols                            = "CustomHostNameLimitProtocols"
	HoldOffTunnelMinDuration                                = "HoldOffTunnelMinDuration"
	HoldOffTunnelMaxDuration                                = "HoldOffTunnelMaxDuration"
	HoldOffTunnelProtocols                                  = "HoldOffTunnelProtocols"
	HoldOffTunnelFrontingProviderIDs                        = "HoldOffTunnelFrontingProviderIDs"
	HoldOffTunnelProbability                                = "HoldOffTunnelProbability"
	HoldOffTunnelProtocolMinDuration                        = "HoldOffTunnelProtocolMinDuration"
	HoldOffTunnelProtocolMaxDuration                        = "HoldOffTunnelProtocolMaxDuration"
	HoldOffTunnelProtocolNames                              = "HoldOffTunnelProtocolNames"
	HoldOffTunnelProtocolProbability                        = "HoldOffTunnelProtocolProbability"
	HoldOffFrontingTunnelMinDuration                        = "HoldOffFrontingTunnelMinDuration"
	HoldOffFrontingTunnelMaxDuration                        = "HoldOffFrontingTunnelMaxDuration"
	HoldOffFrontingTunnelProviderIDs                        = "HoldOffFrontingTunnelProviderIDs"
	HoldOffFrontingTunnelProbability                        = "HoldOffFrontingTunnelProbability"
	RestrictFrontingProviderIDs                             = "RestrictFrontingProviderIDs"
	RestrictFrontingProviderIDsServerProbability            = "RestrictFrontingProviderIDsServerProbability"
	RestrictFrontingProviderIDsClientProbability            = "RestrictFrontingProviderIDsClientProbability"
	HoldOffDirectTunnelMinDuration                          = "HoldOffDirectTunnelMinDuration"
	HoldOffDirectTunnelMaxDuration                          = "HoldOffDirectTunnelMaxDuration"
	HoldOffDirectTunnelProviderRegions                      = "HoldOffDirectTunnelProviderRegions"
	HoldOffDirectTunnelProbability                          = "HoldOffDirectTunnelProbability"
	RestrictDirectProviderRegions                           = "RestrictDirectProviderRegions"
	RestrictDirectProviderIDsServerProbability              = "RestrictDirectProviderIDsServerProbability"
	RestrictDirectProviderIDsClientProbability              = "RestrictDirectProviderIDsClientProbability"
	HoldOffInproxyTunnelMinDuration                         = "HoldOffInproxyTunnelMinDuration"
	HoldOffInproxyTunnelMaxDuration                         = "HoldOffInproxyTunnelMaxDuration"
	HoldOffInproxyTunnelProviderRegions                     = "HoldOffInproxyTunnelProviderRegions"
	HoldOffInproxyTunnelProbability                         = "HoldOffInproxyTunnelProbability"
	RestrictInproxyProviderRegions                          = "RestrictInproxyProviderRegions"
	RestrictInproxyProviderIDsServerProbability             = "RestrictInproxyProviderIDsServerProbability"
	RestrictInproxyProviderIDsClientProbability             = "RestrictInproxyProviderIDsClientProbability"
	UpstreamProxyAllowAllServerEntrySources                 = "UpstreamProxyAllowAllServerEntrySources"
	DestinationBytesMetricsASNs                             = "DestinationBytesMetricsASNs"
	DNSResolverAttemptsPerServer                            = "DNSResolverAttemptsPerServer"
	DNSResolverAttemptsPerPreferredServer                   = "DNSResolverAttemptsPerPreferredServer"
	DNSResolverRequestTimeout                               = "DNSResolverRequestTimeout"
	DNSResolverAwaitTimeout                                 = "DNSResolverAwaitTimeout"
	DNSResolverPreresolvedIPAddressCIDRs                    = "DNSResolverPreresolvedIPAddressCIDRs"
	DNSResolverPreresolvedIPAddressProbability              = "DNSResolverPreresolvedIPAddressProbability"
	DNSResolverAlternateServers                             = "DNSResolverAlternateServers"
	DNSResolverPreferredAlternateServers                    = "DNSResolverPreferredAlternateServers"
	DNSResolverPreferAlternateServerProbability             = "DNSResolverPreferAlternateServerProbability"
	DNSResolverProtocolTransformSpecs                       = "DNSResolverProtocolTransformSpecs"
	DNSResolverProtocolTransformScopedSpecNames             = "DNSResolverProtocolTransformScopedSpecNames"
	DNSResolverProtocolTransformProbability                 = "DNSResolverProtocolTransformProbability"
	DNSResolverIncludeEDNS0Probability                      = "DNSResolverIncludeEDNS0Probability"
	DNSResolverCacheExtensionInitialTTL                     = "DNSResolverCacheExtensionInitialTTL"
	DNSResolverCacheExtensionVerifiedTTL                    = "DNSResolverCacheExtensionVerifiedTTL"
	DNSResolverQNameRandomizeCasingProbability              = "DNSResolverQNameRandomizeCasingProbability"
	DNSResolverQNameMustMatchProbability                    = "DNSResolverQNameMustMatchProbability"
	AddFrontingProviderPsiphonFrontingHeader                = "AddFrontingProviderPsiphonFrontingHeader"
	DirectHTTPProtocolTransformSpecs                        = "DirectHTTPProtocolTransformSpecs"
	DirectHTTPProtocolTransformScopedSpecNames              = "DirectHTTPProtocolTransformScopedSpecNames"
	DirectHTTPProtocolTransformProbability                  = "DirectHTTPProtocolTransformProbability"
	FrontedHTTPProtocolTransformSpecs                       = "FrontedHTTPProtocolTransformSpecs"
	FrontedHTTPProtocolTransformScopedSpecNames             = "FrontedHTTPProtocolTransformScopedSpecNames"
	FrontedHTTPProtocolTransformProbability                 = "FrontedHTTPProtocolTransformProbability"
	OSSHObfuscatorSeedTransformSpecs                        = "OSSHObfuscatorSeedTransformSpecs"
	OSSHObfuscatorSeedTransformScopedSpecNames              = "OSSHObfuscatorSeedTransformScopedSpecNames"
	OSSHObfuscatorSeedTransformProbability                  = "OSSHObfuscatorSeedTransformProbability"
	ObfuscatedQUICNonceTransformSpecs                       = "ObfuscatedQUICNonceTransformSpecs"
	ObfuscatedQUICNonceTransformScopedSpecNames             = "ObfuscatedQUICNonceTransformScopedSpecNames"
	ObfuscatedQUICNonceTransformProbability                 = "ObfuscatedQUICNonceTransformProbability"
	OSSHPrefixSpecs                                         = "OSSHPrefixSpecs"
	OSSHPrefixScopedSpecNames                               = "OSSHPrefixScopedSpecNames"
	OSSHPrefixProbability                                   = "OSSHPrefixProbability"
	OSSHPrefixSplitMinDelay                                 = "OSSHPrefixSplitMinDelay"
	OSSHPrefixSplitMaxDelay                                 = "OSSHPrefixSplitMaxDelay"
	OSSHPrefixEnableFragmentor                              = "OSSHPrefixEnableFragmentor"
	ServerOSSHPrefixSpecs                                   = "ServerOSSHPrefixSpecs"
	ShadowsocksPrefixSpecs                                  = "ShadowsocksPrefixSpecs"
	ShadowsocksPrefixScopedSpecNames                        = "ShadowsocksPrefixScopedSpecNames"
	ShadowsocksPrefixProbability                            = "ShadowsocksPrefixProbability"
	ReplayShadowsocksPrefix                                 = "ReplayShadowsocksPrefix"
	TLSTunnelObfuscatedPSKProbability                       = "TLSTunnelObfuscatedPSKProbability"
	TLSTunnelTrafficShapingProbability                      = "TLSTunnelTrafficShapingProbability"
	TLSTunnelMinTLSPadding                                  = "TLSTunnelMinTLSPadding"
	TLSTunnelMaxTLSPadding                                  = "TLSTunnelMaxTLSPadding"
	TLSFragmentClientHelloProbability                       = "TLSFragmentClientHelloProbability"
	TLSFragmentClientHelloLimitProtocols                    = "TLSFragmentClientHelloLimitProtocols"
	SteeringIPCacheTTL                                      = "SteeringIPCacheTTL"
	SteeringIPCacheMaxEntries                               = "SteeringIPCacheMaxEntries"
	SteeringIPProbability                                   = "SteeringIPProbability"
	ServerDiscoveryStrategy                                 = "ServerDiscoveryStrategy"
	FrontedHTTPClientReplayDialParametersTTL                = "FrontedHTTPClientReplayDialParametersTTL"
	FrontedHTTPClientReplayUpdateFrequency                  = "FrontedHTTPClientReplayUpdateFrequency"
	FrontedHTTPClientReplayDialParametersProbability        = "FrontedHTTPClientReplayDialParametersProbability"
	FrontedHTTPClientReplayRetainFailedProbability          = "FrontedHTTPClientReplayRetainFailedProbability"
	InproxyAllowProxy                                       = "InproxyAllowProxy"
	InproxyAllowClient                                      = "InproxyAllowClient"
	InproxyAllowDomainFrontedDestinations                   = "InproxyAllowDomainFrontedDestinations"
	InproxyAllowMatchByRegion                               = "InproxyAllowMatchByRegion"
	InproxyAllowMatchByASN                                  = "InproxyAllowMatchByASN"
	InproxyDisallowMatchByRegion                            = "InproxyDisallowMatchByRegion"
	InproxyDisallowMatchByASN                               = "InproxyDisallowMatchByASN"
	InproxyAllBrokerSpecs                                   = "InproxyAllBrokerSpecs"
	InproxyBrokerSpecs                                      = "InproxyBrokerSpecs"
	InproxyPersonalPairingBrokerSpecs                       = "InproxyPersonalPairingBrokerSpecs"
	InproxyPersonalPairingMaxBrokerSpecCount                = "InproxyPersonalPairingMaxBrokerSpecCount"
	InproxyProxyBrokerSpecs                                 = "InproxyProxyBrokerSpecs"
	InproxyProxyPersonalPairingBrokerSpecs                  = "InproxyProxyPersonalPairingBrokerSpecs"
	InproxyClientBrokerSpecs                                = "InproxyClientBrokerSpecs"
	InproxyClientPersonalPairingBrokerSpecs                 = "InproxyClientPersonalPairingBrokerSpecs"
	InproxyReplayBrokerDialParametersTTL                    = "InproxyReplayBrokerDialParametersTTL"
	InproxyReplayBrokerUpdateFrequency                      = "InproxyReplayBrokerUpdateFrequency"
	InproxyReplayBrokerDialParametersProbability            = "InproxyReplayBrokerDialParametersProbability"
	InproxyReplayBrokerRetainFailedProbability              = "InproxyReplayBrokerRetainFailedProbability"
	InproxyAllCommonCompartmentIDs                          = "InproxyAllCommonCompartmentIDs"
	InproxySponsorCommonCompartmentID                       = "InproxySponsorCommonCompartmentID"
	InproxyCommonCompartmentIDs                             = "InproxyCommonCompartmentIDs"
	InproxyMaxCompartmentIDListLength                       = "InproxyMaxCompartmentIDListLength"
	InproxyBrokerMatcherAnnouncementLimitEntryCount         = "InproxyBrokerMatcherAnnouncementLimitEntryCount"
	InproxyBrokerMatcherAnnouncementRateLimitQuantity       = "InproxyBrokerMatcherAnnouncementRateLimitQuantity"
	InproxyBrokerMatcherAnnouncementRateLimitInterval       = "InproxyBrokerMatcherAnnouncementRateLimitInterval"
	InproxyBrokerMatcherAnnouncementExemptProxyIDs          = "InproxyBrokerMatcherAnnouncementExemptProxyIDs"
	InproxyBrokerMatcherAnnouncementExemptSponsorIDs        = "InproxyBrokerMatcherAnnouncementExemptSponsorIDs"
	InproxyBrokerMatcherOfferLimitEntryCount                = "InproxyBrokerMatcherOfferLimitEntryCount"
	InproxyBrokerMatcherOfferRateLimitQuantity              = "InproxyBrokerMatcherOfferRateLimitQuantity"
	InproxyBrokerMatcherOfferRateLimitInterval              = "InproxyBrokerMatcherOfferRateLimitInterval"
	InproxyBrokerMatcherOfferMinimumDeadline                = "InproxyBrokerMatcherOfferMinimumDeadline"
	InproxyBrokerMatcherPrioritizeProxiesProbability        = "InproxyBrokerMatcherPrioritizeProxiesProbability"
	InproxyBrokerMatcherPrioritizeProxiesFilter             = "InproxyBrokerMatcherPrioritizeProxiesFilter"
	InproxyBrokerMatcherPrioritizeProxiesMinVersion         = "InproxyBrokerMatcherPrioritizeProxiesMinVersion"
	InproxyBrokerProxyAnnounceTimeout                       = "InproxyBrokerProxyAnnounceTimeout"
	InproxyBrokerClientOfferTimeout                         = "InproxyBrokerClientOfferTimeout"
	InproxyBrokerClientOfferPersonalTimeout                 = "InproxyBrokerClientOfferPersonalTimeout"
	InproxyBrokerPendingServerRequestsTTL                   = "InproxyBrokerPendingServerRequestsTTL"
	InproxyBrokerDSLRequestRateLimitQuantity                = "InproxyBrokerDSLRequestRateLimitQuantity"
	InproxyBrokerDSLRequestRateLimitInterval                = "InproxyBrokerDSLRequestRateLimitInterval"
	InproxySessionHandshakeRoundTripTimeout                 = "InproxySessionHandshakeRoundTripTimeout"
	InproxyProxyAnnounceRequestTimeout                      = "InproxyProxyAnnounceRequestTimeout"
	InproxyProxyAnnounceDelay                               = "InproxyProxyAnnounceDelay"
	InproxyProxyAnnounceDelayJitter                         = "InproxyProxyAnnounceDelayJitter"
	InproxyProxyAnnounceMaxBackoffDelay                     = "InproxyProxyAnnounceMaxBackoffDelay"
	InproxyProxyAnnounceCommonOverride                      = "InproxyProxyAnnounceCommonOverride"
	InproxyProxyAnnouncePersonalOverride                    = "InproxyProxyAnnouncePersonalOverride"
	InproxyProxyAnswerRequestTimeout                        = "InproxyProxyAnswerRequestTimeout"
	InproxyClientOfferRequestTimeout                        = "InproxyClientOfferRequestTimeout"
	InproxyClientOfferRequestPersonalTimeout                = "InproxyClientOfferRequestPersonalTimeout"
	InproxyClientRelayedPacketRequestTimeout                = "InproxyClientRelayedPacketRequestTimeout"
	InproxyClientDSLRequestTimeout                          = "InproxyClientDSLRequestTimeout"
	InproxyClientMaxBrokerClients                           = "InproxyClientMaxBrokerClients"
	InproxyProxyMaxBrokerClients                            = "InproxyProxyMaxBrokerClients"
	InproxyClientBrokerClientIdleTimeout                    = "InproxyClientBrokerClientIdleTimeout"
	InproxyClientShareBrokerClientTransportProbability      = "InproxyClientShareBrokerClientTransportProbability"
	InproxyProxyShareBrokerClientTransportProbability       = "InproxyProxyShareBrokerClientTransportProbability"
	InproxyProxyPersonalReturnHomePeriod                    = "InproxyProxyPersonalReturnHomePeriod"
	InproxyProxyPersonalReturnHomeJitter                    = "InproxyProxyPersonalReturnHomeJitter"
	InproxyBrokerRoundTripStatusCodeFailureThreshold        = "InproxyBrokerRoundTripStatusCodeFailureThreshold"
	InproxyLimitDTLSFingerprintsProbability                 = "InproxyLimitDTLSFingerprintsProbability"
	InproxyLimitDTLSFingerprints                            = "InproxyLimitDTLSFingerprints"
	InproxyDTLSFingerprintSelectRandomizedProbability       = "InproxyDTLSFingerprintSelectRandomizedProbability"
	InproxyWebRTCMediaStreamsProbability                    = "InproxyWebRTCMediaStreamsProbability"
	InproxyWebRTCDataChannelTrafficShapingProbability       = "InproxyWebRTCDataChannelTrafficShapingProbability"
	InproxyWebRTCDataChannelTrafficShapingParameters        = "InproxyWebRTCDataChannelTrafficShapingParameters"
	InproxyWebRTCMediaStreamsTrafficShapingProbability      = "InproxyWebRTCMediaStreamsTrafficShapingProbability"
	InproxyWebRTCMediaStreamsTrafficShapingParameters       = "InproxyWebRTCMediaStreamsTrafficShapingParameters"
	InproxySTUNServerAddresses                              = "InproxySTUNServerAddresses"
	InproxySTUNServerAddressesRFC5780                       = "InproxySTUNServerAddressesRFC5780"
	InproxyProxySTUNServerAddresses                         = "InproxyProxySTUNServerAddresses"
	InproxyProxySTUNServerAddressesRFC5780                  = "InproxyProxySTUNServerAddressesRFC5780"
	InproxyClientSTUNServerAddresses                        = "InproxyClientSTUNServerAddresses"
	InproxyClientSTUNServerAddressesRFC5780                 = "InproxyClientSTUNServerAddressesRFC5780"
	InproxyClientDiscoverNATProbability                     = "InproxyClientDiscoverNATProbability"
	InproxyDisableSTUN                                      = "InproxyDisableSTUN"
	InproxyDisableSTUNCandidateGathering                    = "InproxyDisableSTUNCandidateGathering"
	InproxyDisablePortMapping                               = "InproxyDisablePortMapping"
	InproxyDisableInboundForMobileNetworks                  = "InproxyDisableInboundForMobileNetworks"
	InproxyDisableIPv6ICECandidates                         = "InproxyDisableIPv6ICECandidates"
	InproxyProxyDisableSTUN                                 = "InproxyProxyDisableSTUN"
	InproxyProxyDisableSTUNCandidateGathering               = "InproxyProxyDisableSTUNCandidateGathering"
	InproxyProxyDisablePortMapping                          = "InproxyProxyDisablePortMapping"
	InproxyProxyDisableInboundForMobileNetworks             = "InproxyProxyDisableInboundForMobileNetworks"
	InproxyProxyDisableIPv6ICECandidates                    = "InproxyProxyDisableIPv6ICECandidates"
	InproxyClientDisableSTUN                                = "InproxyClientDisableSTUN"
	InproxyClientDisableSTUNCandidateGathering              = "InproxyClientDisableSTUNCandidateGathering"
	InproxyClientDisablePortMapping                         = "InproxyClientDisablePortMapping"
	InproxyClientDisableInboundForMobileNetworks            = "InproxyClientDisableInboundForMobileNetworks"
	InproxyClientDisableIPv6ICECandidates                   = "InproxyClientDisableIPv6ICECandidates"
	InproxyProxyDiscoverNATTimeout                          = "InproxyProxyDiscoverNATTimeout"
	InproxyClientDiscoverNATTimeout                         = "InproxyClientDiscoverNATTimeout"
	InproxyWebRTCAnswerTimeout                              = "InproxyWebRTCAnswerTimeout"
	InproxyWebRTCAwaitPortMappingTimeout                    = "InproxyWebRTCAwaitPortMappingTimeout"
	InproxyWebRTCAwaitICEGatheringTimeout                   = "InproxyWebRTCAwaitICEGatheringTimeout"
	InproxyProxyWebRTCAwaitReadyToProxyTimeout              = "InproxyProxyWebRTCAwaitReadyToProxyTimeout"
	InproxyClientWebRTCAwaitReadyToProxyTimeout             = "InproxyClientWebRTCAwaitReadyToProxyTimeout"
	InproxyProxyDestinationDialTimeout                      = "InproxyProxyDestinationDialTimeout"
	InproxyProxyRelayInactivityTimeout                      = "InproxyProxyRelayInactivityTimeout"
	InproxyPsiphonAPIRequestTimeout                         = "InproxyPsiphonAPIRequestTimeout"
	InproxyProxyTotalActivityNoticePeriod                   = "InproxyProxyTotalActivityNoticePeriod"
	InproxyClientDialRateLimitQuantity                      = "InproxyClientDialRateLimitQuantity"
	InproxyClientDialRateLimitInterval                      = "InproxyClientDialRateLimitInterval"
	InproxyClientNoMatchFailoverProbability                 = "InproxyClientNoMatchFailoverProbability"
	InproxyClientNoMatchFailoverPersonalProbability         = "InproxyClientNoMatchFailoverPersonalProbability"
	InproxyFrontingProviderClientMaxRequestTimeouts         = "InproxyFrontingProviderClientMaxRequestTimeouts"
	InproxyFrontingProviderServerMaxRequestTimeouts         = "InproxyFrontingProviderServerMaxRequestTimeouts"
	InproxyProxyOnBrokerClientFailedRetryPeriod             = "InproxyProxyOnBrokerClientFailedRetryPeriod"
	InproxyProxyIncompatibleNetworkTypes                    = "InproxyProxyIncompatibleNetworkTypes"
	InproxyClientIncompatibleNetworkTypes                   = "InproxyClientIncompatibleNetworkTypes"
	InproxyReplayRetainFailedProbability                    = "InproxyReplayRetainFailedProbability"
	InproxyProxyDisableWaitToShareSession                   = "InproxyProxyDisableWaitToShareSession"
	InproxyClientDisableWaitToShareSession                  = "InproxyClientDisableWaitToShareSession"
	InproxyTunnelProtocolPreferProbability                  = "InproxyTunnelProtocolPreferProbability"
	InproxyTunnelProtocolForceSelectionCount                = "InproxyTunnelProtocolForceSelectionCount"
	InproxyEnableProxyQuality                               = "InproxyEnableProxyQuality"
	InproxyEnableProxyQualityClientRegions                  = "InproxyEnableProxyQualityClientRegions"
	InproxyProxyQualityTargetUpstreamBytes                  = "InproxyProxyQualityTargetUpstreamBytes"
	InproxyProxyQualityTargetDownstreamBytes                = "InproxyProxyQualityTargetDownstreamBytes"
	InproxyProxyQualityTargetDuration                       = "InproxyProxyQualityTargetDuration"
	InproxyProxyQualityReporterTrustedCACertificates        = "InproxyProxyQualityReporterTrustedCACertificates"
	InproxyProxyQualityReporterAdditionalHeaders            = "InproxyProxyQualityReporterAdditionalHeaders"
	InproxyProxyQualityReporterMaxRequestEntries            = "InproxyProxyQualityReporterMaxRequestEntries"
	InproxyProxyQualityReporterRequestDelay                 = "InproxyProxyQualityReporterRequestDelay"
	InproxyProxyQualityReporterRequestTimeout               = "InproxyProxyQualityReporterRequestTimeout"
	InproxyProxyQualityReporterRequestRetries               = "InproxyProxyQualityReporterRequestRetries"
	InproxyProxyQualityTTL                                  = "InproxyProxyQualityTTL"
	InproxyProxyQualityPendingFailedMatchDeadline           = "InproxyProxyQualityPendingFailedMatchDeadline"
	InproxyProxyQualityFailedMatchThreshold                 = "InproxyProxyQualityFailedMatchThreshold"
	NetworkIDCacheTTL                                       = "NetworkIDCacheTTL"
	ServerDNSResolverCacheMaxSize                           = "ServerDNSResolverCacheMaxSize"
	ServerDNSResolverCacheTTL                               = "ServerDNSResolverCacheTTL"
	CheckServerEntryTagsEnabled                             = "CheckServerEntryTagsEnabled"
	CheckServerEntryTagsPeriod                              = "CheckServerEntryTagsPeriod"
	CheckServerEntryTagsRepeatRatio                         = "CheckServerEntryTagsRepeatRatio"
	CheckServerEntryTagsRepeatMinimum                       = "CheckServerEntryTagsRepeatMinimum"
	CheckServerEntryTagsMaxSendBytes                        = "CheckServerEntryTagsMaxSendBytes"
	CheckServerEntryTagsMaxWorkTime                         = "CheckServerEntryTagsMaxWorkTime"
	ServerEntryPruneDialPortNumberZero                      = "ServerEntryPruneDialPortNumberZero"
	CompressTactics                                         = "CompressTactics"
	DSLRelayServiceAddress                                  = "DSLRelayServiceAddress"
	DSLRelayMaxHttpConns                                    = "DSLRelayMaxHttpConns"
	DSLRelayMaxHttpIdleConns                                = "DSLRelayMaxHttpIdleConns"
	DSLRelayHttpIdleConnTimeout                             = "DSLRelayHttpIdleConnTimeout"
	DSLRelayRequestTimeout                                  = "DSLRelayRequestTimeout"
	DSLRelayRetryCount                                      = "DSLRelayRetryCount"
	DSLRelayServerEntryCacheTTL                             = "DSLRelayServerEntryCacheTTL"
	DSLRelayServerEntryCacheMaxSize                         = "DSLRelayServerEntryCacheMaxSize"
	DSLRelayOSLFileSpecCacheTTL                             = "DSLRelayOSLFileSpecCacheTTL"
	DSLRelayOSLFileSpecCacheMaxSize                         = "DSLRelayOSLFileSpecCacheMaxSize"
	EnableDSLFetcher                                        = "EnableDSLFetcher"
	DSLFetcherTunneledRequestTimeout                        = "DSLFetcherTunneledRequestTimeout"
	DSLFetcherTunneledRequestRetryCount                     = "DSLFetcherTunneledRequestRetryCount"
	DSLFetcherTunneledRequestRetryDelay                     = "DSLFetcherTunneledRequestRetryDelay"
	DSLFetcherTunneledRequestRetryDelayJitter               = "DSLFetcherTunneledRequestRetryDelayJitter"
	DSLFetcherTunneledFetchTTL                              = "DSLFetcherTunneledFetchTTL"
	DSLFetcherTunneledDiscoverServerEntriesMinCount         = "DSLFetcherTunneledDiscoverServerEntriesMinCount"
	DSLFetcherTunneledDiscoverServerEntriesMaxCount         = "DSLFetcherTunneledDiscoverServerEntriesMaxCount"
	DSLFetcherTunneledGetServerEntriesMinCount              = "DSLFetcherTunneledGetServerEntriesMinCount"
	DSLFetcherTunneledGetServerEntriesMaxCount              = "DSLFetcherTunneledGetServerEntriesMaxCount"
	DSLFetcherUntunneledRequestTimeout                      = "DSLFetcherUntunneledRequestTimeout"
	DSLFetcherUntunneledRequestRetryCount                   = "DSLFetcherUntunneledRequestRetryCount"
	DSLFetcherUntunneledRequestRetryDelay                   = "DSLFetcherUntunneledRequestRetryDelay"
	DSLFetcherUntunneledRequestRetryDelayJitter             = "DSLFetcherUntunneledRequestRetryDelayJitter"
	DSLFetcherUntunneledFetchTTL                            = "DSLFetcherUntunneledFetchTTL"
	DSLFetcherUntunneledDiscoverServerEntriesMinCount       = "DSLFetcherUntunneledDiscoverServerEntriesMinCount"
	DSLFetcherUntunneledDiscoverServerEntriesMaxCount       = "DSLFetcherUntunneledDiscoverServerEntriesMaxCount"
	DSLFetcherUntunneledGetServerEntriesMinCount            = "DSLFetcherUntunneledGetServerEntriesMinCount"
	DSLFetcherUntunneledGetServerEntriesMaxCount            = "DSLFetcherUntunneledGetServerEntriesMaxCount"
	DSLFetcherGetLastActiveOSLsTTL                          = "DSLFetcherGetLastActiveOSLsTTL"
	DSLFetcherGetOSLFileSpecsMinCount                       = "DSLFetcherGetOSLFileSpecsMinCount"
	DSLFetcherGetOSLFileSpecsMaxCount                       = "DSLFetcherGetOSLFileSpecsMaxCount"
	DSLAccessTokenDisableRegistration                       = "DSLAccessTokenDisableRegistration"
	DSLAccessTokenRegistrationRefreshTTL                    = "DSLAccessTokenRegistrationRefreshTTL"
	DSLPrioritizeDialNewServerEntryProbability              = "DSLPrioritizeDialNewServerEntryProbability"
	DSLPrioritizeDialExistingServerEntryProbability         = "DSLPrioritizeDialExistingServerEntryProbability"
	DSLPrioritizeDialRetainFailedProbability                = "DSLPrioritizeDialRetainFailedProbability"
	DSLPrioritizeDialPlaceholderTTL                         = "DSLPrioritizeDialPlaceholderTTL"
	ServerEntryIteratorMaxMoveToFront                       = "ServerEntryIteratorMaxMoveToFront"
	ServerEntryIteratorResetProbability                     = "ServerEntryIteratorResetProbability"
	MeekPayloadPaddingProbability                           = "MeekPayloadPaddingProbability"
	MeekPayloadPaddingLimitTunnelProtocols                  = "MeekPayloadPaddingLimitTunnelProtocols"
	MeekPayloadPaddingClientOmitProbability                 = "MeekPayloadPaddingClientOmitProbability"
	MeekPayloadPaddingClientMinSize                         = "MeekPayloadPaddingClientMinSize"
	MeekPayloadPaddingClientMaxSize                         = "MeekPayloadPaddingClientMaxSize"
	MeekPayloadPaddingServerOmitProbability                 = "MeekPayloadPaddingServerOmitProbability"
	MeekPayloadPaddingServerMinSize                         = "MeekPayloadPaddingServerMinSize"
	MeekPayloadPaddingServerMaxSize                         = "MeekPayloadPaddingServerMaxSize"
	ProxyProtocolHeaderTargetDestinationAddresses           = "ProxyProtocolHeaderTargetDestinationAddresses"
	ProxyProtocolHeaderDefaultEnableProbability             = "ProxyProtocolHeaderDefaultEnableProbability"
	SSHChannelWindowSize                                    = "SSHChannelWindowSize"
	SSHPacketTunnelChannelWindowSize                        = "SSHPacketTunnelChannelWindowSize"
	DisableServerEntriesReporter                            = "DisableServerEntriesReporter"
	LightProxyDisableFallback                               = "LightProxyDisableFallback"
	LightProxyCustomHostNameRegexes                         = "LightProxyCustomHostNameRegexes"
	LightProxyCustomHostNameProbability                     = "LightProxyCustomHostNameProbability"
	LightProxyTunnelInactiveThreshold                       = "LightProxyTunnelInactiveThreshold"
	LightProxyDialTimeout                                   = "LightProxyDialTimeout"
	LightProxyInactivityTimeout                             = "LightProxyInactivityTimeout"
	LightProxyLimitDestinationAddresses                     = "LightProxyLimitDestinationAddresses"
	LightTunnelProxyPreHeaderDeadlineMin                    = "LightTunnelProxyPreHeaderDeadlineMin"
	LightTunnelProxyPreHeaderDeadlineMax                    = "LightTunnelProxyPreHeaderDeadlineMax"
	LightTunnelProxyUpstreamDialTimeout                     = "LightTunnelProxyUpstreamDialTimeout"
	LightTunnelProxyRelayInactivityTimeout                  = "LightTunnelProxyRelayInactivityTimeout"
	LightTunnelProxyPerIPRateLimitQuantity                  = "LightTunnelProxyPerIPRateLimitQuantity"
	LightTunnelProxyPerIPRateLimitInterval                  = "LightTunnelProxyPerIPRateLimitInterval"
	LightTunnelProxyPerIPMaxConcurrent                      = "LightTunnelProxyPerIPMaxConcurrent"
	LightTunnelProxyTotalActivityNoticePeriod               = "LightTunnelProxyTotalActivityNoticePeriod"
	LightTunnelProxyReportPaddingMinBytes                   = "LightTunnelProxyReportPaddingMinBytes"
	LightTunnelProxyReportPaddingMaxBytes                   = "LightTunnelProxyReportPaddingMaxBytes"
	LightTunnelIngressLimitTLSProfiles                      = "LightTunnelIngressLimitTLSProfiles"
	LightTunnelIngressLimitTLSProfilesProbability           = "LightTunnelIngressLimitTLSProfilesProbability"
	LightTunnelIngressSelectRandomizedTLSProfileProbability = "LightTunnelIngressSelectRandomizedTLSProfileProbability"
	LightTunnelIngressLimitQUICVersions                     = "LightTunnelIngressLimitQUICVersions"
	LightTunnelIngressLimitQUICVersionsProbability          = "LightTunnelIngressLimitQUICVersionsProbability"
	LightTunnelIngressCustomHostNameRegexes                 = "LightTunnelIngressCustomHostNameRegexes"
	LightTunnelIngressCustomHostNameProbability             = "LightTunnelIngressCustomHostNameProbability"
	LightTunnelTLSFragmentClientHelloProbability            = "LightTunnelTLSFragmentClientHelloProbability"
	LightTunnelTLSPaddingProbability                        = "LightTunnelTLSPaddingProbability"
	LightTunnelMinTLSPadding                                = "LightTunnelMinTLSPadding"
	LightTunnelMaxTLSPadding                                = "LightTunnelMaxTLSPadding"
	LightTunnelEgressLimitTLSProfiles                       = "LightTunnelEgressLimitTLSProfiles"
	LightTunnelEgressSelectRandomizedTLSProfileProbability  = "LightTunnelEgressSelectRandomizedTLSProfileProbability"
	LightTunnelEgressLimitQUICVersions                      = "LightTunnelEgressLimitQUICVersions"
	LightTunnelEgressCustomHostNameRegexes                  = "LightTunnelEgressCustomHostNameRegexes"
	LightTunnelEgressCustomHostNameProbability              = "LightTunnelEgressCustomHostNameProbability"
	LightTunnelPersonalPairingDialRateLimitQuantity         = "LightTunnelPersonalPairingDialRateLimitQuantity"
	LightTunnelPersonalPairingDialRateLimitInterval         = "LightTunnelPersonalPairingDialRateLimitInterval"
	HomepageURLQueryParameterClientFeatures                 = "HomepageURLQueryParameterClientFeatures"

	// Retired parameters

	LightProxyUseRecommendedSNIProbability         = "LightProxyUseRecommendedSNIProbability"
	LightProxyDisable                              = "LightProxyDisable"
	ReplayRandomizedTLSProfile                     = "ReplayRandomizedTLSProfile"
	InproxyAllBrokerPublicKeys                     = "InproxyAllBrokerPublicKeys"
	InproxyTunnelProtocolSelectionProbability      = "InproxyTunnelProtocolSelectionProbability"
	ReplayIgnoreChangedConfigState                 = "ReplayIgnoreChangedConfigState"
	DestinationBytesMetricsASN                     = "DestinationBytesMetricsASN"
	InproxyDTLSRandomizationProbability            = "InproxyDTLSRandomizationProbability"
	InproxyPersonalPairingConnectionWorkerPoolSize = "InproxyPersonalPairingConnectionWorkerPoolSize"
	InproxyClientOfferRetryDelay                   = "InproxyClientOfferRetryDelay"
	InproxyClientOfferRetryJitter                  = "InproxyClientOfferRetryJitter"
)

const (
	useNetworkLatencyMultiplier = 1
	serverSideOnly              = 2
)

// defaultParameters specifies the type, default value, and minimum value for
// all dynamically configurable client and server parameters.
//
// Do not change the names or types of existing values, as that can break
// client logic or cause parameters to not be applied.
//
// Minimum values are a fail-safe for cases where lower values would break the
// client logic. For example, setting a ConnectionWorkerPoolSize of 0 would
// make the client never connect.
var defaultParameters = map[string]struct {
	value   interface{}
	minimum interface{}
	flags   int32
}{
	// NetworkLatencyMultiplier defaults to 0, meaning off. But when set, it
	// must be a multiplier >= 1.

	NetworkLatencyMultiplier:       {value: 0.0, minimum: 1.0},
	NetworkLatencyMultiplierMin:    {value: 1.0, minimum: 1.0},
	NetworkLatencyMultiplierMax:    {value: 3.0, minimum: 1.0},
	NetworkLatencyMultiplierLambda: {value: 2.0, minimum: 0.001},

	TacticsWaitPeriod:        {value: 5 * time.Second, minimum: 0 * time.Second, flags: useNetworkLatencyMultiplier},
	TacticsRetryPeriod:       {value: 2 * time.Second, minimum: 1 * time.Millisecond},
	TacticsRetryPeriodMax:    {value: 5 * time.Minute, minimum: 1 * time.Millisecond},
	TacticsRetryPeriodJitter: {value: 0.3, minimum: 0.0},
	TacticsTimeout:           {value: 2 * time.Minute, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},

	ConnectionWorkerPoolSize:                 {value: 10, minimum: 1},
	PersonalPairingConnectionWorkerPoolSize:  {value: 2, minimum: 1},
	TunnelPoolSize:                           {value: 1, minimum: 1},
	TunnelConnectTimeout:                     {value: 20 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	EstablishTunnelTimeout:                   {value: 300 * time.Second, minimum: time.Duration(0)},
	EstablishTunnelWorkTime:                  {value: 60 * time.Second, minimum: 1 * time.Second},
	EstablishTunnelPausePeriod:               {value: 2 * time.Second, minimum: 1 * time.Millisecond},
	EstablishTunnelNoServersPausePeriod:      {value: 250 * time.Millisecond, minimum: 1 * time.Millisecond},
	EstablishTunnelPausePeriodJitter:         {value: 0.1, minimum: 0.0},
	EstablishTunnelServerAffinityGracePeriod: {value: 1 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	StaggerConnectionWorkersPeriod:           {value: time.Duration(0), minimum: time.Duration(0)},
	StaggerConnectionWorkersJitter:           {value: 0.1, minimum: 0.0},
	LimitIntensiveConnectionWorkers:          {value: 0, minimum: 0},
	UpstreamProxyErrorMinWaitDuration:        {value: 10 * time.Second, minimum: time.Duration(0)},
	UpstreamProxyErrorMaxWaitDuration:        {value: 30 * time.Second, minimum: time.Duration(0)},
	TunnelOperateShutdownTimeout:             {value: 1 * time.Second, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	TunnelPortForwardDialTimeout:             {value: 10 * time.Second, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	PacketTunnelReadTimeout:                  {value: 10 * time.Second, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	TunnelRateLimits:                         {value: common.RateLimits{}},

	// PrioritizeTunnelProtocols parameters are obsoleted by InitialLimitTunnelProtocols.
	// TODO: remove once no longer required for older clients.
	PrioritizeTunnelProtocolsProbability:    {value: 1.0, minimum: 0.0},
	PrioritizeTunnelProtocols:               {value: protocol.TunnelProtocols{}},
	PrioritizeTunnelProtocolsCandidateCount: {value: 10, minimum: 0},

	InitialLimitTunnelProtocolsProbability:    {value: 1.0, minimum: 0.0},
	InitialLimitTunnelProtocols:               {value: protocol.TunnelProtocols{}},
	InitialLimitTunnelProtocolsCandidateCount: {value: 0, minimum: 0},

	LimitTunnelProtocolsProbability: {value: 1.0, minimum: 0.0},
	LimitTunnelProtocols:            {value: protocol.TunnelProtocols{}},

	LimitTunnelDialPortNumbersProbability: {value: 1.0, minimum: 0.0},
	LimitTunnelDialPortNumbers:            {value: TunnelProtocolPortLists{}},

	LimitTLSProfilesProbability:           {value: 1.0, minimum: 0.0},
	LimitTLSProfiles:                      {value: protocol.TLSProfiles{}},
	UseOnlyCustomTLSProfiles:              {value: false},
	CustomTLSProfiles:                     {value: protocol.CustomTLSProfiles{}},
	SelectRandomizedTLSProfileProbability: {value: 0.25, minimum: 0.0},
	NoDefaultTLSSessionIDProbability:      {value: 0.5, minimum: 0.0},
	DisableFrontingProviderTLSProfiles:    {value: protocol.LabeledTLSProfiles{}},

	LimitQUICVersionsProbability:                 {value: 1.0, minimum: 0.0},
	LimitQUICVersions:                            {value: protocol.QUICVersions{}},
	DisableFrontingProviderQUICVersions:          {value: protocol.LabeledQUICVersions{}},
	QUICDialEarlyProbability:                     {value: 1.0, minimum: 0.0},
	QUICObfuscatedPSKProbability:                 {value: 0.5, minimum: 0.0},
	QUICDisableClientPathMTUDiscoveryProbability: {value: 0.0, minimum: 0.0},

	FragmentorProbability:              {value: 0.5, minimum: 0.0},
	FragmentorLimitProtocols:           {value: protocol.TunnelProtocols{}},
	FragmentorMinTotalBytes:            {value: 0, minimum: 0},
	FragmentorMaxTotalBytes:            {value: 0, minimum: 0},
	FragmentorMinWriteBytes:            {value: 1, minimum: 1},
	FragmentorMaxWriteBytes:            {value: 1500, minimum: 1},
	FragmentorMinDelay:                 {value: time.Duration(0), minimum: time.Duration(0)},
	FragmentorMaxDelay:                 {value: 10 * time.Millisecond, minimum: time.Duration(0)},
	FragmentorDownstreamProbability:    {value: 0.5, minimum: 0.0, flags: serverSideOnly},
	FragmentorDownstreamLimitProtocols: {value: protocol.TunnelProtocols{}, flags: serverSideOnly},
	FragmentorDownstreamMinTotalBytes:  {value: 0, minimum: 0, flags: serverSideOnly},
	FragmentorDownstreamMaxTotalBytes:  {value: 0, minimum: 0, flags: serverSideOnly},
	FragmentorDownstreamMinWriteBytes:  {value: 1, minimum: 1, flags: serverSideOnly},
	FragmentorDownstreamMaxWriteBytes:  {value: 1500, minimum: 1, flags: serverSideOnly},
	FragmentorDownstreamMinDelay:       {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	FragmentorDownstreamMaxDelay:       {value: 10 * time.Millisecond, minimum: time.Duration(0), flags: serverSideOnly},

	// The Psiphon server will reject obfuscated SSH seed messages with
	// padding greater than OBFUSCATE_MAX_PADDING.
	// obfuscator.NewClientObfuscator will ignore invalid min/max padding
	// configurations.

	ObfuscatedSSHMinPadding: {value: 0, minimum: 0},
	ObfuscatedSSHMaxPadding: {value: obfuscator.OBFUSCATE_MAX_PADDING, minimum: 0},

	AdditionalCustomHeaders: {value: make(http.Header)},

	// Speed test and SSH keep alive padding is intended to frustrate
	// fingerprinting and should not exceed ~1 IP packet size.
	//
	// Currently, each serialized speed test sample, populated with real
	// values, is approximately 100 bytes. All SpeedTestMaxSampleCount samples
	// are loaded into memory are sent as API inputs.

	SpeedTestPaddingMinBytes: {value: 0, minimum: 0},
	SpeedTestPaddingMaxBytes: {value: 256, minimum: 0},
	SpeedTestMaxSampleCount:  {value: 5, minimum: 1},

	// The Psiphon server times out inactive tunnels after 5 minutes, so this
	// is a soft max for SSHKeepAlivePeriodMax.

	SSHKeepAliveSpeedTestSampleProbability:       {value: 0.5, minimum: 0.0},
	SSHKeepAlivePaddingMinBytes:                  {value: 0, minimum: 0},
	SSHKeepAlivePaddingMaxBytes:                  {value: 256, minimum: 0},
	SSHKeepAlivePeriodMin:                        {value: 1 * time.Minute, minimum: 1 * time.Second},
	SSHKeepAlivePeriodMax:                        {value: 2 * time.Minute, minimum: 1 * time.Second},
	SSHKeepAlivePeriodicTimeout:                  {value: 30 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	SSHKeepAlivePeriodicInactivePeriod:           {value: 10 * time.Second, minimum: 1 * time.Second},
	SSHKeepAliveProbeTimeout:                     {value: 5 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	SSHKeepAliveProbeInactivePeriod:              {value: 10 * time.Second, minimum: 1 * time.Second},
	SSHKeepAliveNetworkConnectivityPollingPeriod: {value: 500 * time.Millisecond, minimum: 1 * time.Millisecond},
	SSHKeepAliveResetOnFailureProbability:        {value: 0.0, minimum: 0.0},
	SSHKeepAliveResumeProbeTimeout:               {value: 2500 * time.Millisecond, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	SSHKeepAliveResumeProbeInactivePeriod:        {value: 1 * time.Second, minimum: 0 * time.Millisecond},
	SSHKeepAliveResumeReconnectInactivePeriod:    {value: 2*time.Minute + 1*time.Second, minimum: 0 * time.Millisecond},

	HTTPProxyOriginServerTimeout:       {value: 15 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	HTTPProxyMaxIdleConnectionsPerHost: {value: 50, minimum: 0},

	FetchRemoteServerListTimeout:       {value: 30 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	FetchRemoteServerListRetryPeriod:   {value: 30 * time.Second, minimum: 1 * time.Millisecond},
	FetchRemoteServerListStalePeriod:   {value: 6 * time.Hour, minimum: 1 * time.Hour},
	RemoteServerListSignaturePublicKey: {value: ""},
	RemoteServerListURLs:               {value: TransferURLs{}},
	ObfuscatedServerListRootURLs:       {value: TransferURLs{}},

	PsiphonAPIRequestTimeout: {value: 10 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},

	PsiphonAPIStatusRequestPeriodMin:      {value: 5 * time.Minute, minimum: 1 * time.Second},
	PsiphonAPIStatusRequestPeriodMax:      {value: 10 * time.Minute, minimum: 1 * time.Second},
	PsiphonAPIStatusRequestShortPeriodMin: {value: 5 * time.Second, minimum: 1 * time.Second},
	PsiphonAPIStatusRequestShortPeriodMax: {value: 10 * time.Second, minimum: 1 * time.Second},
	// PsiphonAPIPersistentStatsMaxCount parameter is obsoleted by PersistentStatsMaxSendBytes.
	// TODO: remove once no longer required for older clients.
	PsiphonAPIPersistentStatsMaxCount: {value: 100, minimum: 1},
	// PsiphonAPIStatusRequestPadding parameters are obsoleted by APIRequestUp/DownstreamPadding.
	// TODO: remove once no longer required for older clients.
	PsiphonAPIStatusRequestPaddingMinBytes: {value: 0, minimum: 0},
	PsiphonAPIStatusRequestPaddingMaxBytes: {value: 256, minimum: 0},

	PsiphonAPIConnectedRequestRetryPeriod: {value: 5 * time.Second, minimum: 1 * time.Millisecond},

	PsiphonAPIClientEventReportDelayMin: {value: 50 * time.Millisecond, minimum: time.Duration(0)},
	PsiphonAPIClientEventReportDelayMax: {value: 250 * time.Millisecond, minimum: time.Duration(0)},

	// Report limit must not exceed the server.CLIENT_EVENTS_MAX_COUNT_PER_TUNNEL.
	// Length limit must not exceed the server.CLIENT_EVENTS_MAX_LENGTH.
	PsiphonAPIClientEventReportLimit: {value: 128, minimum: 0},
	PsiphonAPIClientEventLengthLimit: {value: 64, minimum: 0},

	// FetchSplitTunnelRoutesTimeout, SplitTunnelRoutesURLFormat,
	// SplitTunnelRoutesSignaturePublicKey and SplitTunnelDNSServer are obsoleted
	// by the server-assisted split tunnel implementation.
	// TODO: remove once no longer required for older clients.
	FetchSplitTunnelRoutesTimeout:       {value: 60 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	SplitTunnelRoutesURLFormat:          {value: ""},
	SplitTunnelRoutesSignaturePublicKey: {value: ""},
	SplitTunnelDNSServer:                {value: ""},

	SplitTunnelClassificationTTL:        {value: 24 * time.Hour, minimum: 0 * time.Second},
	SplitTunnelClassificationMaxEntries: {value: 65536, minimum: 0},

	FetchUpgradeTimeout:                {value: 60 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	FetchUpgradeRetryPeriod:            {value: 30 * time.Second, minimum: 1 * time.Millisecond},
	FetchUpgradeStalePeriod:            {value: 6 * time.Hour, minimum: 1 * time.Hour},
	UpgradeDownloadURLs:                {value: TransferURLs{}},
	UpgradeDownloadClientVersionHeader: {value: ""},
	UpgradeTacticsWaitPeriod:           {value: 5 * time.Second, minimum: 0 * time.Second, flags: useNetworkLatencyMultiplier},

	TotalBytesTransferredNoticePeriod:      {value: 5 * time.Minute, minimum: 1 * time.Second},
	TotalBytesTransferredEmitMemoryMetrics: {value: true},

	// The meek server times out inactive sessions after 45 seconds, so this
	// is a soft max for MeekMaxPollInterval,  MeekRoundTripTimeout, and
	// MeekRoundTripRetryDeadline.
	//
	// MeekCookieMaxPadding cannot exceed common.OBFUSCATE_SEED_LENGTH.
	//
	// MeekMinTLSPadding/MeekMaxTLSPadding are subject to TLS server limitations.
	//
	// MeekMinLimitRequestPayloadLength/MeekMaxLimitRequestPayloadLength
	// cannot exceed server.MEEK_MAX_REQUEST_PAYLOAD_LENGTH.

	MeekDialDomainsOnly:                        {value: false},
	MeekLimitBufferSizes:                       {value: false},
	MeekCookieMaxPadding:                       {value: 256, minimum: 0},
	MeekFullReceiveBufferLength:                {value: 4194304, minimum: 1024},
	MeekReadPayloadChunkLength:                 {value: 65536, minimum: 1024},
	MeekLimitedFullReceiveBufferLength:         {value: 131072, minimum: 1024},
	MeekLimitedReadPayloadChunkLength:          {value: 4096, minimum: 1024},
	MeekMinPollInterval:                        {value: 100 * time.Millisecond, minimum: 1 * time.Millisecond},
	MeekMinPollIntervalJitter:                  {value: 0.3, minimum: 0.0},
	MeekMaxPollInterval:                        {value: 5 * time.Second, minimum: 1 * time.Millisecond},
	MeekMaxPollIntervalJitter:                  {value: 0.1, minimum: 0.0},
	MeekPollIntervalMultiplier:                 {value: 1.5, minimum: 0.0},
	MeekPollIntervalJitter:                     {value: 0.1, minimum: 0.0},
	MeekApplyPollIntervalMultiplierProbability: {value: 0.5, minimum: 0.0},
	MeekRoundTripRetryDeadline:                 {value: 5 * time.Second, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	MeekRoundTripRetryMinDelay:                 {value: 50 * time.Millisecond, minimum: time.Duration(0)},
	MeekRoundTripRetryMaxDelay:                 {value: 1 * time.Second, minimum: time.Duration(0)},
	MeekRoundTripRetryMultiplier:               {value: 2.0, minimum: 0.0},
	MeekRoundTripTimeout:                       {value: 20 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	MeekTrafficShapingProbability:              {value: 1.0, minimum: 0.0},
	MeekTrafficShapingLimitProtocols:           {value: protocol.TunnelProtocols{}},
	MeekMinTLSPadding:                          {value: 0, minimum: 0},
	MeekMaxTLSPadding:                          {value: 0, minimum: 0},
	MeekMinLimitRequestPayloadLength:           {value: 65536, minimum: 1},
	MeekMaxLimitRequestPayloadLength:           {value: 65536, minimum: 1},
	MeekRedialTLSProbability:                   {value: 0.0, minimum: 0.0},
	MeekAlternateCookieNameProbability:         {value: 0.5, minimum: 0.0},
	MeekAlternateContentTypeProbability:        {value: 0.5, minimum: 0.0},

	TransformHostNameProbability: {value: 0.5, minimum: 0.0},
	PickUserAgentProbability:     {value: 0.5, minimum: 0.0},

	InitialLivenessTest:            {value: make(LivenessTestSpecs)},
	LivenessTest:                   {value: make(LivenessTestSpecs)},
	LivenessTestMinUpstreamBytes:   {value: 0, minimum: 0},
	LivenessTestMaxUpstreamBytes:   {value: 0, minimum: 0},
	LivenessTestMinDownstreamBytes: {value: 0, minimum: 0},
	LivenessTestMaxDownstreamBytes: {value: 0, minimum: 0},

	ReplayCandidateCount:                      {value: 10, minimum: -1},
	ReplayDialParametersTTL:                   {value: 24 * time.Hour, minimum: time.Duration(0)},
	ReplayTargetUpstreamBytes:                 {value: 0, minimum: 0},
	ReplayTargetDownstreamBytes:               {value: 0, minimum: 0},
	ReplayTargetTunnelDuration:                {value: 1 * time.Second, minimum: time.Duration(0)},
	ReplayLaterRoundMoveToFrontProbability:    {value: 0.0, minimum: 0.0},
	ReplayRetainFailedProbability:             {value: 0.5, minimum: 0.0},
	ReplayIgnoreChangedConfigState:            {value: false},
	ReplayIgnoreChangedConfigStateProbability: {value: 0.0, minimum: 0.0},
	ReplayBPF:                            {value: true},
	ReplaySSH:                            {value: true},
	ReplayObfuscatorPadding:              {value: true},
	ReplayFragmentor:                     {value: true},
	ReplayTLSProfile:                     {value: true},
	ReplayFronting:                       {value: true},
	ReplayHostname:                       {value: true},
	ReplayQUICVersion:                    {value: true},
	ReplayObfuscatedQUIC:                 {value: true},
	ReplayObfuscatedQUICNonceTransformer: {value: true},
	ReplayConjureRegistration:            {value: true},
	ReplayConjureTransport:               {value: true},
	ReplayLivenessTest:                   {value: true},
	ReplayUserAgent:                      {value: true},
	ReplayAPIRequestPadding:              {value: true},
	ReplayHoldOffTunnel:                  {value: true},
	ReplayResolveParameters:              {value: true},
	ReplayHTTPTransformerParameters:      {value: true},
	ReplayOSSHSeedTransformerParameters:  {value: true},
	ReplayOSSHPrefix:                     {value: true},
	ReplayShadowsocksPrefix:              {value: true},
	ReplayTLSFragmentClientHello:         {value: true},
	ReplayInproxyWebRTC:                  {value: true},
	ReplayInproxySTUN:                    {value: true},
	ReplayMeekPayloadPadding:             {value: true},

	APIRequestUpstreamPaddingMinBytes:   {value: 0, minimum: 0},
	APIRequestUpstreamPaddingMaxBytes:   {value: 1024, minimum: 0},
	APIRequestDownstreamPaddingMinBytes: {value: 0, minimum: 0},
	APIRequestDownstreamPaddingMaxBytes: {value: 1024, minimum: 0},

	PersistentStatsMaxStoreRecords:                   {value: 200, minimum: 1},
	PersistentStatsMaxSendBytes:                      {value: 65536, minimum: 1},
	RecordRemoteServerListPersistentStatsProbability: {value: 1.0, minimum: 0.0},
	RecordFailedTunnelPersistentStatsProbability:     {value: 0.0, minimum: 0.0},

	ServerEntryMinimumAgeForPruning: {value: 7 * 24 * time.Hour, minimum: 24 * time.Hour},

	ApplicationParameters: {value: KeyValues{}},

	BPFServerTCPProgram:     {value: (*BPFProgramSpec)(nil), flags: serverSideOnly},
	BPFServerTCPProbability: {value: 0.5, minimum: 0.0, flags: serverSideOnly},
	BPFClientTCPProgram:     {value: (*BPFProgramSpec)(nil)},
	BPFClientTCPProbability: {value: 0.5, minimum: 0.0},

	ServerPacketManipulationSpecs:       {value: PacketManipulationSpecs{}, flags: serverSideOnly},
	ServerProtocolPacketManipulations:   {value: make(ProtocolPacketManipulations), flags: serverSideOnly},
	ServerPacketManipulationProbability: {value: 0.5, minimum: 0.0, flags: serverSideOnly},

	FeedbackUploadURLs:          {value: TransferURLs{}},
	FeedbackEncryptionPublicKey: {value: ""},
	FeedbackTacticsWaitPeriod:   {value: 5 * time.Second, minimum: 0 * time.Second, flags: useNetworkLatencyMultiplier},
	FeedbackUploadMaxAttempts:   {value: 5, minimum: 0},
	// TODO: rename -- remove "Seconds" suffix
	FeedbackUploadRetryMinDelaySeconds: {value: 1 * time.Minute, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	FeedbackUploadRetryMaxDelaySeconds: {value: 5 * time.Minute, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	FeedbackUploadTimeoutSeconds:       {value: 30 * time.Second, minimum: 0 * time.Second, flags: useNetworkLatencyMultiplier},

	ServerReplayPacketManipulation:    {value: true, flags: serverSideOnly},
	ServerReplayFragmentor:            {value: true, flags: serverSideOnly},
	ServerReplayUnknownGeoIP:          {value: false, flags: serverSideOnly},
	ServerReplayTTL:                   {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	ServerReplayTargetWaitDuration:    {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	ServerReplayTargetTunnelDuration:  {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	ServerReplayTargetUpstreamBytes:   {value: 0, minimum: 0, flags: serverSideOnly},
	ServerReplayTargetDownstreamBytes: {value: 0, minimum: 0, flags: serverSideOnly},
	ServerReplayFailedCountThreshold:  {value: 0, minimum: 0, flags: serverSideOnly},

	ServerBurstUpstreamTargetBytes:   {value: 0, minimum: 0, flags: serverSideOnly},
	ServerBurstUpstreamDeadline:      {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	ServerBurstDownstreamTargetBytes: {value: 0, minimum: 0, flags: serverSideOnly},
	ServerBurstDownstreamDeadline:    {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	ClientBurstUpstreamTargetBytes:   {value: 0, minimum: 0},
	ClientBurstUpstreamDeadline:      {value: time.Duration(0), minimum: time.Duration(0)},
	ClientBurstDownstreamTargetBytes: {value: 0, minimum: 0},
	ClientBurstDownstreamDeadline:    {value: time.Duration(0), minimum: time.Duration(0)},

	ConjureCachedRegistrationTTL: {value: time.Duration(0), minimum: time.Duration(0)},
	// ConjureAPIRegistrarURL parameter is obsoleted by ConjureAPIRegistrarBidirectionalURL.
	// TODO: remove once no longer required for older clients.
	ConjureAPIRegistrarURL:                   {value: ""},
	ConjureAPIRegistrarBidirectionalURL:      {value: ""},
	ConjureAPIRegistrarFrontingSpecs:         {value: FrontingSpecs{}},
	ConjureAPIRegistrarMinDelay:              {value: time.Duration(0), minimum: time.Duration(0)},
	ConjureAPIRegistrarMaxDelay:              {value: time.Duration(0), minimum: time.Duration(0)},
	ConjureDecoyRegistrarProbability:         {value: 0.0, minimum: 0.0},
	ConjureDecoyRegistrarWidth:               {value: 5, minimum: 0},
	ConjureDecoyRegistrarMinDelay:            {value: time.Duration(0), minimum: time.Duration(0)},
	ConjureDecoyRegistrarMaxDelay:            {value: time.Duration(0), minimum: time.Duration(0)},
	ConjureEnableIPv6Dials:                   {value: true},
	ConjureEnablePortRandomization:           {value: true},
	ConjureEnableRegistrationOverrides:       {value: false},
	ConjureLimitTransportsProbability:        {value: 1.0, minimum: 0.0},
	ConjureLimitTransports:                   {value: protocol.ConjureTransports{}},
	ConjureSTUNServerAddresses:               {value: []string{}},
	ConjureDTLSEmptyInitialPacketProbability: {value: 0.0, minimum: 0.0},

	CustomHostNameRegexes:        {value: RegexStrings{}},
	CustomHostNameProbability:    {value: 0.0, minimum: 0.0},
	CustomHostNameLimitProtocols: {value: protocol.TunnelProtocols{}},

	HoldOffTunnelMinDuration:         {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffTunnelMaxDuration:         {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffTunnelProtocols:           {value: protocol.TunnelProtocols{}},
	HoldOffTunnelFrontingProviderIDs: {value: []string{}},
	HoldOffTunnelProbability:         {value: 0.0, minimum: 0.0},

	HoldOffTunnelProtocolMinDuration: {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffTunnelProtocolMaxDuration: {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffTunnelProtocolNames:       {value: protocol.TunnelProtocols{}},
	HoldOffTunnelProtocolProbability: {value: 0.0, minimum: 0.0},

	HoldOffFrontingTunnelMinDuration: {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffFrontingTunnelMaxDuration: {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffFrontingTunnelProviderIDs: {value: []string{}},
	HoldOffFrontingTunnelProbability: {value: 0.0, minimum: 0.0},

	RestrictFrontingProviderIDs:                  {value: []string{}},
	RestrictFrontingProviderIDsServerProbability: {value: 0.0, minimum: 0.0, flags: serverSideOnly},
	RestrictFrontingProviderIDsClientProbability: {value: 0.0, minimum: 0.0},

	HoldOffDirectTunnelMinDuration:     {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffDirectTunnelMaxDuration:     {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffDirectTunnelProviderRegions: {value: KeyStrings{}},
	HoldOffDirectTunnelProbability:     {value: 0.0, minimum: 0.0},

	RestrictDirectProviderRegions:              {value: KeyStrings{}},
	RestrictDirectProviderIDsServerProbability: {value: 0.0, minimum: 0.0, flags: serverSideOnly},
	RestrictDirectProviderIDsClientProbability: {value: 0.0, minimum: 0.0},

	HoldOffInproxyTunnelMinDuration:     {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffInproxyTunnelMaxDuration:     {value: time.Duration(0), minimum: time.Duration(0)},
	HoldOffInproxyTunnelProviderRegions: {value: KeyStrings{}},
	HoldOffInproxyTunnelProbability:     {value: 0.0, minimum: 0.0},

	RestrictInproxyProviderRegions:              {value: KeyStrings{}},
	RestrictInproxyProviderIDsServerProbability: {value: 0.0, minimum: 0.0, flags: serverSideOnly},
	RestrictInproxyProviderIDsClientProbability: {value: 0.0, minimum: 0.0},

	UpstreamProxyAllowAllServerEntrySources: {value: false},

	DestinationBytesMetricsASN:  {value: "", flags: serverSideOnly},
	DestinationBytesMetricsASNs: {value: []string{}, flags: serverSideOnly},

	DNSResolverAttemptsPerServer:                {value: 2, minimum: 1},
	DNSResolverAttemptsPerPreferredServer:       {value: 1, minimum: 1},
	DNSResolverRequestTimeout:                   {value: 5 * time.Second, minimum: 100 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	DNSResolverAwaitTimeout:                     {value: 10 * time.Millisecond, minimum: 1 * time.Millisecond, flags: useNetworkLatencyMultiplier},
	DNSResolverPreresolvedIPAddressCIDRs:        {value: LabeledCIDRs{}},
	DNSResolverPreresolvedIPAddressProbability:  {value: 0.0, minimum: 0.0},
	DNSResolverAlternateServers:                 {value: []string{}},
	DNSResolverPreferredAlternateServers:        {value: []string{}},
	DNSResolverPreferAlternateServerProbability: {value: 0.0, minimum: 0.0},
	DNSResolverProtocolTransformSpecs:           {value: transforms.Specs{}},
	DNSResolverProtocolTransformScopedSpecNames: {value: transforms.ScopedSpecNames{}},
	DNSResolverProtocolTransformProbability:     {value: 0.0, minimum: 0.0},
	DNSResolverIncludeEDNS0Probability:          {value: 0.0, minimum: 0.0},
	DNSResolverCacheExtensionInitialTTL:         {value: time.Duration(0), minimum: time.Duration(0)},
	DNSResolverCacheExtensionVerifiedTTL:        {value: time.Duration(0), minimum: time.Duration(0)},
	DNSResolverQNameRandomizeCasingProbability:  {value: 0.0, minimum: 0.0},
	DNSResolverQNameMustMatchProbability:        {value: 0.0, minimum: 0.0},

	AddFrontingProviderPsiphonFrontingHeader: {value: protocol.LabeledTunnelProtocols{}},

	DirectHTTPProtocolTransformSpecs:            {value: transforms.Specs{}},
	DirectHTTPProtocolTransformScopedSpecNames:  {value: transforms.ScopedSpecNames{}},
	DirectHTTPProtocolTransformProbability:      {value: 0.0, minimum: 0.0},
	FrontedHTTPProtocolTransformSpecs:           {value: transforms.Specs{}},
	FrontedHTTPProtocolTransformScopedSpecNames: {value: transforms.ScopedSpecNames{}},
	FrontedHTTPProtocolTransformProbability:     {value: 0.0, minimum: 0.0},

	OSSHObfuscatorSeedTransformSpecs:           {value: transforms.Specs{}},
	OSSHObfuscatorSeedTransformScopedSpecNames: {value: transforms.ScopedSpecNames{}},
	OSSHObfuscatorSeedTransformProbability:     {value: 0.0, minimum: 0.0},

	ObfuscatedQUICNonceTransformSpecs:           {value: transforms.Specs{}},
	ObfuscatedQUICNonceTransformScopedSpecNames: {value: transforms.ScopedSpecNames{}},
	ObfuscatedQUICNonceTransformProbability:     {value: 0.0, minimum: 0.0},

	OSSHPrefixSpecs:            {value: transforms.Specs{}},
	OSSHPrefixScopedSpecNames:  {value: transforms.ScopedSpecNames{}},
	OSSHPrefixProbability:      {value: 0.0, minimum: 0.0},
	OSSHPrefixSplitMinDelay:    {value: time.Duration(0), minimum: time.Duration(0)},
	OSSHPrefixSplitMaxDelay:    {value: time.Duration(0), minimum: time.Duration(0)},
	OSSHPrefixEnableFragmentor: {value: false},
	ServerOSSHPrefixSpecs:      {value: transforms.Specs{}, flags: serverSideOnly},

	ShadowsocksPrefixSpecs:           {value: transforms.Specs{}},
	ShadowsocksPrefixScopedSpecNames: {value: transforms.ScopedSpecNames{}},
	ShadowsocksPrefixProbability:     {value: 0.0, minimum: 0.0},

	// TLSTunnelMinTLSPadding/TLSTunnelMaxTLSPadding are subject to TLS server limitations.

	TLSTunnelObfuscatedPSKProbability:  {value: 0.5, minimum: 0.0},
	TLSTunnelTrafficShapingProbability: {value: 1.0, minimum: 0.0},
	TLSTunnelMinTLSPadding:             {value: 0, minimum: 0},
	TLSTunnelMaxTLSPadding:             {value: 0, minimum: 0},

	TLSFragmentClientHelloProbability:    {value: 0.0, minimum: 0.0},
	TLSFragmentClientHelloLimitProtocols: {value: protocol.TunnelProtocols{}},

	SteeringIPCacheTTL:        {value: 1 * time.Hour, minimum: time.Duration(0)},
	SteeringIPCacheMaxEntries: {value: 65536, minimum: 0},
	SteeringIPProbability:     {value: 1.0, minimum: 0.0},

	ServerDiscoveryStrategy: {value: "", flags: serverSideOnly},

	FrontedHTTPClientReplayDialParametersTTL:         {value: 24 * time.Hour, minimum: time.Duration(0)},
	FrontedHTTPClientReplayUpdateFrequency:           {value: 5 * time.Minute, minimum: time.Duration(0)},
	FrontedHTTPClientReplayDialParametersProbability: {value: 1.0, minimum: 0.0},
	FrontedHTTPClientReplayRetainFailedProbability:   {value: 0.5, minimum: 0.0},

	// For inproxy tactics, there is no proxyOnly flag, since Psiphon apps may
	// run both clients and inproxy proxies.
	//
	// Note: useNetworkLatencyMultiplier is not applied to request timeouts
	// since timeouts are strictly enforced on the broker server-side.

	// InproxyAllowProxy applies to common pairing only. Proxies with
	// personal compartment IDs may always announce.
	InproxyAllowProxy:                                  {value: false},
	InproxyAllowClient:                                 {value: false, flags: serverSideOnly},
	InproxyAllowDomainFrontedDestinations:              {value: false, flags: serverSideOnly},
	InproxyAllowMatchByRegion:                          {value: KeyStrings{}, flags: serverSideOnly},
	InproxyAllowMatchByASN:                             {value: KeyStrings{}, flags: serverSideOnly},
	InproxyDisallowMatchByRegion:                       {value: KeyStrings{}, flags: serverSideOnly},
	InproxyDisallowMatchByASN:                          {value: KeyStrings{}, flags: serverSideOnly},
	InproxyTunnelProtocolSelectionProbability:          {value: 1.0, minimum: 0.0},
	InproxyAllBrokerPublicKeys:                         {value: []string{}, flags: serverSideOnly},
	InproxyAllBrokerSpecs:                              {value: InproxyBrokerSpecsValue{}, flags: serverSideOnly},
	InproxyBrokerSpecs:                                 {value: InproxyBrokerSpecsValue{}},
	InproxyPersonalPairingBrokerSpecs:                  {value: InproxyBrokerSpecsValue{}},
	InproxyPersonalPairingMaxBrokerSpecCount:           {value: 3, minimum: 0},
	InproxyProxyBrokerSpecs:                            {value: InproxyBrokerSpecsValue{}},
	InproxyProxyPersonalPairingBrokerSpecs:             {value: InproxyBrokerSpecsValue{}},
	InproxyClientBrokerSpecs:                           {value: InproxyBrokerSpecsValue{}},
	InproxyClientPersonalPairingBrokerSpecs:            {value: InproxyBrokerSpecsValue{}},
	InproxyReplayBrokerDialParametersTTL:               {value: 24 * time.Hour, minimum: time.Duration(0)},
	InproxyReplayBrokerUpdateFrequency:                 {value: 5 * time.Minute, minimum: time.Duration(0)},
	InproxyReplayBrokerDialParametersProbability:       {value: 1.0, minimum: 0.0},
	InproxyReplayBrokerRetainFailedProbability:         {value: 0.5, minimum: 0.0},
	InproxyAllCommonCompartmentIDs:                     {value: []string{}, flags: serverSideOnly},
	InproxySponsorCommonCompartmentID:                  {value: InproxyKeyCompartmentID{}, flags: serverSideOnly},
	InproxyCommonCompartmentIDs:                        {value: InproxyCompartmentIDsValue{}},
	InproxyMaxCompartmentIDListLength:                  {value: 50, minimum: 0},
	InproxyBrokerMatcherAnnouncementLimitEntryCount:    {value: 50, minimum: 0, flags: serverSideOnly},
	InproxyBrokerMatcherAnnouncementRateLimitQuantity:  {value: 50, minimum: 0, flags: serverSideOnly},
	InproxyBrokerMatcherAnnouncementRateLimitInterval:  {value: 1 * time.Minute, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerMatcherAnnouncementExemptProxyIDs:     {value: []string{}, flags: serverSideOnly},
	InproxyBrokerMatcherAnnouncementExemptSponsorIDs:   {value: []string{}, flags: serverSideOnly},
	InproxyBrokerMatcherOfferLimitEntryCount:           {value: 10, minimum: 0, flags: serverSideOnly},
	InproxyBrokerMatcherOfferRateLimitQuantity:         {value: 50, minimum: 0, flags: serverSideOnly},
	InproxyBrokerMatcherOfferRateLimitInterval:         {value: 1 * time.Minute, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerMatcherOfferMinimumDeadline:           {value: 1 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerMatcherPrioritizeProxiesProbability:   {value: 1.0, minimum: 0.0, flags: serverSideOnly},
	InproxyBrokerMatcherPrioritizeProxiesFilter:        {value: KeyStrings{}, flags: serverSideOnly},
	InproxyBrokerMatcherPrioritizeProxiesMinVersion:    {value: 0, minimum: 0, flags: serverSideOnly},
	InproxyBrokerProxyAnnounceTimeout:                  {value: 2 * time.Minute, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerClientOfferTimeout:                    {value: 10 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerClientOfferPersonalTimeout:            {value: 5 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerPendingServerRequestsTTL:              {value: 60 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyBrokerDSLRequestRateLimitQuantity:           {value: 20, minimum: 0, flags: serverSideOnly},
	InproxyBrokerDSLRequestRateLimitInterval:           {value: 1 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxySessionHandshakeRoundTripTimeout:            {value: 10 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyProxyAnnounceRequestTimeout:                 {value: 2*time.Minute + 10*time.Second, minimum: time.Duration(0)},
	InproxyProxyAnnounceDelay:                          {value: 100 * time.Millisecond, minimum: time.Duration(0)},
	InproxyProxyAnnounceDelayJitter:                    {value: 0.5, minimum: 0.0},
	InproxyProxyAnnounceMaxBackoffDelay:                {value: 1 * time.Minute, minimum: time.Duration(0)},
	InproxyProxyAnnounceCommonOverride:                 {value: 0, minimum: 0},
	InproxyProxyAnnouncePersonalOverride:               {value: 2, minimum: 0},
	InproxyProxyAnswerRequestTimeout:                   {value: 10*time.Second + 10*time.Second, minimum: time.Duration(0)},
	InproxyClientOfferRequestTimeout:                   {value: 10*time.Second + 10*time.Second, minimum: time.Duration(0)},
	InproxyClientOfferRequestPersonalTimeout:           {value: 5*time.Second + 10*time.Second, minimum: time.Duration(0)},
	InproxyClientOfferRetryDelay:                       {value: 100 * time.Millisecond, minimum: time.Duration(0)},
	InproxyClientOfferRetryJitter:                      {value: 0.5, minimum: 0.0},
	InproxyClientRelayedPacketRequestTimeout:           {value: 35 * time.Second, minimum: time.Duration(0)},
	InproxyClientDSLRequestTimeout:                     {value: 10 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyClientMaxBrokerClients:                      {value: 2, minimum: 1},
	InproxyProxyMaxBrokerClients:                       {value: 1, minimum: 1},
	InproxyClientBrokerClientIdleTimeout:               {value: time.Duration(0), minimum: time.Duration(0)},
	InproxyClientShareBrokerClientTransportProbability: {value: 0.0, minimum: 0.0},
	InproxyProxyShareBrokerClientTransportProbability:  {value: 0.0, minimum: 0.0},
	InproxyProxyPersonalReturnHomePeriod:               {value: 10 * time.Minute, minimum: time.Duration(0)},
	InproxyProxyPersonalReturnHomeJitter:               {value: 0.5, minimum: 0.0},
	InproxyBrokerRoundTripStatusCodeFailureThreshold:   {value: 2 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyDTLSRandomizationProbability:                {value: 0.5, minimum: 0.0},
	InproxyLimitDTLSFingerprintsProbability:            {value: 1.0, minimum: 0.0},
	InproxyLimitDTLSFingerprints:                       {value: protocol.DTLSFingerprints{}},
	InproxyDTLSFingerprintSelectRandomizedProbability:  {value: 0.25, minimum: 0.0},
	InproxyWebRTCMediaStreamsProbability:               {value: 0.0, minimum: 0.0},
	InproxyWebRTCDataChannelTrafficShapingProbability:  {value: 0.5, minimum: 0.0},
	InproxyWebRTCDataChannelTrafficShapingParameters:   {value: InproxyTrafficShapingParametersValue{0, 10, 0, 1500, 0, 10, 1, 1500, 0.5}},
	InproxyWebRTCMediaStreamsTrafficShapingProbability: {value: 0.5, minimum: 0.0},
	InproxyWebRTCMediaStreamsTrafficShapingParameters:  {value: InproxyTrafficShapingParametersValue{0, 10, 0, 254, 0, 10, 1, 1200, 0.5}},
	InproxySTUNServerAddresses:                         {value: []string{}},
	InproxySTUNServerAddressesRFC5780:                  {value: []string{}},
	InproxyProxySTUNServerAddresses:                    {value: []string{}},
	InproxyProxySTUNServerAddressesRFC5780:             {value: []string{}},
	InproxyClientSTUNServerAddresses:                   {value: []string{}},
	InproxyClientSTUNServerAddressesRFC5780:            {value: []string{}},
	InproxyClientDiscoverNATProbability:                {value: 0.0, minimum: 0.0},
	InproxyDisableSTUN:                                 {value: false},
	InproxyDisableSTUNCandidateGathering:               {value: false},
	InproxyDisablePortMapping:                          {value: false},
	InproxyDisableInboundForMobileNetworks:             {value: false},
	InproxyDisableIPv6ICECandidates:                    {value: false},
	InproxyProxyDisableSTUN:                            {value: false},
	InproxyProxyDisableSTUNCandidateGathering:          {value: false},
	InproxyProxyDisablePortMapping:                     {value: false},
	InproxyProxyDisableInboundForMobileNetworks:        {value: false},
	InproxyProxyDisableIPv6ICECandidates:               {value: false},
	InproxyClientDisableSTUN:                           {value: false},
	InproxyClientDisableSTUNCandidateGathering:         {value: false},
	InproxyClientDisablePortMapping:                    {value: false},
	InproxyClientDisableInboundForMobileNetworks:       {value: false},
	InproxyClientDisableIPv6ICECandidates:              {value: false},
	InproxyProxyDiscoverNATTimeout:                     {value: 10 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyClientDiscoverNATTimeout:                    {value: 10 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyWebRTCAnswerTimeout:                         {value: 20 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyWebRTCAwaitPortMappingTimeout:               {value: 2 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyWebRTCAwaitICEGatheringTimeout:              {value: 1 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyProxyWebRTCAwaitReadyToProxyTimeout:         {value: 30 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyClientWebRTCAwaitReadyToProxyTimeout:        {value: 20 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyProxyDestinationDialTimeout:                 {value: 20 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyProxyRelayInactivityTimeout:                 {value: 5 * time.Minute, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	InproxyPsiphonAPIRequestTimeout:                    {value: 10 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	InproxyProxyTotalActivityNoticePeriod:              {value: 5 * time.Minute, minimum: 1 * time.Second},
	InproxyPersonalPairingConnectionWorkerPoolSize:     {value: 2, minimum: 1},
	InproxyClientDialRateLimitQuantity:                 {value: 2, minimum: 0},
	InproxyClientDialRateLimitInterval:                 {value: 500 * time.Millisecond, minimum: time.Duration(0)},
	InproxyClientNoMatchFailoverProbability:            {value: 0.5, minimum: 0.0},
	InproxyClientNoMatchFailoverPersonalProbability:    {value: 1.0, minimum: 0.0},
	InproxyFrontingProviderClientMaxRequestTimeouts:    {value: KeyDurations{}},
	InproxyFrontingProviderServerMaxRequestTimeouts:    {value: KeyDurations{}, flags: serverSideOnly},
	InproxyProxyOnBrokerClientFailedRetryPeriod:        {value: 30 * time.Second, minimum: time.Duration(0)},
	InproxyProxyIncompatibleNetworkTypes:               {value: []string{}},
	InproxyClientIncompatibleNetworkTypes:              {value: []string{}},
	InproxyReplayRetainFailedProbability:               {value: 1.0, minimum: 0.0},
	InproxyProxyDisableWaitToShareSession:              {value: false},
	InproxyClientDisableWaitToShareSession:             {value: true},
	InproxyTunnelProtocolPreferProbability:             {value: 0.0, minimum: 0.0},
	InproxyTunnelProtocolForceSelectionCount:           {value: 0, minimum: 0},

	InproxyEnableProxyQuality:                        {value: false, flags: serverSideOnly},
	InproxyEnableProxyQualityClientRegions:           {value: []string{}, flags: serverSideOnly},
	InproxyProxyQualityTargetUpstreamBytes:           {value: 0, minimum: 0, flags: serverSideOnly},
	InproxyProxyQualityTargetDownstreamBytes:         {value: 0, minimum: 0, flags: serverSideOnly},
	InproxyProxyQualityTargetDuration:                {value: time.Duration(0), minimum: time.Duration(0), flags: serverSideOnly},
	InproxyProxyQualityReporterMaxRequestEntries:     {value: 1000, minimum: 1, flags: serverSideOnly},
	InproxyProxyQualityReporterTrustedCACertificates: {value: "", flags: serverSideOnly},
	InproxyProxyQualityReporterAdditionalHeaders:     {value: http.Header{}, flags: serverSideOnly},
	InproxyProxyQualityReporterRequestDelay:          {value: 10 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyProxyQualityReporterRequestTimeout:        {value: 10 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyProxyQualityReporterRequestRetries:        {value: 2, minimum: 0, flags: serverSideOnly},
	InproxyProxyQualityTTL:                           {value: 24 * time.Hour, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyProxyQualityPendingFailedMatchDeadline:    {value: 5 * time.Minute, minimum: time.Duration(0), flags: serverSideOnly},
	InproxyProxyQualityFailedMatchThreshold:          {value: 10, minimum: 1, flags: serverSideOnly},

	NetworkIDCacheTTL: {value: 500 * time.Millisecond, minimum: time.Duration(0)},

	ServerDNSResolverCacheMaxSize: {value: 32, minimum: 0, flags: serverSideOnly},
	ServerDNSResolverCacheTTL:     {value: 10 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},

	CheckServerEntryTagsEnabled:        {value: true},
	CheckServerEntryTagsPeriod:         {value: 90 * 24 * time.Hour, minimum: time.Duration(0)},
	CheckServerEntryTagsRepeatRatio:    {value: 0.10, minimum: 0.0},
	CheckServerEntryTagsRepeatMinimum:  {value: 1, minimum: 0},
	CheckServerEntryTagsMaxSendBytes:   {value: 65536, minimum: 1},
	CheckServerEntryTagsMaxWorkTime:    {value: 60 * time.Second, minimum: time.Duration(0)},
	ServerEntryPruneDialPortNumberZero: {value: true},

	CompressTactics: {value: true},

	DSLRelayServiceAddress:                            {value: "", flags: serverSideOnly},
	DSLRelayMaxHttpConns:                              {value: 100, minimum: 1, flags: serverSideOnly},
	DSLRelayMaxHttpIdleConns:                          {value: 10, minimum: 1, flags: serverSideOnly},
	DSLRelayHttpIdleConnTimeout:                       {value: 120 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	DSLRelayRequestTimeout:                            {value: 30 * time.Second, minimum: time.Duration(0), flags: serverSideOnly},
	DSLRelayRetryCount:                                {value: 1, minimum: 0, flags: serverSideOnly},
	DSLRelayServerEntryCacheTTL:                       {value: 24 * time.Hour, minimum: time.Duration(0), flags: serverSideOnly},
	DSLRelayServerEntryCacheMaxSize:                   {value: 250000, minimum: 0, flags: serverSideOnly},
	DSLRelayOSLFileSpecCacheTTL:                       {value: 24 * time.Hour, minimum: time.Duration(0), flags: serverSideOnly},
	DSLRelayOSLFileSpecCacheMaxSize:                   {value: 250000, minimum: 0, flags: serverSideOnly},
	EnableDSLFetcher:                                  {value: false},
	DSLFetcherTunneledRequestTimeout:                  {value: 5 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	DSLFetcherTunneledRequestRetryCount:               {value: 0, minimum: 0},
	DSLFetcherTunneledRequestRetryDelay:               {value: 5 * time.Second, minimum: time.Duration(0)},
	DSLFetcherTunneledRequestRetryDelayJitter:         {value: 0.3, minimum: 0.0},
	DSLFetcherTunneledFetchTTL:                        {value: 1 * time.Hour, minimum: time.Duration(0)},
	DSLFetcherTunneledDiscoverServerEntriesMinCount:   {value: 1, minimum: 0},
	DSLFetcherTunneledDiscoverServerEntriesMaxCount:   {value: 2, minimum: 0},
	DSLFetcherTunneledGetServerEntriesMinCount:        {value: 30, minimum: 0},
	DSLFetcherTunneledGetServerEntriesMaxCount:        {value: 60, minimum: 0},
	DSLFetcherUntunneledRequestTimeout:                {value: 30 * time.Second, minimum: time.Duration(0), flags: useNetworkLatencyMultiplier},
	DSLFetcherUntunneledRequestRetryCount:             {value: 2, minimum: 0},
	DSLFetcherUntunneledRequestRetryDelay:             {value: 5 * time.Second, minimum: time.Duration(0)},
	DSLFetcherUntunneledRequestRetryDelayJitter:       {value: 0.3, minimum: 0.0},
	DSLFetcherUntunneledFetchTTL:                      {value: 6 * time.Hour, minimum: time.Duration(0)},
	DSLFetcherUntunneledDiscoverServerEntriesMinCount: {value: 200, minimum: 0},
	DSLFetcherUntunneledDiscoverServerEntriesMaxCount: {value: 400, minimum: 0},
	DSLFetcherUntunneledGetServerEntriesMinCount:      {value: 30, minimum: 0},
	DSLFetcherUntunneledGetServerEntriesMaxCount:      {value: 60, minimum: 0},
	DSLFetcherGetLastActiveOSLsTTL:                    {value: 24 * time.Hour, minimum: time.Duration(0)},
	DSLFetcherGetOSLFileSpecsMinCount:                 {value: 1, minimum: 0},
	DSLFetcherGetOSLFileSpecsMaxCount:                 {value: 1, minimum: 0},
	DSLAccessTokenDisableRegistration:                 {value: false},
	DSLAccessTokenRegistrationRefreshTTL:              {value: 24 * time.Hour, minimum: time.Duration(0)},
	DSLPrioritizeDialNewServerEntryProbability:        {value: 0.5, minimum: 0.0},
	DSLPrioritizeDialExistingServerEntryProbability:   {value: 0.25, minimum: 0.0},
	DSLPrioritizeDialRetainFailedProbability:          {value: 0.0, minimum: 0.0},
	DSLPrioritizeDialPlaceholderTTL:                   {value: 24 * time.Hour, minimum: time.Duration(0)},

	ServerEntryIteratorMaxMoveToFront:   {value: -1, minimum: -1},
	ServerEntryIteratorResetProbability: {value: 1.0, minimum: 0.0},

	MeekPayloadPaddingProbability:           {value: 0.0, minimum: 0.0},
	MeekPayloadPaddingLimitTunnelProtocols:  {value: protocol.TunnelProtocols{}},
	MeekPayloadPaddingClientOmitProbability: {value: 0.0, minimum: 0.0},
	MeekPayloadPaddingClientMinSize:         {value: 0, minimum: 0},
	MeekPayloadPaddingClientMaxSize:         {value: 65533, minimum: 0},
	MeekPayloadPaddingServerOmitProbability: {value: 0.0, minimum: 0.0, flags: serverSideOnly},
	MeekPayloadPaddingServerMinSize:         {value: 0, minimum: 0, flags: serverSideOnly},
	MeekPayloadPaddingServerMaxSize:         {value: 65533, minimum: 0, flags: serverSideOnly},

	ProxyProtocolHeaderTargetDestinationAddresses: {value: KeyStrings{}, flags: serverSideOnly},
	ProxyProtocolHeaderDefaultEnableProbability:   {value: 0.0, minimum: 0.0, flags: serverSideOnly},

	SSHChannelWindowSize:             {value: 0, minimum: 0},
	SSHPacketTunnelChannelWindowSize: {value: 0, minimum: 0},

	DisableServerEntriesReporter: {value: false},

	LightProxyDisableFallback:              {value: false},
	LightProxyDisable:                      {value: false},
	LightProxyCustomHostNameRegexes:        {value: RegexStrings{}},
	LightProxyCustomHostNameProbability:    {value: 0.0, minimum: 0.0},
	LightProxyUseRecommendedSNIProbability: {value: 0.5, minimum: 0.0},
	LightProxyTunnelInactiveThreshold:      {value: 30 * time.Second, minimum: 0 * time.Millisecond},
	LightProxyDialTimeout:                  {value: 20 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	LightProxyInactivityTimeout:            {value: 2 * time.Minute, minimum: 1 * time.Second},
	LightProxyLimitDestinationAddresses:    {value: []string{}},

	LightTunnelProxyPreHeaderDeadlineMin:      {value: 30 * time.Second, minimum: time.Duration(0)},
	LightTunnelProxyPreHeaderDeadlineMax:      {value: 120 * time.Second, minimum: time.Duration(0)},
	LightTunnelProxyUpstreamDialTimeout:       {value: 10 * time.Second, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	LightTunnelProxyRelayInactivityTimeout:    {value: 5 * time.Minute, minimum: 1 * time.Second, flags: useNetworkLatencyMultiplier},
	LightTunnelProxyPerIPRateLimitQuantity:    {value: 300, minimum: 0},
	LightTunnelProxyPerIPRateLimitInterval:    {value: 1 * time.Minute, minimum: 1 * time.Second},
	LightTunnelProxyPerIPMaxConcurrent:        {value: 50000, minimum: 0},
	LightTunnelProxyTotalActivityNoticePeriod: {value: 5 * time.Minute, minimum: 1 * time.Second},
	LightTunnelProxyReportPaddingMinBytes:     {value: 0, minimum: 0},
	LightTunnelProxyReportPaddingMaxBytes:     {value: 1024, minimum: 0},

	LightTunnelIngressLimitTLSProfiles:                      {value: protocol.TLSProfiles{}},
	LightTunnelIngressLimitTLSProfilesProbability:           {value: -1.0, minimum: -1.0},
	LightTunnelIngressSelectRandomizedTLSProfileProbability: {value: -1.0, minimum: -1.0},
	LightTunnelIngressLimitQUICVersions:                     {value: protocol.QUICVersions{}},
	LightTunnelIngressLimitQUICVersionsProbability:          {value: -1.0, minimum: -1.0},
	LightTunnelIngressCustomHostNameRegexes:                 {value: RegexStrings{}},
	LightTunnelIngressCustomHostNameProbability:             {value: -1.0, minimum: -1.0},
	LightTunnelTLSFragmentClientHelloProbability:            {value: -1.0, minimum: -1.0},
	LightTunnelTLSPaddingProbability:                        {value: 0.0, minimum: 0.0},
	LightTunnelMinTLSPadding:                                {value: 0, minimum: 0},
	LightTunnelMaxTLSPadding:                                {value: 0, minimum: 0},
	LightTunnelEgressLimitTLSProfiles:                       {value: protocol.TLSProfiles{}},
	LightTunnelEgressSelectRandomizedTLSProfileProbability:  {value: 0.25, minimum: 0.0},
	LightTunnelEgressLimitQUICVersions:                      {value: protocol.QUICVersions{}},
	LightTunnelEgressCustomHostNameRegexes:                  {value: RegexStrings{}},
	LightTunnelEgressCustomHostNameProbability:              {value: 0.0, minimum: 0.0},
	LightTunnelPersonalPairingDialRateLimitQuantity:         {value: 2, minimum: 0},
	LightTunnelPersonalPairingDialRateLimitInterval:         {value: 2 * time.Second, minimum: time.Duration(0)},

	HomepageURLQueryParameterClientFeatures: {value: KeyStrings{}, flags: serverSideOnly},
}

// IsServerSideOnly indicates if the parameter specified by name is used
// server-side only.
func IsServerSideOnly(name string) bool {
	defaultParameter, ok := defaultParameters[name]
	return ok && (defaultParameter.flags&serverSideOnly) != 0
}

// Parameters is a set of parameters. To use the parameters, call Get. To
// apply new values to the parameters, call Set.
type Parameters struct {
	getValueLogger func(error)
	snapshot       atomic.Value
}

// NewParameters initializes a new Parameters with the default parameter
// values.
//
// getValueLogger is optional, and is used to report runtime errors with
// getValue; see comment in getValue.
func NewParameters(
	getValueLogger func(error)) (*Parameters, error) {

	parameters := &Parameters{
		getValueLogger: getValueLogger,
	}

	// Note: validationFlags excludes ValidationServerSide, so the
	// Parameters.Set checkInproxyLists logic is not invoked; however, all
	// the relevent lists currently default to empty values.
	_, err := parameters.Set("", 0)
	if err != nil {
		return nil, errors.Trace(err)
	}

	return parameters, nil
}

func makeDefaultParameters() (map[string]interface{}, error) {

	parameters := make(map[string]interface{})

	for name, defaults := range defaultParameters {

		if defaults.value == nil {
			return nil, errors.Tracef("default parameter missing value: %s", name)
		}

		if defaults.minimum != nil &&
			reflect.TypeOf(defaults.value) != reflect.TypeOf(defaults.minimum) {

			return nil, errors.Tracef("default parameter value and minimum type mismatch: %s", name)
		}

		_, isDuration := defaults.value.(time.Duration)
		if defaults.flags&useNetworkLatencyMultiplier != 0 && !isDuration {
			return nil, errors.Tracef("default non-duration parameter uses multipler: %s", name)
		}

		parameters[name] = defaults.value
	}

	return parameters, nil
}

const (

	// ValidationSkipOnError indicates whether invalid tactics are to be
	// skipped/omitted, or if Set should fail on invalid tactics. In some
	// cases, clients set ValidationSkipOnError as older client code may
	// download newer tactics which do not validate; while servers perform
	// strict validation.
	ValidationSkipOnError = 1

	// ValidationServerSide indicates whether the validation is server-side,
	// in which case additonal checks referencing serverSideOnly parameters
	// are performed.
	ValidationServerSide = 2
)

// Set replaces the current parameters. First, a set of parameters are
// initialized using the default values. Then, each applyParameters is applied
// in turn, with the later instances having precedence.
//
// When skipOnError is true, unknown or invalid parameters in any
// applyParameters are skipped instead of aborting with an error.
//
// For protocol.TunnelProtocols and protocol.TLSProfiles type values, when
// skipOnError is true the values are filtered instead of validated, so
// only known tunnel protocols and TLS profiles are retained.
//
// When an error is returned, the previous parameters remain completely
// unmodified.
//
// For use in logging, Set returns a count of the number of parameters applied
// from each applyParameters.
func (p *Parameters) Set(
	tag string,
	validationFlags int,
	applyParameters ...map[string]interface{}) ([]int, error) {

	skipOnError := (validationFlags & ValidationSkipOnError) != 0
	serverSide := (validationFlags & ValidationServerSide) != 0

	makeTypedValue := func(templateValue, value interface{}) (interface{}, error) {

		// Accept strings such as "1h" for duration parameters.

		switch templateValue.(type) {
		case time.Duration:
			if s, ok := value.(string); ok {
				if d, err := time.ParseDuration(s); err == nil {
					value = d
				}
			}
		}

		// A JSON remarshal resolves cases where applyParameters is a
		// result of unmarshal-into-interface, in which case non-scalar
		// values will not have the expected types; see:
		// https://golang.org/pkg/encoding/json/#Unmarshal. This remarshal
		// also results in a deep copy.

		marshaledValue, err := json.Marshal(value)
		if err != nil {
			return nil, errors.Trace(err)
		}

		newValuePtr := reflect.New(reflect.TypeOf(templateValue))

		err = json.Unmarshal(marshaledValue, newValuePtr.Interface())
		if err != nil {
			return nil, errors.Trace(err)
		}

		return newValuePtr.Elem().Interface(), nil
	}

	getAppliedValue := func(
		name string,
		parameters map[string]interface{},
		applyParameters []map[string]interface{}) (interface{}, error) {

		templateValue := parameters[name]
		if templateValue == nil {
			return nil, errors.Tracef("unknown parameter: %s", name)
		}

		value := templateValue
		for i := len(applyParameters) - 1; i >= 0; i-- {
			if v := applyParameters[i][name]; v != nil {
				value = v
				break
			}
		}

		return makeTypedValue(templateValue, value)
	}

	var counts []int

	parameters, err := makeDefaultParameters()
	if err != nil {
		return nil, errors.Trace(err)
	}

	// Special case: TLSProfiles/LabeledTLSProfiles may reference
	// CustomTLSProfiles names. Inspect the CustomTLSProfiles parameter and
	// extract its names. Do not call Get().CustomTLSProfilesNames() as
	// CustomTLSProfiles may not yet be validated.

	customTLSProfilesValue, err := getAppliedValue(
		CustomTLSProfiles, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	customTLSProfiles, _ := customTLSProfilesValue.(protocol.CustomTLSProfiles)
	customTLSProfileNames := make([]string, len(customTLSProfiles))
	for i, profile := range customTLSProfiles {
		customTLSProfileNames[i] = profile.Name
	}

	// Special case: PacketManipulations will reference PacketManipulationSpecs.

	serverPacketManipulationSpecsValue, err := getAppliedValue(
		ServerPacketManipulationSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	serverPacketManipulationSpecs, _ :=
		serverPacketManipulationSpecsValue.(PacketManipulationSpecs)

	// Special case: ProtocolTransformScopedSpecNames will reference
	// ProtocolTransformSpecs.

	dnsResolverProtocolTransformSpecsValue, err := getAppliedValue(
		DNSResolverProtocolTransformSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	dnsResolverProtocolTransformSpecs, _ :=
		dnsResolverProtocolTransformSpecsValue.(transforms.Specs)

	directHttpProtocolTransformSpecsValue, err := getAppliedValue(
		DirectHTTPProtocolTransformSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	directHttpProtocolTransformSpecs, _ :=
		directHttpProtocolTransformSpecsValue.(transforms.Specs)

	frontedHttpProtocolTransformSpecsValue, err := getAppliedValue(
		FrontedHTTPProtocolTransformSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	frontedHttpProtocolTransformSpecs, _ :=
		frontedHttpProtocolTransformSpecsValue.(transforms.Specs)

	osshObfuscatorSeedTransformSpecsValue, err := getAppliedValue(
		OSSHObfuscatorSeedTransformSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	osshObfuscatorSeedTransformSpecs, _ :=
		osshObfuscatorSeedTransformSpecsValue.(transforms.Specs)

	obfuscatedQuicNonceTransformSpecsValue, err := getAppliedValue(
		ObfuscatedQUICNonceTransformSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	obfuscatedQuicNonceTransformSpecs, _ :=
		obfuscatedQuicNonceTransformSpecsValue.(transforms.Specs)

	osshPrefixSpecsValue, err := getAppliedValue(
		OSSHPrefixSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	osshPrefixSpecs, _ := osshPrefixSpecsValue.(transforms.Specs)

	shadowsocksPrefixSpecsValue, err := getAppliedValue(
		ShadowsocksPrefixSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	shadowsocksPrefixSpecs, _ := shadowsocksPrefixSpecsValue.(transforms.Specs)

	// Special case: in-proxy broker specs in any InproxyBrokerSpecs must
	// appear in InproxyAllBrokerSpecs; and in-proxy common compartment IDs
	// must appear in InproxyAllCommonCompartmentIDs. This check is
	// server-side only as the "All" parameters are serverSideOnly.

	// Note that similar validation for InproxyAllBrokerPublicKeys has been
	// retired, although InproxyAllBrokerPublicKeys is still present in
	// defaultParameters for backwards compatibility during the transition to
	// InproxyAllBrokerSpecs.
	//
	// TODO: fully retire InproxyAllBrokerPublicKeys.

	checkInproxyLists := !skipOnError && serverSide

	inproxyAllBrokerSpecsValue, err := getAppliedValue(
		InproxyAllBrokerSpecs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	inproxyAllBrokerSpecs, _ := inproxyAllBrokerSpecsValue.(InproxyBrokerSpecsValue)

	// Fall back to InproxyBrokerSpecs if InproxyAllBrokerSpecs is not
	// configured.
	if len(inproxyAllBrokerSpecs) == 0 {
		inproxyBrokerSpecsValue, err := getAppliedValue(
			InproxyBrokerSpecs, parameters, applyParameters)
		if err != nil {
			return nil, errors.Trace(err)
		}
		inproxyAllBrokerSpecs, _ = inproxyBrokerSpecsValue.(InproxyBrokerSpecsValue)

	}

	inproxyAllCommonCompartmentIDsValue, err := getAppliedValue(
		InproxyAllCommonCompartmentIDs, parameters, applyParameters)
	if err != nil {
		return nil, errors.Trace(err)
	}
	inproxyAllCommonCompartmentIDs, _ := inproxyAllCommonCompartmentIDsValue.([]string)

	// Special case: skip validation of transforms.Specs on the client side,
	// since the regen operations may be slow. transforms.Specs are still
	// validated on the server side, before being sent to clients. If a
	// client's transforms.Spec is somehow corrupted, the tunnel dial
	// applying the transform will error out -- transforms.Specs.Validate
	// simply invokes the same apply operations.

	validateTransformSpecs := serverSide

	for i := 0; i < len(applyParameters); i++ {

		count := 0

		for name, value := range applyParameters[i] {

			templateValue, ok := parameters[name]
			if !ok {
				if skipOnError {
					continue
				}
				return nil, errors.Tracef("unknown parameter: %s", name)
			}

			newValue, err := makeTypedValue(templateValue, value)
			if err != nil {
				if skipOnError {
					continue
				}
				return nil, errors.Tracef(
					"unmarshal parameter %s failed: %v", name, err)
			}

			// Perform type-specific validation for some cases.

			// TODO: require RemoteServerListSignaturePublicKey when
			// RemoteServerListURLs is set?

			switch v := newValue.(type) {
			case TransferURLs:
				err := v.DecodeAndValidate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case protocol.TunnelProtocols:
				if skipOnError {
					newValue = v.PruneInvalid()
				} else {
					err := v.Validate()
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.LabeledTunnelProtocols:
				if skipOnError {
					newValue = v.PruneInvalid()
				} else {
					err := v.Validate()
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.TLSProfiles:
				if skipOnError {
					newValue = v.PruneInvalid(customTLSProfileNames)
				} else {
					err := v.Validate(customTLSProfileNames)
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.LabeledTLSProfiles:
				if skipOnError {
					newValue = v.PruneInvalid(customTLSProfileNames)
				} else {
					err := v.Validate(customTLSProfileNames)
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.QUICVersions:
				if skipOnError {
					newValue = v.PruneInvalid()
				} else {
					err := v.Validate()
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.LabeledQUICVersions:
				if skipOnError {
					newValue = v.PruneInvalid()
				} else {
					err := v.Validate()
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case protocol.CustomTLSProfiles:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case KeyValues:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case KeyStrings:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case KeyDurations:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case *BPFProgramSpec:
				if v != nil {
					err := v.Validate()
					if err != nil {
						if skipOnError {
							continue
						}
						return nil, errors.Trace(err)
					}
				}
			case PacketManipulationSpecs:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case ProtocolPacketManipulations:

				var packetManipulationSpecs PacketManipulationSpecs
				if name == ServerProtocolPacketManipulations {
					packetManipulationSpecs = serverPacketManipulationSpecs
				}

				err := v.Validate(packetManipulationSpecs)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case RegexStrings:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case FrontingSpecs:
				// By default, FrontingSpecs are not permitted to specify
				// SkipVerify. This includes the ConjureAPIRegistrarFrontingSpecs
				// case which uses MeekModePlaintextRoundTrip.
				allowSkipVerify := false
				err := v.Validate(allowSkipVerify)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case TunnelProtocolPortLists:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case LabeledCIDRs:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case transforms.Specs:

				if !validateTransformSpecs {
					break
				}

				prefixMode := false
				if name == OSSHPrefixSpecs || name == ServerOSSHPrefixSpecs || name == ShadowsocksPrefixSpecs {
					prefixMode = true
				}
				err := v.Validate(prefixMode)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case transforms.ScopedSpecNames:

				var specs transforms.Specs
				if name == DNSResolverProtocolTransformScopedSpecNames {
					specs = dnsResolverProtocolTransformSpecs
				} else if name == DirectHTTPProtocolTransformScopedSpecNames {
					specs = directHttpProtocolTransformSpecs
				} else if name == FrontedHTTPProtocolTransformScopedSpecNames {
					specs = frontedHttpProtocolTransformSpecs
				} else if name == OSSHObfuscatorSeedTransformScopedSpecNames {
					specs = osshObfuscatorSeedTransformSpecs
				} else if name == ObfuscatedQUICNonceTransformScopedSpecNames {
					specs = obfuscatedQuicNonceTransformSpecs
				} else if name == OSSHPrefixScopedSpecNames {
					specs = osshPrefixSpecs
				} else if name == ShadowsocksPrefixScopedSpecNames {
					specs = shadowsocksPrefixSpecs
				}

				err := v.Validate(specs)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case protocol.ConjureTransports:
				if skipOnError {
					newValue = v.PruneInvalid()
				} else {
					err := v.Validate()
					if err != nil {
						return nil, errors.Trace(err)
					}
				}
			case InproxyBrokerSpecsValue:

				var checkList *InproxyBrokerSpecsValue
				if checkInproxyLists && name != InproxyAllBrokerSpecs {
					checkList = &inproxyAllBrokerSpecs
				}

				err := v.Validate(checkList)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case InproxyCompartmentIDsValue:

				var checkList *[]string
				if checkInproxyLists && name != InproxyAllCommonCompartmentIDs {
					checkList = &inproxyAllCommonCompartmentIDs
				}

				err := v.Validate(checkList)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case InproxyKeyCompartmentID:

				var checkList *[]string
				if checkInproxyLists {
					checkList = &inproxyAllCommonCompartmentIDs
				}

				err := v.Validate(checkList)
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			case InproxyTrafficShapingParametersValue:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}

			case LivenessTestSpecs:
				err := v.Validate()
				if err != nil {
					if skipOnError {
						continue
					}
					return nil, errors.Trace(err)
				}
			}

			// Enforce any minimums. Assumes defaultParameters[name]
			// exists.
			if defaultParameters[name].minimum != nil {
				valid := true
				switch v := newValue.(type) {
				case int:
					m, ok := defaultParameters[name].minimum.(int)
					if !ok || v < m {
						valid = false
					}
				case float64:
					m, ok := defaultParameters[name].minimum.(float64)
					if !ok || v < m {
						valid = false
					}
				case time.Duration:
					m, ok := defaultParameters[name].minimum.(time.Duration)
					if !ok || v < m {
						valid = false
					}
				default:
					if skipOnError {
						continue
					}
					return nil, errors.Tracef("unexpected parameter with minimum: %s", name)
				}
				if !valid {
					if skipOnError {
						continue
					}
					return nil, errors.Tracef("parameter below minimum: %s", name)
				}
			}

			parameters[name] = newValue

			count++
		}

		counts = append(counts, count)
	}

	snapshot := &parametersSnapshot{
		getValueLogger: p.getValueLogger,
		tag:            tag,
		parameters:     parameters,
	}

	p.snapshot.Store(snapshot)

	return counts, nil
}

// Get returns the current parameters.
//
// Values read from the current parameters are not deep copies and must be
// treated read-only.
//
// The returned ParametersAccessor may be used to read multiple related values
// atomically and consistently while the current set of values in Parameters
// may change concurrently.
//
// Get does not perform any heap allocations and is intended for repeated,
// direct, low-overhead invocations.
func (p *Parameters) Get() ParametersAccessor {
	return ParametersAccessor{
		snapshot: p.snapshot.Load().(*parametersSnapshot)}
}

// GetCustom returns the current parameters while also setting customizations
// for this instance.
//
// The properties of Get also apply to GetCustom: must be read-only; atomic
// and consisent view; no heap allocations.
//
// Customizations include:
//
//   - customNetworkLatencyMultiplier, which overrides NetworkLatencyMultiplier
//     for this instance only.
func (p *Parameters) GetCustom(
	customNetworkLatencyMultiplier float64) ParametersAccessor {

	return ParametersAccessor{
		snapshot:                       p.snapshot.Load().(*parametersSnapshot),
		customNetworkLatencyMultiplier: customNetworkLatencyMultiplier,
	}
}

// parametersSnapshot is an atomic snapshot of the parameter values.
// Parameters.Get will return a snapshot which may be used to read multiple
// related values atomically and consistently while the current snapshot in
// Parameters may change concurrently.
type parametersSnapshot struct {
	getValueLogger func(error)
	tag            string
	parameters     map[string]interface{}
}

// getValue sets target to the value of the named parameter.
//
// It is an error if the name is not found, target is not a pointer, or the
// type of target points to does not match the value.
//
// Any of these conditions would be a bug in the caller. getValue does not
// panic in these cases as clients are deployed as a library in various apps
// and the failure of Psiphon may not be a failure for the app process.
//
// Instead, errors are logged to the getValueLogger and getValue leaves the
// target unset, which will result in the caller getting and using a zero
// value of the requested type.
func (p *parametersSnapshot) getValue(name string, target interface{}) {

	value, ok := p.parameters[name]
	if !ok {
		if p.getValueLogger != nil {
			p.getValueLogger(errors.Tracef(
				"value %s not found", name))
		}
		return
	}

	valueType := reflect.TypeOf(value)

	if reflect.PtrTo(valueType) != reflect.TypeOf(target) {
		if p.getValueLogger != nil {
			p.getValueLogger(errors.Tracef(
				"value %s has unexpected type %s", name, valueType.Name()))
		}
		return
	}

	// Note: there is no deep copy of parameter values; the returned value may
	// share memory with the original and should not be modified.

	targetValue := reflect.ValueOf(target)

	if targetValue.Kind() != reflect.Ptr {
		p.getValueLogger(errors.Tracef(
			"target for value %s is not pointer", name))
		return
	}

	targetValue.Elem().Set(reflect.ValueOf(value))
}

// ParametersAccessor provides consistent, atomic access to parameter values.
// Any customizations are applied transparently.
type ParametersAccessor struct {
	snapshot                       *parametersSnapshot
	customNetworkLatencyMultiplier float64
}

// MakeNilParametersAccessor produces a stub ParametersAccessor which returns
// true for IsNil. This may be used where a ParametersAccessor value is
// required, but Parameters.Get may not succeed. In contexts where
// MakeNilParametersAccessor may be used, calls to ParametersAccessor must
// first check IsNil before calling accessor functions.
func MakeNilParametersAccessor() ParametersAccessor {
	return ParametersAccessor{}
}

// IsNil indicates that this ParametersAccessor is a stub and its accessor
// functions may not be called. A ParametersAccessor produced by
// Parameters.Get will never return true for IsNil and IsNil guards are not
// required for ParametersAccessors known to be produced by Parameters.Get.
func (p ParametersAccessor) IsNil() bool {
	return p.snapshot == nil
}

// Close clears internal references to large memory objects, allowing them to
// be garbage collected. Call Close when done using a ParametersAccessor,
// where memory footprint is a concern, and where the ParametersAccessor is
// not immediately going out of scope. After Close is called, all other
// ParametersAccessor functions will panic if called.
//
// Limitation: since ParametersAccessor is typically passed by value, this
// Close call only impacts the immediate copy.
func (p *ParametersAccessor) Close() {
	p.snapshot = nil
}

// Tag returns the tag associated with these parameters.
func (p ParametersAccessor) Tag() string {
	return p.snapshot.tag
}

// String returns a string parameter value.
func (p ParametersAccessor) String(name string) string {
	value := ""
	p.snapshot.getValue(name, &value)
	return value
}

// Strings returns a []string parameter value. If multiple parameter names are
// specified, the first name with a non-empty value is used.
func (p ParametersAccessor) Strings(names ...string) []string {
	for _, name := range names {
		value := []string{}
		p.snapshot.getValue(name, &value)
		if len(value) > 0 {
			return value
		}
	}
	return []string{}
}

// Int returns an int parameter value.
func (p ParametersAccessor) Int(name string) int {
	value := int(0)
	p.snapshot.getValue(name, &value)
	return value
}

// Bool returns a bool parameter value.
func (p ParametersAccessor) Bool(name string) bool {
	value := false
	p.snapshot.getValue(name, &value)
	return value
}

// Float returns the first non-negative float64 parameter value. If none is
// found, it returns the last value.
func (p ParametersAccessor) Float(names ...string) float64 {
	var value float64
	for _, name := range names {
		value = 0
		p.snapshot.getValue(name, &value)
		if value >= 0 {
			break
		}
	}
	return value
}

// WeightedCoinFlip returns the result of prng.FlipWeightedCoin using the
// first non-negative float parameter as the probability input. If none is
// found, it returns false.
func (p ParametersAccessor) WeightedCoinFlip(names ...string) bool {
	return prng.FlipWeightedCoin(p.Float(names...))
}

// Duration returns a time.Duration parameter value. When the duration
// parameter has the useNetworkLatencyMultiplier flag, the
// NetworkLatencyMultiplier is applied to the returned value.
func (p ParametersAccessor) Duration(name string) time.Duration {
	value := time.Duration(0)
	p.snapshot.getValue(name, &value)

	defaultParameter, ok := defaultParameters[name]
	if value > 0 && ok && defaultParameter.flags&useNetworkLatencyMultiplier != 0 {

		multiplier := float64(0.0)

		if p.customNetworkLatencyMultiplier != 0.0 {
			multiplier = p.customNetworkLatencyMultiplier
		} else {
			p.snapshot.getValue(NetworkLatencyMultiplier, &multiplier)
		}

		if multiplier > 0.0 {
			value = time.Duration(float64(value) * multiplier)
		}

	}

	return value
}

// TunnelProtocols returns a protocol.TunnelProtocols parameter value.
// If there is a corresponding Probability value, a weighted coin flip
// will be performed and, depending on the result, the value or the
// parameter default will be returned.
func (p ParametersAccessor) TunnelProtocols(name string) protocol.TunnelProtocols {

	probabilityName := name + "Probability"
	_, ok := p.snapshot.parameters[probabilityName]
	if ok {
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if !prng.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[name]
			if ok {
				defaultValue, ok := defaultParameter.value.(protocol.TunnelProtocols)
				if ok {
					value := make(protocol.TunnelProtocols, len(defaultValue))
					copy(value, defaultValue)
					return value
				}
			}
		}
	}

	value := protocol.TunnelProtocols{}
	p.snapshot.getValue(name, &value)
	return value
}

// LabeledTunnelProtocols returns a protocol.TunnelProtocols parameter value
// corresponding to the specified labeled set and label value. The return
// value is nil when no set is found.
func (p ParametersAccessor) LabeledTunnelProtocols(name, label string) protocol.TunnelProtocols {
	var value protocol.LabeledTunnelProtocols
	p.snapshot.getValue(name, &value)
	return value[label]
}

// TLSProfiles returns a protocol.TLSProfiles parameter value. With multiple
// names, the first non-empty list is used. The first non-negative corresponding
// Probability is applied independently; a failed coin flip returns the selected
// list's parameter default.
func (p ParametersAccessor) TLSProfiles(names ...string) protocol.TLSProfiles {

	value := protocol.TLSProfiles{}
	selectedName := ""
	for _, name := range names {
		p.snapshot.getValue(name, &value)
		selectedName = name
		if len(value) > 0 {
			break
		}
	}

	for _, name := range names {
		probabilityName := name + "Probability"
		if _, ok := p.snapshot.parameters[probabilityName]; !ok {
			continue
		}
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if probabilityValue < 0 {
			continue
		}
		if !prng.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[selectedName]
			if ok {
				defaultValue, ok := defaultParameter.value.(protocol.TLSProfiles)
				if ok {
					value := make(protocol.TLSProfiles, len(defaultValue))
					copy(value, defaultValue)
					return value
				}
			}
		}
		break
	}

	return value
}

// LabeledTLSProfiles returns a protocol.TLSProfiles parameter value
// corresponding to the specified labeled set and label value. The return
// value is nil when no set is found.
func (p ParametersAccessor) LabeledTLSProfiles(name, label string) protocol.TLSProfiles {
	var value protocol.LabeledTLSProfiles
	p.snapshot.getValue(name, &value)
	return value[label]
}

// QUICVersions returns a protocol.QUICVersions parameter value. With multiple
// names, the first non-empty list is used. The first non-negative corresponding
// Probability is applied independently; a failed coin flip returns the selected
// list's parameter default.
func (p ParametersAccessor) QUICVersions(names ...string) protocol.QUICVersions {

	value := protocol.QUICVersions{}
	selectedName := ""
	for _, name := range names {
		p.snapshot.getValue(name, &value)
		selectedName = name
		if len(value) > 0 {
			break
		}
	}

	for _, name := range names {
		probabilityName := name + "Probability"
		if _, ok := p.snapshot.parameters[probabilityName]; !ok {
			continue
		}
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if probabilityValue < 0 {
			continue
		}
		if !prng.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[selectedName]
			if ok {
				defaultValue, ok := defaultParameter.value.(protocol.QUICVersions)
				if ok {
					value := make(protocol.QUICVersions, len(defaultValue))
					copy(value, defaultValue)
					return value
				}
			}
		}
		break
	}

	return value
}

// LabeledQUICVersions returns a protocol.QUICVersions parameter value
// corresponding to the specified labeled set and label value. The return
// value is nil when no set is found.
func (p ParametersAccessor) LabeledQUICVersions(name, label string) protocol.QUICVersions {
	value := protocol.LabeledQUICVersions{}
	p.snapshot.getValue(name, &value)
	return value[label]
}

// DTLSFingerprints returns a protocol.DTLSFingerprints parameter value,
// applying a probability gate as with TLSProfiles and QUICVersions.
func (p ParametersAccessor) DTLSFingerprints(name string) protocol.DTLSFingerprints {
	return p.DTLSFingerprintsWithPRNG(name, prng.DefaultPRNG())
}

// DTLSFingerprintsWithPRNG returns a protocol.DTLSFingerprints parameter
// value, applying a probability gate as with TLSProfiles and QUICVersions.
func (p ParametersAccessor) DTLSFingerprintsWithPRNG(name string, PRNG *prng.PRNG) protocol.DTLSFingerprints {
	probabilityName := name + "Probability"
	_, ok := p.snapshot.parameters[probabilityName]
	if ok {
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if !PRNG.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[name]
			if ok {
				defaultValue, ok := defaultParameter.value.(protocol.DTLSFingerprints)
				if ok {
					value := make(protocol.DTLSFingerprints, len(defaultValue))
					copy(value, defaultValue)
					return value
				}
			}
		}
	}

	value := protocol.DTLSFingerprints{}
	p.snapshot.getValue(name, &value)
	return value
}

// TransferURLs returns a TransferURLs parameter value.
func (p ParametersAccessor) TransferURLs(name string) TransferURLs {
	value := TransferURLs{}
	p.snapshot.getValue(name, &value)
	return value
}

// RateLimits returns a common.RateLimits parameter value.
func (p ParametersAccessor) RateLimits(name string) common.RateLimits {
	value := common.RateLimits{}
	p.snapshot.getValue(name, &value)
	return value
}

// HTTPHeaders returns an http.Header parameter value.
func (p ParametersAccessor) HTTPHeaders(name string) http.Header {
	value := make(http.Header)
	p.snapshot.getValue(name, &value)
	return value
}

// CustomTLSProfileNames returns the CustomTLSProfile.Name fields for
// each profile in the CustomTLSProfiles parameter value.
func (p ParametersAccessor) CustomTLSProfileNames() []string {
	value := protocol.CustomTLSProfiles{}
	p.snapshot.getValue(CustomTLSProfiles, &value)
	names := make([]string, len(value))
	for i := 0; i < len(value); i++ {
		names[i] = value[i].Name
	}
	return names
}

// CustomTLSProfile returns the CustomTLSProfile fields with the specified
// Name field if it exists in the CustomTLSProfiles parameter value.
// Returns nil if not found.
func (p ParametersAccessor) CustomTLSProfile(name string) *protocol.CustomTLSProfile {
	value := protocol.CustomTLSProfiles{}
	p.snapshot.getValue(CustomTLSProfiles, &value)

	// Note: linear lookup -- assumes a short list

	for i := 0; i < len(value); i++ {
		if value[i].Name == name {
			return value[i]
		}
	}
	return nil
}

// KeyValues returns a KeyValues parameter value.
func (p ParametersAccessor) KeyValues(name string) KeyValues {
	value := KeyValues{}
	p.snapshot.getValue(name, &value)
	return value
}

// KeyStrings returns a KeyStrings parameter value.
func (p ParametersAccessor) KeyStrings(name, key string) []string {
	value := KeyStrings{}
	p.snapshot.getValue(name, &value)
	return value[key]
}

// KeyStringsValue returns a complete KeyStrings parameter value.
func (p ParametersAccessor) KeyStringsValue(name string) KeyStrings {
	value := KeyStrings{}
	p.snapshot.getValue(name, &value)
	return value
}

// KeyDurations returns a KeyDurations parameter value, with string durations
// converted to time.Duration.
func (p ParametersAccessor) KeyDurations(name string) map[string]time.Duration {
	value := KeyDurations{}
	p.snapshot.getValue(name, &value)
	durations := make(map[string]time.Duration)
	for key, duration := range value {
		d, err := time.ParseDuration(duration)
		if err != nil {
			// Skip invalid duration. Not expected with validation.
			continue
		}
		durations[key] = d
	}
	return durations
}

// BPFProgram returns an assembled BPF program corresponding to a
// BPFProgramSpec parameter value. Returns nil in the case of any empty
// program.
func (p ParametersAccessor) BPFProgram(name string) (bool, string, []bpf.RawInstruction) {
	var value *BPFProgramSpec
	p.snapshot.getValue(name, &value)
	if value == nil {
		return false, "", nil
	}
	// Validation checks that Assemble is successful.
	rawInstructions, _ := value.Assemble()
	return true, value.Name, rawInstructions
}

// PacketManipulationSpecs returns a PacketManipulationSpecs parameter value.
func (p ParametersAccessor) PacketManipulationSpecs(name string) PacketManipulationSpecs {
	value := PacketManipulationSpecs{}
	p.snapshot.getValue(name, &value)
	return value
}

// ProtocolPacketManipulations returns a ProtocolPacketManipulations parameter value.
func (p ParametersAccessor) ProtocolPacketManipulations(name string) ProtocolPacketManipulations {
	value := make(ProtocolPacketManipulations)
	p.snapshot.getValue(name, &value)
	return value
}

// RegexStrings returns a RegexStrings parameter value. If multiple names are
// specified, the first name with a non-empty value is used.
func (p ParametersAccessor) RegexStrings(names ...string) RegexStrings {
	for _, name := range names {
		value := RegexStrings{}
		p.snapshot.getValue(name, &value)
		if len(value) > 0 {
			return value
		}
	}
	return RegexStrings{}
}

// FrontingSpecs returns a FrontingSpecs parameter value.
func (p ParametersAccessor) FrontingSpecs(name string) FrontingSpecs {
	value := FrontingSpecs{}
	p.snapshot.getValue(name, &value)
	return value
}

// TunnelProtocolPortLists returns a TunnelProtocolPortLists parameter value.
func (p ParametersAccessor) TunnelProtocolPortLists(name string) TunnelProtocolPortLists {

	probabilityName := name + "Probability"
	_, ok := p.snapshot.parameters[probabilityName]
	if ok {
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if !prng.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[name]
			if ok {
				defaultValue, ok := defaultParameter.value.(TunnelProtocolPortLists)
				if ok {
					value := make(TunnelProtocolPortLists)
					for tunnelProtocol, portLists := range defaultValue {
						value[tunnelProtocol] = portLists
					}
					return value
				}
			}
		}
	}

	value := make(TunnelProtocolPortLists)
	p.snapshot.getValue(name, &value)
	return value
}

// LabeledCIDRs returns a CIDR string list parameter value corresponding to
// the specified labeled set and label value. The return value is nil when no
// set is found.
func (p ParametersAccessor) LabeledCIDRs(name, label string) []string {
	value := LabeledCIDRs{}
	p.snapshot.getValue(name, &value)
	return value[label]
}

// ProtocolTransformSpecs returns a transforms.Specs parameter value.
func (p ParametersAccessor) ProtocolTransformSpecs(name string) transforms.Specs {
	value := transforms.Specs{}
	p.snapshot.getValue(name, &value)
	return value
}

// ProtocolTransformScopedSpecNames returns a transforms.ScopedSpecNames
// parameter value.
func (p ParametersAccessor) ProtocolTransformScopedSpecNames(name string) transforms.ScopedSpecNames {
	value := transforms.ScopedSpecNames{}
	p.snapshot.getValue(name, &value)
	return value
}

// ConjureTransports returns a protocol.ConjureTransports parameter value. If
// there is a corresponding Probability value, a weighted coin flip will be
// performed and, depending on the result, the value or the parameter default
// will be returned.
func (p ParametersAccessor) ConjureTransports(name string) protocol.ConjureTransports {

	probabilityName := name + "Probability"
	_, ok := p.snapshot.parameters[probabilityName]
	if ok {
		probabilityValue := float64(1.0)
		p.snapshot.getValue(probabilityName, &probabilityValue)
		if !prng.FlipWeightedCoin(probabilityValue) {
			defaultParameter, ok := defaultParameters[name]
			if ok {
				defaultValue, ok := defaultParameter.value.(protocol.ConjureTransports)
				if ok {
					value := make(protocol.ConjureTransports, len(defaultValue))
					copy(value, defaultValue)
					return value
				}
			}
		}
	}

	value := protocol.ConjureTransports{}
	p.snapshot.getValue(name, &value)
	return value
}

// InproxyBrokerSpecs returns a InproxyBrokerSpecs parameter value. If
// multiple parameter names are specified, the first name with a non-empty
// value is used.
func (p ParametersAccessor) InproxyBrokerSpecs(names ...string) InproxyBrokerSpecsValue {
	for _, name := range names {
		value := InproxyBrokerSpecsValue{}
		p.snapshot.getValue(name, &value)
		if len(value) > 0 {
			return value
		}
	}
	return InproxyBrokerSpecsValue{}
}

// InproxyCompartmentIDs returns a InproxyCompartmentIDs parameter value.
func (p ParametersAccessor) InproxyCompartmentIDs(name string) InproxyCompartmentIDsValue {
	value := InproxyCompartmentIDsValue{}
	p.snapshot.getValue(name, &value)
	return value
}

// InproxyKeyCompartmentID returns a InproxyKeyCompartmentID parameter value.
func (p ParametersAccessor) InproxyKeyCompartmentID(name string) InproxyKeyCompartmentID {
	value := InproxyKeyCompartmentID{}
	p.snapshot.getValue(name, &value)
	return value
}

// InproxyTrafficShapingParameters returns a InproxyTrafficShapingParameters
// parameter value.
func (p ParametersAccessor) InproxyTrafficShapingParameters(
	name string) InproxyTrafficShapingParametersValue {

	value := InproxyTrafficShapingParametersValue{}
	p.snapshot.getValue(name, &value)
	return value
}

// LivenessTest returns a LivenessTestSpecs parameter value.
func (p ParametersAccessor) LivenessTest(name string) LivenessTestSpecs {
	value := make(LivenessTestSpecs)
	p.snapshot.getValue(name, &value)
	return value
}
