/*
 * Copyright (c) 2015, Psiphon Inc.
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

package psiphon

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	utls "github.com/Psiphon-Labs/utls"
)

// DownloadUpgrade performs a resumable download of client upgrade files.
//
// While downloading/resuming, a temporary file is used. Once the download is complete,
// a notice is issued and the upgrade is available at the destination specified in
// config.GetUpgradeDownloadFilename().
//
// The upgrade download may be either tunneled or untunneled. As the untunneled case may
// happen with no handshake request response, the downloader cannot rely on having the
// upgrade_client_version output from handshake and instead this logic performs a
// comparison between the config.ClientVersion and the client version recorded in the
// remote entity's UpgradeDownloadClientVersionHeader. A HEAD request is made to check the
// version before proceeding with a full download.
//
// NOTE: This code does not check that any existing file at config.GetUpgradeDownloadFilename()
// is actually the version specified in handshakeVersion.
//
// TODO: This logic requires the outer client to *omit* config.UpgradeDownloadURLs, disabling
// upgrade downloads, when there's already a downloaded upgrade pending. This is because the
// outer client currently handles the authenticated package phase, and because the outer client
// deletes the intermediate files (including config.GetUpgradeDownloadFilename()). So if the outer
// client does not disable upgrade downloads then the new version will be downloaded
// repeatedly. Implement a new scheme where tunnel core does the authenticated package phase
// and tracks the the output by version number so that (a) tunnel core knows when it's not
// necessary to re-download; (b) newer upgrades will be downloaded even when an older
// upgrade is still pending install by the outer client.
func DownloadUpgrade(
	ctx context.Context,
	config *Config,
	attempt int,
	handshakeVersion string,
	tunnel *Tunnel,
	untunneledDialConfig *DialConfig,
	tlsCache utls.ClientSessionCache) error {

	// Note: this downloader doesn't use ETags since many client binaries, with
	// different embedded values, exist for a single version.

	// The handshake version is used in the download filename and must be an
	// integer.

	if handshakeVersion != "" {
		_, err := strconv.Atoi(handshakeVersion)
		if err != nil {
			NoticeWarning("failed to download upgrade: invalid handshake version")
			return nil
		}
	}

	// Check if complete file already downloaded

	if _, err := os.Stat(config.GetUpgradeDownloadFilename()); err == nil {
		NoticeClientUpgradeDownloaded(config.GetUpgradeDownloadFilename())
		return nil
	}

	p := config.GetParameters().Get()
	urls := p.TransferURLs(parameters.UpgradeDownloadURLs)
	clientVersionHeader := p.String(parameters.UpgradeDownloadClientVersionHeader)
	downloadTimeout := p.Duration(parameters.FetchUpgradeTimeout)
	p.Close()

	var cancelFunc context.CancelFunc
	ctx, cancelFunc = context.WithTimeout(ctx, downloadTimeout)
	defer cancelFunc()

	// Select tunneled or untunneled configuration

	downloadURL := urls.Select(attempt)

	payloadSecure := true
	frontingUseDeviceBinder := true
	httpClient, _, _, err := MakeDownloadHTTPClient(
		config,
		tunnel,
		untunneledDialConfig,
		tlsCache,
		downloadURL.SkipVerify,
		config.DisableSystemRootCAs,
		payloadSecure,
		downloadURL.FrontingSpecs,
		frontingUseDeviceBinder,
		func(frontingProviderID string) {
			NoticeInfo(
				"DownloadUpgrade: selected fronting provider %s for %s",
				frontingProviderID, downloadURL.URL)
		})
	if err != nil {
		return errors.Trace(err)
	}

	// If no handshake version is supplied, make an initial HEAD request
	// to get the current version from the version header.

	availableClientVersion := handshakeVersion
	if availableClientVersion == "" {

		request, err := http.NewRequest("HEAD", downloadURL.URL, nil)
		if err != nil {
			return errors.Trace(err)
		}

		request = request.WithContext(ctx)

		response, err := httpClient.Do(request)

		if err == nil && response.StatusCode != http.StatusOK {
			response.Body.Close()
			err = fmt.Errorf("unexpected response status code: %d", response.StatusCode)
		}
		if err != nil {
			return errors.Trace(err)
		}
		defer response.Body.Close()

		currentClientVersion, err := strconv.Atoi(config.ClientVersion)
		if err != nil {
			return errors.Trace(err)
		}

		// Note: if the header is missing, Header.Get returns "" and then
		// strconv.Atoi returns a parse error.
		availableClientVersion = response.Header.Get(clientVersionHeader)
		checkAvailableClientVersion, err := strconv.Atoi(availableClientVersion)
		if err != nil {
			// If the header is missing or malformed, we can't determine the available
			// version number. This is unexpected; but if it happens, it's likely due
			// to a server-side configuration issue. In this one case, we don't
			// return an error so that we don't go into a rapid retry loop making
			// ineffective HEAD requests (the client may still signal an upgrade
			// download later in the session).
			NoticeWarning(
				"failed to download upgrade: invalid %s header value %s: %s",
				clientVersionHeader, availableClientVersion, err)
			return nil
		}

		if currentClientVersion >= checkAvailableClientVersion {
			NoticeClientIsLatestVersion(availableClientVersion)
			return nil
		}
	}

	// Proceed with download

	// An intermediate filename is used since the presence of
	// config.GetUpgradeDownloadFilename() indicates a completed download.

	downloadFilename := fmt.Sprintf(
		"%s.%s", config.GetUpgradeDownloadFilename(), availableClientVersion)

	n, _, err := ResumeDownload(
		ctx,
		httpClient,
		downloadURL.URL,
		MakePsiphonUserAgent(config),
		downloadFilename,
		"")

	NoticeClientUpgradeDownloadedBytes(n)

	if err != nil {
		return errors.Trace(err)
	}

	err = os.Rename(downloadFilename, config.GetUpgradeDownloadFilename())
	if err != nil {
		return errors.Trace(err)
	}

	NoticeClientUpgradeDownloaded(config.GetUpgradeDownloadFilename())

	// Limitation: unlike the remote server list download case, DNS cache
	// extension is not invoked here since payload authentication is not
	// currently implemented at this level. iOS VPN, the primary use case for
	// DNS cache extension, does not use this side-load upgrade mechanism.

	return nil
}

// NewUntunneledUpgradeHTTPClientFactory creates a
// UntunneledTransferHTTPClientFactory with additional upgrade
// functionality:
//
//   - It first invokes GetTactics, including a possible fetch, similar to
//     SendFeedback.
//   - Tactics or config UpgradeDownloadURLs will override the transferURLs
//     input.
//
// The downloaded payload is expected to be independently authenticated by the
// caller as some TransferURL configurations may not authenticate the origin
// server.
//
// The input context is used only for the GetTactics operation. As with
// SendFeedback, tactics datastore operations open and close the datastore as
// needed. See SendFeedback for details and limitations.
//
// See UntunneledTransferHTTPClientFactory and
// NewUntunneledTransferHTTPClientFactory docs for additional information.
func NewUntunneledUpgradeHTTPClientFactory(
	ctx context.Context,
	config *Config,
	transferURLs parameters.TransferURLs) (*UntunneledTransferHTTPClientFactory, error) {

	if ctx == nil {
		return nil, errors.TraceNew("nil context")
	}

	// This resolver is used for the GetTactics dials and then, retained by
	// the factory, for transfer dials. It must be installed on the config
	// before GetTactics: fetch dials require a resolver; see
	// MakeDialParameters.
	//
	// After the tactics step, ownership of the resolver is transferred to
	// newUntunneledTransferHTTPClientFactoryWithResolver.

	networkResolver := NewResolver(config, config.deviceBinder())
	config.SetResolver(networkResolver)

	if !config.DisableTactics {

		p := config.GetParameters().Get()
		timeout := p.Duration(parameters.UpgradeTacticsWaitPeriod)
		p.Close()

		getTacticsCtx, cancelFunc := context.WithTimeout(ctx, timeout)
		GetTactics(getTacticsCtx, config, true)
		cancelFunc()
	}

	// Get the latest config or tactics parameters
	p := config.GetParameters().Get()
	upgradeTransferURLs := p.TransferURLs(parameters.UpgradeDownloadURLs)
	p.Close()

	if len(upgradeTransferURLs) > 0 {
		transferURLs = upgradeTransferURLs
	}

	factory, err := newUntunneledTransferHTTPClientFactoryWithResolver(
		config, transferURLs, networkResolver)
	if err != nil {
		config.SetResolver(nil)
		networkResolver.Stop()
		return nil, errors.Trace(err)
	}

	return factory, nil
}
