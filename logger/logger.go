// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package logger holds TossiCore MCX's loggers, one per category, in the TossiCore log look (Tossi-libs).
package logger

import (
	"strings"

	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	// AppLog: start, stop, status. CfgLog: the configuration. SipLog: SIP requests and answers. PttLog: MCPTT calls.
	// DataLog: MCData messages and files (who to whom and how big; never their content).
	AppLog, CfgLog, SipLog, PttLog, DataLog *zap.SugaredLogger
	atomicLevel                             zap.AtomicLevel
)

func init() {
	atomicLevel = zap.NewAtomicLevelAt(zap.InfoLevel)
	log := tossilog.NewTossiLogger(atomicLevel)
	AppLog = log.Sugar().With("component", "MCX", "category", "MAIN")
	CfgLog = log.Sugar().With("component", "MCX", "category", "CONFIG")
	SipLog = log.Sugar().With("component", "MCX", "category", "SIP")
	PttLog = log.Sugar().With("component", "MCX", "category", "MCPTT")
	DataLog = log.Sugar().With("component", "MCX", "category", "MCDATA")
}

// SetLevel changes the level of every logger ("debug", "info", ...).
func SetLevel(l zapcore.Level) { atomicLevel.SetLevel(l) }

// Mask hides a subscriber value in log lines: "***" and its last 4 characters, "***" alone when it has 4 or fewer,
// "-" when it is empty.
func Mask(s string) string {
	const keep = 4
	r := []rune(s)
	if len(r) == 0 {
		return "-"
	}
	if len(r) <= keep {
		return "***"
	}
	return "***" + string(r[len(r)-keep:])
}

// MaskIdentity hides the user part of a SIP identity and keeps its scheme and domain, so a log line still says which
// network: "sip:001010100007487@ims.mnc001.mcc001.3gppnetwork.org" -> "sip:***7487@ims.mnc001.mcc001.3gppnetwork.org".
func MaskIdentity(id string) string {
	scheme, rest, ok := strings.Cut(id, ":")
	if !ok {
		return Mask(id)
	}
	user, domain, ok := strings.Cut(rest, "@")
	if !ok {
		return scheme + ":" + Mask(rest)
	}
	return scheme + ":" + Mask(user) + "@" + domain
}
