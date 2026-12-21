// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"

	"github.com/google/go-sev-guest/abi"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
)

func authorizedLaunchKeys(target Guest, report *pb.Report) bool {
	if report == nil || !exactBytes(target.AuthorKey, 48) || target.AuthorKey == target.IDKey {
		return false
	}
	info, err := abi.ParseSignerInfo(report.GetSignerInfo())
	return err == nil && info.SigningKey == abi.VcekReportSigner && !info.MaskChipKey && info.AuthorKeyEn &&
		bytes.Equal(report.GetIdKeyDigest(), unhex(target.IDKey)) &&
		bytes.Equal(report.GetAuthorKeyDigest(), unhex(target.AuthorKey))
}
