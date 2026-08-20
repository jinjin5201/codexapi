package admin

import (
	"testing"
	"time"
)

func TestFormatRecoveryTime(t *testing.T) {
	if got := formatRecoveryTime(time.Time{}); got != "" {
		t.Fatalf("zero time = %q, want empty", got)
	}
	value := time.Date(2026, time.August, 20, 12, 34, 56, 0, time.UTC)
	if got := formatRecoveryTime(value); got != "2026-08-20T12:34:56Z" {
		t.Fatalf("formatted time = %q", got)
	}
}

func TestRecoveryResultsDoNotClaimQuota(t *testing.T) {
	response := recoveryResponse{
		Result:        recoveryResultCredentialRefreshed,
		UpstreamStatus: "verified",
		QuotaSource:   "upstream_probe",
	}
	if response.QuotaVerified || response.QuotaAmount != nil {
		t.Fatal("credential refresh must not claim a dollar quota without upstream billing data")
	}
}
