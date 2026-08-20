package admin

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	recoveryResultCredentialRefreshed = "credential_refreshed"
	recoveryResultStillRateLimited     = "still_rate_limited"
	recoveryResultCredentialInvalid    = "credential_invalid"
	recoveryResultCooldownReset        = "cooldown_reset"
)

type recoveryResponse struct {
	Result            string      `json:"result"`
	CredentialChanged bool        `json:"credential_changed"`
	UpstreamStatus    string      `json:"upstream_status"`
	QuotaSource       string      `json:"quota_source"`
	QuotaVerified     bool        `json:"quota_verified"`
	QuotaAmount       *float64    `json:"quota_amount"`
	CooldownUntil     string      `json:"cooldown_until,omitempty"`
	PlanType          string      `json:"plan_type,omitempty"`
	Usage             interface{} `json:"usage,omitempty"`
	Message           string      `json:"message"`
}

// Recover429Account attempts a real refresh and probe. It never edits quota
// values and never reports local cooldown clearing as upstream recovery.
func (h *Handler) Recover429Account(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(c, http.StatusBadRequest, "无效的账号 ID")
		return
	}
	if h.store == nil {
		writeError(c, http.StatusServiceUnavailable, "账号运行时不可用")
		return
	}
	account := h.store.FindByID(id)
	if account == nil {
		writeError(c, http.StatusNotFound, "账号不存在")
		return
	}
	refreshToken := strings.TrimSpace(account.RefreshToken)
	sessionToken := strings.TrimSpace(account.SessionToken)
	planType := strings.TrimSpace(account.PlanType)
	_, cooldownUntil := account.GetCooldownSnapshot()
	cooldownReason := strings.TrimSpace(account.GetCooldownReason())
	if refreshToken == "" && sessionToken == "" {
		writeRecovery(c, http.StatusUnprocessableEntity, recoveryResponse{Result: recoveryResultCredentialInvalid, UpstreamStatus: "not_verified", QuotaSource: "unknown", Message: "账号没有可刷新的 OAuth/session 凭证"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	if err := h.refreshAccountByIDWithProbe(ctx, id, true); err != nil {
		result := recoveryResultCredentialInvalid
		if strings.Contains(strings.ToLower(err.Error()), "429") || strings.Contains(strings.ToLower(err.Error()), "rate limit") {
			result = recoveryResultStillRateLimited
		}
		writeRecovery(c, http.StatusBadGateway, recoveryResponse{Result: result, UpstreamStatus: "rejected", QuotaSource: "unknown", CooldownUntil: formatRecoveryTime(cooldownUntil), PlanType: planType, Message: fmt.Sprintf("上游仍未验证通过（%s），未清除账号限流状态", result)})
		return
	}

	pct5h, reset5h, ok5h := account.GetUsageSnapshot5h()
	pct7d, ok7d := account.GetUsagePercent7d()
	usage := gin.H{}
	if ok5h {
		usage["5h"] = gin.H{"used_percent": pct5h, "reset_at": formatRecoveryTime(reset5h)}
	}
	if ok7d {
		usage["7d"] = gin.H{"used_percent": pct7d}
	}

	// A successful refresh/probe is the only evidence permitting local recovery.
	if account != nil {
		h.store.RecordManualTestSuccess(account, 0)
	}
	response := recoveryResponse{Result: recoveryResultCredentialRefreshed, CredentialChanged: true, UpstreamStatus: "verified", QuotaSource: "upstream_probe", QuotaVerified: false, PlanType: planType, Usage: usage, Message: "凭证刷新并完成上游探针验证；额度以窗口数据为准"}
	if strings.EqualFold(cooldownReason, "rate_limited") || strings.Contains(strings.ToLower(cooldownReason), "5h") || strings.Contains(strings.ToLower(cooldownReason), "7d") {
		response.Result = recoveryResultCredentialRefreshed
	}
	writeRecovery(c, http.StatusOK, response)
}

func formatRecoveryTime(value time.Time) string {
	if value.IsZero() { return "" }
	return value.Format(time.RFC3339)
}

func writeRecovery(c *gin.Context, status int, response recoveryResponse) {
	c.JSON(status, response)
}

