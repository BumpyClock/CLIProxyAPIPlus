package management

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// QuotaDetail represents quota information for one resource type.
type QuotaDetail struct {
	Entitlement      float64 `json:"entitlement"`
	OverageCount     float64 `json:"overage_count"`
	OveragePermitted bool    `json:"overage_permitted"`
	PercentRemaining float64 `json:"percent_remaining"`
	QuotaID          string  `json:"quota_id"`
	QuotaRemaining   float64 `json:"quota_remaining"`
	Remaining        float64 `json:"remaining"`
	Unlimited        bool    `json:"unlimited"`
}

// QuotaSnapshots contains quota details by resource type.
type QuotaSnapshots struct {
	Chat                QuotaDetail `json:"chat"`
	Completions         QuotaDetail `json:"completions"`
	PremiumInteractions QuotaDetail `json:"premium_interactions"`
}

// CopilotUsageResponse is the GitHub Copilot quota and account information.
type CopilotUsageResponse struct {
	AccessTypeSKU         string         `json:"access_type_sku"`
	AnalyticsTrackingID   string         `json:"analytics_tracking_id"`
	AssignedDate          string         `json:"assigned_date"`
	CanSignupForLimited   bool           `json:"can_signup_for_limited"`
	ChatEnabled           bool           `json:"chat_enabled"`
	CopilotPlan           string         `json:"copilot_plan"`
	OrganizationLoginList []interface{}  `json:"organization_login_list"`
	OrganizationList      []interface{}  `json:"organization_list"`
	QuotaResetDate        string         `json:"quota_reset_date"`
	QuotaSnapshots        QuotaSnapshots `json:"quota_snapshots"`
}

// GetCopilotQuota serves the legacy quota endpoint. An omitted or unmatched
// auth index falls back to the first Copilot credential.
func (h *Handler) GetCopilotQuota(c *gin.Context) {
	authIndex := strings.TrimSpace(c.Query("auth_index"))
	if authIndex == "" {
		authIndex = strings.TrimSpace(c.Query("authIndex"))
	}
	if authIndex == "" {
		authIndex = strings.TrimSpace(c.Query("AuthIndex"))
	}

	auth := h.findCopilotAuth(authIndex)
	if auth == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no github copilot credential found"})
		return
	}
	h.writeCopilotQuota(c, auth, true)
}

func (h *Handler) GetCopilotQuotaV8(c *gin.Context) {
	authIndex := strings.TrimSpace(c.Query("auth_index"))
	if authIndex == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "auth_index is required"})
		return
	}
	auth := h.authByIndex(authIndex)
	if !isCopilotCredential(auth) {
		c.JSON(http.StatusNotFound, gin.H{"error": "no github copilot credential found"})
		return
	}
	h.writeCopilotQuota(c, auth, false)
}

// copilotGitHubAPIBaseURL is the only origin trusted with GitHub OAuth tokens.
// Tests override it with a fixture server.
var copilotGitHubAPIBaseURL = "https://api.github.com"

// copilotGitHubToken returns the GitHub OAuth token for a Copilot credential.
// Native "copilot" auths store the short-lived Copilot session token in
// access_token and the GitHub OAuth token in refresh_token. Legacy
// "github-copilot"/"github" auths store the GitHub OAuth token in access_token.
func copilotGitHubToken(auth *coreauth.Auth) string {
	if !isCopilotCredential(auth) {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(auth.Provider), "copilot") {
		return metadataStringValue(auth.Metadata, "refresh_token")
	}
	return tokenValueForAuth(auth)
}

// isTrustedCopilotGitHubURL reports whether u targets the trusted GitHub API origin.
func isTrustedCopilotGitHubURL(u *url.URL) bool {
	trusted, errParse := url.Parse(copilotGitHubAPIBaseURL)
	if errParse != nil || u == nil {
		return false
	}
	return strings.EqualFold(u.Scheme, trusted.Scheme) && strings.EqualFold(u.Host, trusted.Host)
}

// fetchCopilotQuota sends the selected GitHub OAuth token to the configured GitHub API origin.
func (h *Handler) fetchCopilotQuota(ctx context.Context, auth *coreauth.Auth, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, copilotGitHubAPIBaseURL+"/copilot_internal/user", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "CLIProxyAPIPlus")
	req.Header.Set("Accept", "application/json")

	return h.apiCallHTTPClient(auth, "").Do(req)
}

func (h *Handler) writeCopilotQuota(c *gin.Context, auth *coreauth.Auth, includeUpstreamErrorBody bool) {
	token := copilotGitHubToken(auth)
	if token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "copilot token not found"})
		return
	}

	resp, errDo := h.fetchCopilotQuota(c.Request.Context(), auth, token)
	if errDo != nil {
		log.WithError(errDo).Debug("copilot quota request failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "request failed"})
		return
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("response body close error: %v", errClose)
		}
	}()

	respBody, errReadAll := io.ReadAll(resp.Body)
	if errReadAll != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to read response"})
		return
	}

	if resp.StatusCode != http.StatusOK {
		failure := gin.H{
			"error":       "github api request failed",
			"status_code": resp.StatusCode,
		}
		if includeUpstreamErrorBody {
			failure["body"] = string(respBody)
		}
		c.JSON(http.StatusBadGateway, failure)
		return
	}

	var usage CopilotUsageResponse
	if errUnmarshal := json.Unmarshal(respBody, &usage); errUnmarshal != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to parse response"})
		return
	}

	c.JSON(http.StatusOK, usage)
}

func (h *Handler) findCopilotAuth(authIndex string) *coreauth.Auth {
	if h == nil || h.authManager == nil {
		return nil
	}

	auths := h.authManager.List()
	var firstCopilot *coreauth.Auth

	for _, auth := range auths {
		if !isCopilotCredential(auth) {
			continue
		}

		if firstCopilot == nil {
			firstCopilot = auth
		}

		if authIndex != "" {
			auth.EnsureIndex()
			if auth.Index == authIndex {
				return auth
			}
		}
	}

	return firstCopilot
}

func isCopilotCredential(auth *coreauth.Auth) bool {
	if auth == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(auth.Provider)) {
	case "copilot", "github", "github-copilot":
		return true
	default:
		return false
	}
}

// enrichCopilotTokenResponse adds quota information to the legacy token response.
func (h *Handler) enrichCopilotTokenResponse(ctx context.Context, response apiCallResponse, auth *coreauth.Auth, originalURL string) apiCallResponse {
	if response.Body == "" {
		return response
	}

	parsedURL, errParse := url.Parse(originalURL)
	if errParse != nil || !isTrustedCopilotGitHubURL(parsedURL) {
		return response
	}
	token := copilotGitHubToken(auth)
	if token == "" {
		return response
	}

	var tokenResp map[string]any
	if err := json.Unmarshal([]byte(response.Body), &tokenResp); err != nil || tokenResp == nil {
		return response
	}

	quotaResp, errDo := h.fetchCopilotQuota(ctx, auth, token)
	if errDo != nil {
		log.WithError(errDo).Debug("enrichCopilotTokenResponse: quota fetch HTTP request failed")
		return response
	}

	defer func() {
		if errClose := quotaResp.Body.Close(); errClose != nil {
			log.Errorf("quota response body close error: %v", errClose)
		}
	}()

	if quotaResp.StatusCode != http.StatusOK {
		return response
	}

	quotaBody, errReadAll := io.ReadAll(quotaResp.Body)
	if errReadAll != nil {
		log.WithError(errReadAll).Debug("enrichCopilotTokenResponse: failed to read response")
		return response
	}

	var quotaData CopilotUsageResponse
	if err := json.Unmarshal(quotaBody, &quotaData); err != nil {
		log.WithError(err).Debug("enrichCopilotTokenResponse: failed to parse response")
		return response
	}

	var quotaRaw map[string]any
	if err := json.Unmarshal(quotaBody, &quotaRaw); err != nil {
		return response
	}

	if _, hasQuotaSnapshots := quotaRaw["quota_snapshots"]; hasQuotaSnapshots {
		tokenResp["quota_snapshots"] = quotaData.QuotaSnapshots
		if resetDate, ok := quotaRaw["quota_reset_date_utc"]; ok {
			tokenResp["quota_reset_date"] = resetDate
		} else if quotaData.QuotaResetDate != "" {
			tokenResp["quota_reset_date"] = quotaData.QuotaResetDate
		}
	} else {
		monthly, hasMonthly := quotaRaw["monthly_quotas"].(map[string]any)
		limited, hasLimited := quotaRaw["limited_user_quotas"].(map[string]any)
		snapshots := QuotaSnapshots{PremiumInteractions: QuotaDetail{QuotaID: "premium_interactions"}}
		if hasMonthly && hasLimited {
			snapshots.Chat = limitedCopilotQuota("chat", monthly, limited)
			snapshots.Completions = limitedCopilotQuota("completions", monthly, limited)
		}
		tokenResp["quota_snapshots"] = snapshots
		if resetDate, ok := quotaRaw["limited_user_reset_date"]; ok {
			tokenResp["quota_reset_date"] = resetDate
		}
	}
	tokenResp["access_type_sku"] = quotaData.AccessTypeSKU
	tokenResp["copilot_plan"] = quotaData.CopilotPlan

	enrichedBody, errMarshal := json.Marshal(tokenResp)
	if errMarshal != nil {
		log.WithError(errMarshal).Debug("failed to marshal enriched response")
		return response
	}

	response.Body = string(enrichedBody)

	return response
}

func limitedCopilotQuota(id string, monthly, limited map[string]any) QuotaDetail {
	total, ok := monthly[id].(float64)
	if !ok {
		return QuotaDetail{}
	}
	remaining, ok := limited[id].(float64)
	if !ok {
		remaining = total
	}
	detail := QuotaDetail{
		QuotaID:        id,
		Entitlement:    total,
		Remaining:      remaining,
		QuotaRemaining: remaining,
	}
	if total > 0 {
		detail.PercentRemaining = remaining / total * 100
	}
	return detail
}
