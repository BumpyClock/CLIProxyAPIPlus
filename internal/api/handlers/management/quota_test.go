package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func registerQuotaAuths(t *testing.T, auths ...*coreauth.Auth) *Handler {
	t.Helper()
	manager := coreauth.NewManager(nil, nil, nil)
	for _, auth := range auths {
		auth.EnsureIndex()
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatal(err)
		}
	}
	return NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
}

// fakeGitHubAPI serves /copilot_internal/user and records Authorization headers.
func fakeGitHubAPI(t *testing.T) *[]string {
	t.Helper()
	var seen []string
	useGitHubAPIFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.URL.Path != "/copilot_internal/user" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"copilot_plan":"individual","quota_snapshots":{"chat":{"remaining":7}}}`))
	}))
	return &seen
}

func useGitHubAPIFixture(t *testing.T, handler http.Handler) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	prev := copilotGitHubAPIBaseURL
	copilotGitHubAPIBaseURL = server.URL
	t.Cleanup(func() { copilotGitHubAPIBaseURL = prev })
}

func TestCopilotQuotaRoutesGitHubTokenPerCredentialKind(t *testing.T) {
	native := &coreauth.Auth{ID: "native", Provider: "copilot", Metadata: map[string]any{"access_token": "copilot-session", "refresh_token": "gho_native"}}
	legacy := &coreauth.Auth{ID: "legacy", Provider: "github-copilot", Metadata: map[string]any{"access_token": "gho_legacy"}}
	legacyAlias := &coreauth.Auth{ID: "legacy-alias", Provider: "github", Metadata: map[string]any{"access_token": "gho_alias"}}
	nativeNoGitHub := &coreauth.Auth{ID: "native-empty", Provider: "copilot", Metadata: map[string]any{"access_token": "copilot-session"}}
	h := registerQuotaAuths(t, native, legacy, legacyAlias, nativeNoGitHub)
	router := gin.New()
	router.GET("/v8", h.GetCopilotQuotaV8)
	router.GET("/v0", h.GetCopilotQuota)
	for _, tc := range []struct {
		path, wantAuth string
		want           int
	}{
		{"/v8?auth_index=" + native.Index, "Bearer gho_native", http.StatusOK},
		{"/v0?auth_index=" + native.Index, "Bearer gho_native", http.StatusOK},
		{"/v8?auth_index=" + legacy.Index, "Bearer gho_legacy", http.StatusOK},
		{"/v0?auth_index=" + legacy.Index, "Bearer gho_legacy", http.StatusOK},
		{"/v8?auth_index=" + legacyAlias.Index, "Bearer gho_alias", http.StatusOK},
		{"/v8?auth_index=" + nativeNoGitHub.Index, "", http.StatusBadRequest},
		{"/v8?auth_index=unknown", "", http.StatusNotFound},
		{"/v8", "", http.StatusBadRequest},
	} {
		seen := fakeGitHubAPI(t)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if res.Code != tc.want {
			t.Fatalf("%s: HTTP %d, want %d: %s", tc.path, res.Code, tc.want, res.Body.String())
		}
		if strings.Contains(res.Body.String(), "gho_") || strings.Contains(res.Body.String(), "copilot-session") {
			t.Fatalf("%s: token leaked in body %s", tc.path, res.Body.String())
		}
		if tc.wantAuth == "" {
			if len(*seen) != 0 {
				t.Fatalf("%s: unexpected upstream calls %v", tc.path, *seen)
			}
			continue
		}
		if len(*seen) != 1 || (*seen)[0] != "/copilot_internal/user "+tc.wantAuth {
			t.Fatalf("%s: upstream calls %v, want %q", tc.path, *seen, tc.wantAuth)
		}
		if !strings.Contains(res.Body.String(), `"copilot_plan":"individual"`) {
			t.Fatalf("%s: body %s", tc.path, res.Body.String())
		}
	}
}

func TestCopilotTokenEnrichmentOnlyTrustsGitHubAPI(t *testing.T) {
	legacy := &coreauth.Auth{ID: "legacy", Provider: "github-copilot", Metadata: map[string]any{"access_token": "gho_legacy"}}
	native := &coreauth.Auth{ID: "native", Provider: "copilot", Metadata: map[string]any{"access_token": "copilot-session", "refresh_token": "gho_native"}}
	h := registerQuotaAuths(t, legacy, native)
	seen := fakeGitHubAPI(t)
	untrusted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("untrusted host received %s %q", r.URL.Path, r.Header.Get("Authorization"))
	}))
	defer untrusted.Close()
	tokenBody := apiCallResponse{StatusCode: http.StatusOK, Body: `{"token":"tid","expires_at":1}`}

	out := h.enrichCopilotTokenResponse(context.Background(), tokenBody, legacy, untrusted.URL+"/copilot_internal/v2/token")
	if out.Body != tokenBody.Body || len(*seen) != 0 {
		t.Fatalf("untrusted URL enriched: body %s calls %v", out.Body, *seen)
	}
	trustedURL := copilotGitHubAPIBaseURL + "/copilot_internal/v2/token"
	other := &coreauth.Auth{ID: "other", Provider: "gemini", Metadata: map[string]any{"access_token": "fixture-token"}}
	if out = h.enrichCopilotTokenResponse(context.Background(), tokenBody, other, trustedURL); out.Body != tokenBody.Body || len(*seen) != 0 {
		t.Fatal("non-Copilot credential triggered quota enrichment")
	}
	nullBody := apiCallResponse{StatusCode: http.StatusOK, Body: "null"}
	if out = h.enrichCopilotTokenResponse(context.Background(), nullBody, native, trustedURL); out.Body != nullBody.Body || len(*seen) != 0 {
		t.Fatal("null token response triggered quota enrichment")
	}
	for _, tc := range []struct {
		auth *coreauth.Auth
		want string
	}{{legacy, "Bearer gho_legacy"}, {native, "Bearer gho_native"}} {
		*seen = nil
		out = h.enrichCopilotTokenResponse(context.Background(), tokenBody, tc.auth, trustedURL)
		if len(*seen) != 1 || (*seen)[0] != "/copilot_internal/user "+tc.want {
			t.Fatalf("%s: calls %v, want %q", tc.auth.ID, *seen, tc.want)
		}
		if !strings.Contains(out.Body, `"copilot_plan":"individual"`) {
			t.Fatalf("%s: not enriched: %s", tc.auth.ID, out.Body)
		}
	}
}

func TestCopilotTokenEnrichmentProjectsLimitedQuotas(t *testing.T) {
	auth := &coreauth.Auth{ID: "legacy", Provider: "github-copilot", Metadata: map[string]any{"access_token": "fixture-token"}}
	h := registerQuotaAuths(t, auth)
	useGitHubAPIFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"copilot_plan":"free",
			"limited_user_reset_date":"2027-01-01",
			"monthly_quotas":{"chat":80,"completions":40},
			"limited_user_quotas":{"chat":20}
		}`))
	}))

	token := apiCallResponse{StatusCode: http.StatusOK, Body: `{"token":"fixture-session"}`}
	out := h.enrichCopilotTokenResponse(context.Background(), token, auth, copilotGitHubAPIBaseURL+"/copilot_internal/v2/token")
	var got struct {
		Token string `json:"token"`
		CopilotUsageResponse
	}
	if err := json.Unmarshal([]byte(out.Body), &got); err != nil {
		t.Fatal(err)
	}
	wantQuotas := QuotaSnapshots{
		Chat:                QuotaDetail{QuotaID: "chat", Entitlement: 80, Remaining: 20, QuotaRemaining: 20, PercentRemaining: 25},
		Completions:         QuotaDetail{QuotaID: "completions", Entitlement: 40, Remaining: 40, QuotaRemaining: 40, PercentRemaining: 100},
		PremiumInteractions: QuotaDetail{QuotaID: "premium_interactions"},
	}
	if got.QuotaSnapshots != wantQuotas {
		t.Fatalf("quota snapshots = %+v, want %+v", got.QuotaSnapshots, wantQuotas)
	}
	if got.Token != "fixture-session" || got.CopilotPlan != "free" || got.QuotaResetDate != "2027-01-01" {
		t.Fatalf("unexpected enrichment: %s", out.Body)
	}
}

func TestResetQuota_UsesAuthIndex(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	manager := coreauth.NewManager(nil, nil, nil)
	next := time.Now().Add(time.Hour)
	auth := &coreauth.Auth{
		ID:             "reset-auth-id",
		FileName:       "reset-auth-file.json",
		Provider:       "claude",
		Status:         coreauth.StatusError,
		StatusMessage:  "quota exhausted",
		Unavailable:    true,
		NextRetryAfter: next,
		Quota:          coreauth.QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: next, BackoffLevel: 2},
		ModelStates: map[string]*coreauth.ModelState{
			"claude-reset-model": {
				Status:         coreauth.StatusError,
				StatusMessage:  "quota exhausted",
				Unavailable:    true,
				NextRetryAfter: next,
				Quota:          coreauth.QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: next, BackoffLevel: 2},
			},
		},
	}
	authIndex := auth.EnsureIndex()
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("failed to register auth record: %v", errRegister)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v0/management/reset-quota", strings.NewReader(`{"auth_index":"`+authIndex+`"}`))
	req.Header.Set("Content-Type", "application/json")
	ctx.Request = req
	h.ResetQuota(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("failed to decode response: %v", errUnmarshal)
	}
	if payload["auth_index"] != authIndex {
		t.Fatalf("auth_index = %#v, want %q", payload["auth_index"], authIndex)
	}

	updated, ok := manager.GetByID("reset-auth-id")
	if !ok || updated == nil {
		t.Fatalf("expected auth record to exist after reset")
	}
	if updated.Status != coreauth.StatusActive || updated.StatusMessage != "" || updated.Unavailable || !updated.NextRetryAfter.IsZero() {
		t.Fatalf("updated auth state = status %q message %q unavailable %v next %v", updated.Status, updated.StatusMessage, updated.Unavailable, updated.NextRetryAfter)
	}
	if updated.Quota.Exceeded || updated.Quota.Reason != "" || !updated.Quota.NextRecoverAt.IsZero() || updated.Quota.BackoffLevel != 0 {
		t.Fatalf("updated auth quota = %+v, want cleared", updated.Quota)
	}
	state := updated.ModelStates["claude-reset-model"]
	if state == nil {
		t.Fatalf("expected model state to remain")
	}
	if state.Status != coreauth.StatusActive || state.StatusMessage != "" || state.Unavailable || !state.NextRetryAfter.IsZero() {
		t.Fatalf("updated model state = status %q message %q unavailable %v next %v", state.Status, state.StatusMessage, state.Unavailable, state.NextRetryAfter)
	}
	if state.Quota.Exceeded || state.Quota.Reason != "" || !state.Quota.NextRecoverAt.IsZero() || state.Quota.BackoffLevel != 0 {
		t.Fatalf("updated model quota = %+v, want cleared", state.Quota)
	}
}

func TestResetQuota_DoesNotAcceptAuthIDOrFileName(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")

	manager := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{
		ID:       "reset-auth-id-only",
		FileName: "reset-auth-file-only.json",
		Provider: "claude",
		Status:   coreauth.StatusError,
	}
	authIndex := auth.EnsureIndex()
	if authIndex == auth.ID || authIndex == auth.FileName {
		t.Fatalf("test auth_index unexpectedly matches id or file name: %q", authIndex)
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("failed to register auth record: %v", errRegister)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)

	tests := []struct {
		name     string
		body     string
		wantCode int
	}{
		{name: "auth_id field ignored", body: `{"auth_id":"reset-auth-id-only"}`, wantCode: http.StatusBadRequest},
		{name: "id field ignored", body: `{"id":"reset-auth-id-only"}`, wantCode: http.StatusBadRequest},
		{name: "file name is not an index", body: `{"auth_index":"reset-auth-file-only.json"}`, wantCode: http.StatusNotFound},
		{name: "auth id is not an index", body: `{"auth_index":"reset-auth-id-only"}`, wantCode: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			req := httptest.NewRequest(http.MethodPost, "/v0/management/reset-quota", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			ctx.Request = req
			h.ResetQuota(ctx)

			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d with body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
		})
	}
}
