package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestQuietSuccessfulRequests pins which requests are quietened: a successful
// request to a listed path is debug; a failing one, or one to any other path,
// stays info.
func TestQuietSuccessfulRequests(t *testing.T) {
	t.Parallel()
	level := QuietSuccessfulRequests("/health/ready", "/metrics")

	for _, tc := range []struct {
		path   string
		status int
		want   zerolog.Level
	}{
		{"/health/ready", http.StatusOK, zerolog.DebugLevel},
		{"/metrics", http.StatusOK, zerolog.DebugLevel},
		{"/metrics", http.StatusNotModified, zerolog.DebugLevel},
		{"/health/ready", http.StatusServiceUnavailable, zerolog.InfoLevel},
		{"/metrics", http.StatusUnauthorized, zerolog.InfoLevel},
		{"/health/ready/", http.StatusOK, zerolog.InfoLevel},
		{"/api/things", http.StatusOK, zerolog.InfoLevel},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
		assert.Equal(t, tc.want, level(r, tc.status), "%s %d", tc.path, tc.status)
	}
}

// accessLogLevels returns the level of each "accessLog" event in logs, keyed
// by the request's URL.
func accessLogLevels(t *testing.T, logs *syncBuffer) map[string]string {
	t.Helper()
	levels := map[string]string{}
	for _, event := range logs.events(t) {
		if event["message"] == "accessLog" {
			levels[event["url"].(string)] = event["level"].(string) //nolint:forcetypeassert // zerolog writes strings
		}
	}
	return levels
}

// TestWithAccessLogLevel_SetsEachRequestsLevel pins that the server logs each
// request at the level WithAccessLogLevel gives it, whether the option comes
// before or after WithLogger and WithComponent.
func TestWithAccessLogLevel_SetsEachRequestsLevel(t *testing.T) {
	t.Parallel()
	quiet := WithAccessLogLevel(QuietSuccessfulRequests("/health/ready"))

	for name, opts := range map[string]func(zerolog.Logger) []ServerOption{
		"after WithLogger": func(l zerolog.Logger) []ServerOption {
			return []ServerOption{WithLogger(l), WithComponent("mgmt"), quiet}
		},
		"before WithLogger": func(l zerolog.Logger) []ServerOption {
			return []ServerOption{quiet, WithComponent("mgmt"), WithLogger(l)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &syncBuffer{}
			server := NewServer(Config{}, opts(zerolog.New(logs))...)
			ready := true
			server.AddHandlerFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) {
				if !ready {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			})
			server.AddHandlerFunc("GET /ping", func(http.ResponseWriter, *http.Request) {})

			for _, path := range []string{"/health/ready", "/ping"} {
				rec := httptest.NewRecorder()
				server.handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
				require.Equal(t, http.StatusOK, rec.Code, path)
			}
			levels := accessLogLevels(t, logs)
			assert.Equal(t, "debug", levels["/health/ready"], "a successful readiness check is quiet")
			assert.Equal(t, "info", levels["/ping"], "other requests are logged as before")

			ready = false
			rec := httptest.NewRecorder()
			server.handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health/ready", nil))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			assert.Equal(t, "info", accessLogLevels(t, logs)["/health/ready"], "a failing readiness check is still logged")
		})
	}
}

// TestServer_LogsEveryRequestAtInfoByDefault pins that without
// WithAccessLogLevel nothing changes.
func TestServer_LogsEveryRequestAtInfoByDefault(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	server := NewServer(Config{}, WithLogger(zerolog.New(logs)))
	server.AddHandlerFunc("GET /health/ready", func(http.ResponseWriter, *http.Request) {})

	rec := httptest.NewRecorder()
	server.handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health/ready", nil))

	assert.Equal(t, "info", accessLogLevels(t, logs)["/health/ready"])
}
