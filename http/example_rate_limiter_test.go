package http_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/prometheus/client_golang/prometheus"

	dhttp "github.com/dioad/net/http"
)

// A service that explains each refusal in a problem body writes the rate
// limiter's rejection itself. The limiter has set Retry-After already.
func ExampleWithRejectionHandler() {
	limiter := dhttp.NewRateLimiter(
		dhttp.WithStaticRateLimit(1, 1),
		dhttp.WithPrincipalFunc(dhttp.StaticPrincipalFunc("alice")),
		dhttp.WithRateLimiterRegistry(prometheus.NewRegistry()),
		dhttp.WithRejectionHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"title":"Too many requests","reason":"rate_limited"}`)
		})),
	)
	defer limiter.Stop()
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for range 2 {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
		if rr.Code != http.StatusTooManyRequests {
			fmt.Println(rr.Code)
			continue
		}
		fmt.Println(rr.Code, "Retry-After:", rr.Header().Get("Retry-After"), rr.Body.String())
	}
	// Output:
	// 200
	// 429 Retry-After: 1 {"title":"Too many requests","reason":"rate_limited"}
}
