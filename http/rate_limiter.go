package http

import (
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"

	"github.com/dioad/net/ratelimit"
)

var (
	// DefaultRequestsPerSecond is the default per-principal request rate
	// used when NewRateLimiter is not given WithStaticRateLimit.
	DefaultRequestsPerSecond = float64(10)
	// DefaultBurst specifies the default maximum burst size for rate limiting.
	DefaultBurst = 20
)

// PrincipalFunc defines a function type that extracts a principal identifier from an HTTP request for rate limiting purposes.
type PrincipalFunc func(*http.Request) (string, error)

// RateLimiter provides per-principal rate limiting for HTTP requests.
type RateLimiter struct {
	limiter           *ratelimit.RateLimiter
	getPrincipal      PrincipalFunc
	source            ratelimit.RateLimitSource
	requestsPerSecond float64
	burst             int
	logger            zerolog.Logger
	counter           *prometheus.CounterVec
	registry          prometheus.Registerer
	reject            http.Handler
}

// WithPrincipalFunc allows configuring the function used to extract the principal from incoming HTTP requests.
func WithPrincipalFunc(getPrincipal PrincipalFunc) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		rl.getPrincipal = getPrincipal
	}
}

// WithRateLimitSource allows configuring a dynamic rate limit source that can provide rate limits based on the principal or other factors.
// Note: WithRateLimitSource and WithStaticRateLimit are mutually exclusive. If both are configured, the source takes precedence.
func WithRateLimitSource(source ratelimit.RateLimitSource) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		rl.source = source
	}
}

// WithStaticRateLimit allows configuring static rate limits with a specified number of requests per second and burst size.
// Note: WithStaticRateLimit and WithRateLimitSource are mutually exclusive. If both are configured, static limits are ignored.
func WithStaticRateLimit(requestsPerSecond float64, burst int) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		rl.requestsPerSecond = requestsPerSecond
		rl.burst = burst
	}
}

// WithRateLimitLogger allows configuring a logger for the rate limiter to log rate limit events and decisions.
func WithRateLimitLogger(logger zerolog.Logger) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		rl.logger = logger
	}
}

// WithRateLimiterRegistry sets the Prometheus registry used to register the rate-limit
// counter. When not set, prometheus.DefaultRegisterer is used.
func WithRateLimiterRegistry(reg prometheus.Registerer) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		rl.registry = reg
	}
}

// WithRejectionHandler sets the handler that writes the response to a
// request over its principal's limit, in place of the default plain-text
// "rate limit exceeded" 429. The limiter has already set the Retry-After
// header, which the handler can read from the ResponseWriter's headers, and
// has counted and logged the rejection; the handler writes the status and
// body, such as an RFC 9457 problem that names why the request was refused.
// A nil handler keeps the default.
func WithRejectionHandler(h http.Handler) func(*RateLimiter) {
	return func(rl *RateLimiter) {
		if h != nil {
			rl.reject = h
		}
	}
}

// rejectInPlainText is the default rejection: a plain-text 429.
func rejectInPlainText(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
}

// RateLimiterOption is a functional option for configuring an HTTP RateLimiter.
type RateLimiterOption func(*RateLimiter)

// ClientIPPrincipalFunc is a default PrincipalFunc that extracts the client's IP address from the request for rate limiting purposes.
//
// GetClientIP trusts the X-Forwarded-For, Forwarded, and X-Real-IP headers
// unconditionally (see its doc comment). Used as the default principal
// here, that means a client not behind a trusted, header-stripping proxy
// can set any of those headers to a different value on every request and
// get a fresh rate-limit bucket each time, defeating the limiter entirely.
// Deploy this default only behind a proxy that strips or overwrites these
// headers before they reach this process; otherwise supply a PrincipalFunc
// that does not derive from client-supplied headers.
func ClientIPPrincipalFunc(r *http.Request) (string, error) {
	return GetClientIP(r), nil
}

// StaticPrincipalFunc returns a PrincipalFunc that always returns the given principal.
func StaticPrincipalFunc(principal string) PrincipalFunc {
	return func(_ *http.Request) (string, error) {
		return principal, nil
	}
}

// NewRateLimiter creates a new rate limiter with static limits.
// requestsPerSecond: allowed requests per second per principal
// burst: maximum burst size
//
// A PrincipalFunc must be configured via WithPrincipalFunc; there is no
// default, because the previous default (ClientIPPrincipalFunc) trusts
// client-supplied headers unconditionally and is unsafe unless the
// deployment is known to sit behind a trusted, header-stripping proxy --
// see GetClientIP's doc comment and ClientIPResolver for safe alternatives.
// NewRateLimiter panics if no PrincipalFunc ends up configured.
func NewRateLimiter(opts ...RateLimiterOption) *RateLimiter {
	r := &RateLimiter{
		requestsPerSecond: DefaultRequestsPerSecond,
		burst:             DefaultBurst,
		logger:            zerolog.Nop(),
		reject:            http.HandlerFunc(rejectInPlainText),
	}

	for _, opt := range opts {
		opt(r)
	}

	if r.getPrincipal == nil {
		panic("http: NewRateLimiter requires a PrincipalFunc; pass WithPrincipalFunc explicitly " +
			"(e.g. WithPrincipalFunc(ClientIPPrincipalFunc) to opt into the documented-unsafe header-trusting default, " +
			"or a ClientIPResolver's PrincipalFunc for a safe, deployment-specific trust mode)")
	}

	rlOpts := []ratelimit.Option{
		ratelimit.WithRateLimiterLogger(r.logger),
		ratelimit.WithRateLimiterStaticLimits(r.requestsPerSecond, r.burst),
	}
	if r.source != nil {
		rlOpts = append(rlOpts, ratelimit.WithRateLimiterSource(r.source))
	}
	r.limiter = ratelimit.NewRateLimiterWithOptions(rlOpts...)

	reg := r.registry
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	r.counter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "dioad_net_http_rate_limit_requests_total",
			Help: "Count of requests evaluated by rate limiter.",
		},
		[]string{"result"},
	)
	if err := reg.Register(r.counter); err != nil {
		r.resolveCounterRegistrationConflict(err)
	}

	return r
}

// resolveCounterRegistrationConflict handles a failed Register call for
// rl.counter: if it failed because an equivalent counter is already
// registered, reuse that instance; otherwise log and leave rl.counter
// unregistered, so requests still get rate-limited even though this
// process's metrics for it won't be exported.
func (rl *RateLimiter) resolveCounterRegistrationConflict(err error) {
	are, ok := errors.AsType[prometheus.AlreadyRegisteredError](err)
	if !ok {
		rl.logger.Error().Err(err).Msg("rate-limit counter registration failed; metrics will not be exported")

		return
	}

	existing, ok := are.ExistingCollector.(*prometheus.CounterVec)
	if !ok {
		rl.logger.Error().Err(err).Msg("rate-limit counter registration conflict: existing collector has unexpected type")

		return
	}

	rl.counter = existing
}

// Stop shuts down the background cleanup goroutine started by the rate limiter.
// It should be called when the RateLimiter is no longer needed to avoid a goroutine leak.
// Stop is safe to call multiple times.
func (rl *RateLimiter) Stop() {
	rl.limiter.Stop()
}

// setRetryAfterHeader calculates and sets the Retry-After header based on the rate limiter state.
func (rl *RateLimiter) setRetryAfterHeader(w http.ResponseWriter, principal string) {
	retryAfter := rl.limiter.RetryAfter(principal)
	retryAfterSeconds := max(
		int(math.Ceil(retryAfter.Seconds())), 1)
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
}

// Middleware returns an HTTP middleware for rate limiting.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := rl.getPrincipal(r)
		if err != nil {
			http.Error(w, "unable to determine principal for rate limiting", http.StatusBadRequest)

			return
		}
		if !rl.limiter.Allow(p) {
			zerolog.Ctx(r.Context()).Warn().
				Str("principal", p).
				Float64("rps", rl.requestsPerSecond).
				Int("burst", rl.burst).
				Msg("rate limit exceeded for principal")
			rl.counter.WithLabelValues("blocked").Inc()
			rl.setRetryAfterHeader(w, p)
			rl.reject.ServeHTTP(w, r)

			return
		}
		rl.counter.WithLabelValues("allowed").Inc()
		next.ServeHTTP(w, r)
	})
}
