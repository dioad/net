package metrics

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	net2 "github.com/dioad/net"
)

// ReadWriteCounter is an interface that exposes the number of bytes read and written.
type ReadWriteCounter interface {
	BytesRead()
	BytesWritten()
}

// ReadCounter is an interface that exposes the number of bytes read.
type ReadCounter interface {
	BytesRead() int
}

// WrittenCounter is an interface that exposes the number of bytes written.
type WrittenCounter interface {
	BytesWritten() int
}

// ConnMetrics is an interface that exposes metrics for a connection.
type ConnMetrics interface {
	BytesRead() uint64
	BytesWritten() uint64
	ResetMetrics()
	Duration() time.Duration
	StartTime() time.Time
	EndTime() time.Time
}

type connMetrics struct {
	bytesRead    atomic.Uint64
	bytesWritten atomic.Uint64

	startTime time.Time
	endTime   time.Time

	timeMutex sync.Mutex
}

// BytesRead returns the number of bytes read.
func (m *connMetrics) BytesRead() uint64 {
	return m.bytesRead.Load()
}

// BytesWritten returns the number of bytes written.
func (m *connMetrics) BytesWritten() uint64 {
	return m.bytesWritten.Load()
}

// IncBytesRead increments the number of bytes read.
func (m *connMetrics) IncBytesRead(n int) {
	m.bytesRead.Add(uint64(n)) // #nosec G115 -- n is a Read() byte count, always >= 0 per io.Reader contract
	m.updateTime()
}

// updateTime updates the start and end time of the connection.
func (m *connMetrics) updateTime() {
	m.timeMutex.Lock()
	defer m.timeMutex.Unlock()
	now := time.Now()
	if m.startTime.IsZero() {
		m.startTime = now
	}
	m.endTime = now
}

// IncBytesWritten increments the number of bytes written.
func (m *connMetrics) IncBytesWritten(n int) {
	m.bytesWritten.Add(uint64(n)) // #nosec G115 -- n is a Write() byte count, always >= 0 per io.Writer contract
	m.updateTime()
}

// StartTime returns the time when the connection was opened.
func (m *connMetrics) StartTime() time.Time {
	m.timeMutex.Lock()
	defer m.timeMutex.Unlock()

	return m.startTime
}

// EndTime returns the time when the connection was closed.
func (m *connMetrics) EndTime() time.Time {
	m.timeMutex.Lock()
	defer m.timeMutex.Unlock()

	return m.endTime
}

// Duration returns the duration of the connection: the time between the
// first and last byte transferred. It is 0 before any bytes have been
// transferred, rather than a negative duration computed against a zero
// endTime.
func (m *connMetrics) Duration() time.Duration {
	m.timeMutex.Lock()
	defer m.timeMutex.Unlock()

	if m.endTime.IsZero() {
		return 0
	}

	return m.endTime.Sub(m.startTime)
}

// Conn is a net.Conn that records metrics.
type Conn struct {
	conn    net2.DoneConn
	metrics *connMetrics
}

// NetConn returns the underlying net.Conn.
func (s *Conn) NetConn() net.Conn {
	return s.conn
}

// StartTime returns the time when the connection was opened.
func (s *Conn) StartTime() time.Time {
	return s.metrics.StartTime()
}

// EndTime returns the time when the connection was closed.
func (s *Conn) EndTime() time.Time {
	return s.metrics.EndTime()
}

// Duration returns the duration of the connection.
func (s *Conn) Duration() time.Duration {
	return s.metrics.Duration()
}

// BytesRead returns the number of bytes read.
func (s *Conn) BytesRead() uint64 {
	return s.metrics.BytesRead()
}

// BytesWritten returns the number of bytes written.
func (s *Conn) BytesWritten() uint64 {
	return s.metrics.BytesWritten()
}

// ResetMetrics resets the metrics.
func (s *Conn) ResetMetrics() {
	s.metrics = &connMetrics{}
}

// Read reads data from the connection.
func (s *Conn) Read(b []byte) (int, error) {
	n, err := s.conn.Read(b)
	s.metrics.IncBytesRead(n)

	return n, err
}

// Write writes data to the connection.
func (s *Conn) Write(b []byte) (int, error) {
	n, err := s.conn.Write(b)
	s.metrics.IncBytesWritten(n)

	return n, err
}

// Done returns a channel that is closed when the underlying connection is closed.
func (s *Conn) Done() <-chan struct{} {
	return s.conn.Done()
}

// Close closes the connection.
func (s *Conn) Close() error {
	return s.conn.Close()
}

// CloseWrite delegates to the wrapped connection's own CloseWrite when
// available (true half-close), falling back to a full Close() otherwise.
// See net2.doneConn.CloseWrite (dioad/net/conn_done.go) for the full
// rationale.
func (s *Conn) CloseWrite() error {
	if wc, ok := s.conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}

	return s.Close()
}

// LocalAddr returns the local network address.
func (s *Conn) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (s *Conn) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines associated with the.
func (s *Conn) SetDeadline(t time.Time) error {
	return s.conn.SetDeadline(t)
}

// SetReadDeadline sets the deadline for future Read calls.
func (s *Conn) SetReadDeadline(t time.Time) error {
	return s.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for future Write calls.
func (s *Conn) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

// SetKeepAlive sets whether the operating system should send keepalive.
func (s *Conn) SetKeepAlive(keepalive bool) error {
	if c, ok := s.conn.(net2.RawConn).NetConn().(*net.TCPConn); ok {
		return c.SetKeepAlive(keepalive)
	}

	return nil
}

// SetKeepAlivePeriod sets period between keep alives.
func (s *Conn) SetKeepAlivePeriod(d time.Duration) error {
	if c, ok := s.conn.(net2.RawConn).NetConn().(*net.TCPConn); ok {
		return c.SetKeepAlivePeriod(d)
	}

	return nil
}

// NewConn returns a new net.Conn that wraps the given net.Conn and starts
// recording metrics from the current time.
func NewConn(c net.Conn) net.Conn {
	return NewConnWithStartTime(c, time.Now())
}

// NewConnWithStartTime returns a new net.Conn that wraps the given net.Conn and
// starts recording metrics from the given startTime.
func NewConnWithStartTime(c net.Conn, startTime time.Time) net.Conn {
	return newConnWithStartTime(c, startTime)
}

func newConnWithStartTime(c net.Conn, startTime time.Time) *Conn {
	conn := &Conn{
		conn: net2.NewDoneConn(c),
		metrics: &connMetrics{
			startTime: startTime,
		},
	}

	// Keep-alive tuning is best-effort: SetKeepAlive/SetKeepAlivePeriod are
	// no-ops (nil error) for non-TCP connections, and a failure on a TCP
	// connection does not prevent the connection from being usable.
	_ = conn.SetKeepAlive(true)
	_ = conn.SetKeepAlivePeriod(60 * time.Minute)

	return conn
}

// NewConnWithCloser returns a new net.Conn that wraps the given net.Conn and.
func NewConnWithCloser(c net.Conn, closer func(net.Conn)) net2.DoneConn {
	conn := NewConn(c)

	return net2.NewConnWithCloser(conn, closer)
}

// NewConnWithLogger returns a new net.Conn that wraps the given net.Conn and
// logs connection stats, at info level, once when the connection is closed.
func NewConnWithLogger(c net.Conn, logger zerolog.Logger) net2.DoneConn {
	// The closer is handed the net2 wrapper, not the *Conn, so keep the *Conn
	// here rather than recovering it from the callback argument.
	metricsConn := newConnWithStartTime(c, time.Now())

	// The callback runs before the wrapper closes the connection, so it must
	// not close it too: the second close would make Close report net.ErrClosed.
	return net2.NewConnWithCloser(metricsConn, func(c net.Conn) {
		logger.Info().
			Str("local_addr", c.LocalAddr().String()).
			Str("remote_addr", c.RemoteAddr().String()).
			Uint64("bytes_read", metricsConn.BytesRead()).
			Uint64("bytes_written", metricsConn.BytesWritten()).
			Time("start_time", metricsConn.StartTime()).
			Time("end_time", metricsConn.EndTime()).
			Dur("duration", metricsConn.Duration()).
			Msg("connectionStats")
		logger.Trace().
			Msg("connectionClosed")
	})
}

// FindMetricsConn unwraps c's chain of RawConn wrappers to find the
// innermost *Conn, or nil if none is present.
func FindMetricsConn(c net2.RawConn) *Conn {
	metricsConn, ok := c.NetConn().(*Conn)
	if ok {
		return metricsConn
	}

	rawConn, ok := c.NetConn().(net2.RawConn)
	if !ok {
		return nil
	}

	return FindMetricsConn(rawConn)
}
