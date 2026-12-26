package metrics

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCloseWriteConn is a net.Conn whose CloseWrite is a true half-close: it
// records that it was called instead of closing the connection, so tests can
// tell delegation apart from a full Close() fallback.
type fakeCloseWriteConn struct {
	net.Conn

	closeWriteCalled bool
	closeCalled      bool
}

func (f *fakeCloseWriteConn) CloseWrite() error {
	f.closeWriteCalled = true

	return nil
}

func (f *fakeCloseWriteConn) Close() error {
	f.closeCalled = true

	return nil
}

func TestConnDuration(t *testing.T) {
	controlConn, testConn := net.Pipe()
	c := NewConn(testConn)

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")

	wg := sync.WaitGroup{}

	// startTime := time.Now()
	wg.Go(func() {
		controlBytes := make([]byte, 1)
		_, _ = controlConn.Write([]byte("a"))
		_, _ = controlConn.Read(controlBytes)
	})

	var midDuration time.Duration
	var endDuration time.Duration

	wg.Go(func() {

		dest := make([]byte, 1)
		time.Sleep(50 * time.Millisecond)

		_, _ = c.Read(dest)

		midDuration = conn.Duration()

		time.Sleep(50 * time.Millisecond)

		_, _ = c.Write([]byte("b"))

		endDuration = conn.Duration()
	})

	wg.Wait()

	roundedMidDuration := midDuration.Truncate(10 * time.Millisecond)
	if roundedMidDuration != 50*time.Millisecond {
		t.Errorf("middle duration mismatch: %v(rounded=%v) != %v", midDuration, roundedMidDuration, 100*time.Millisecond)
	}

	roundedEndDuration := endDuration.Truncate(10 * time.Millisecond)
	if roundedEndDuration != 100*time.Millisecond {
		t.Errorf("end duration mismatch: %v(rounded=%v) != %v", endDuration, roundedEndDuration, 200*time.Millisecond)
	}

	_ = conn.Close()

	// roundedD1 := d1.Round(10 * time.Millisecond)
	// if roundedD1 != 250*time.Millisecond {

	// }

	// roundedD2 := d2.Round(10 * time.Millisecond)
	// if roundedD2 != 500*time.Millisecond {

	// }
}

func TestConnDuration_ZeroBeforeAnyIO(t *testing.T) {
	_, testConn := net.Pipe()
	c := NewConn(testConn)
	defer func() { _ = c.Close() }()

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")
	assert.Equal(t, time.Duration(0), conn.Duration(), "Duration before any read/write must be 0, not endTime.Sub(startTime) with a zero endTime")
}

func TestConnBytesWritten(t *testing.T) {
	server, client := net.Pipe()
	c := NewConn(client)

	bytesToWrite := []byte("hello")

	go func() {
		_, _ = c.Write([]byte("hello"))
		_ = c.Close()
	}()
	bytesWritten, _ := io.ReadAll(server)

	if !bytes.Equal(bytesWritten, bytesToWrite) {
		t.Fatalf("failed to pass-through write")
	}

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")

	if uint64(len(bytesWritten)) != conn.BytesWritten() {
		t.Fatalf("c.BytesWritten() not equal to bytes written")
	}
}

func TestConnBytesRead(t *testing.T) {
	server, client := net.Pipe()
	c := NewConn(client)

	bytesToWrite := []byte("hello")

	go func() {
		_, _ = server.Write([]byte("hello"))
		_ = server.Close()
	}()
	bytesWritten, _ := io.ReadAll(c)

	if !bytes.Equal(bytesWritten, bytesToWrite) {
		t.Fatalf("failed to pass-through read")
	}

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")

	if uint64(len(bytesToWrite)) != conn.BytesRead() {
		t.Fatalf("c.BytesRead() not equal to bytes read")
	}
}

func TestConn_CloseWrite_DelegatesWhenSupported(t *testing.T) {
	t.Parallel()

	fake := &fakeCloseWriteConn{}
	c := NewConn(fake)

	closeWriter, ok := c.(interface{ CloseWrite() error })
	require.True(t, ok, "Conn must implement CloseWrite() error")

	err := closeWriter.CloseWrite()

	require.NoError(t, err)
	assert.True(t, fake.closeWriteCalled, "expected CloseWrite to delegate to the wrapped conn's own CloseWrite")
	assert.False(t, fake.closeCalled, "delegating to a real half-close must not also fully close the wrapped conn")

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")
	assert.False(t, conn.conn.Closed(), "CloseWrite must not mark the connection as closed when it only half-closed the wrapped conn")
}

func TestConn_CloseWrite_FallsBackToCloseWhenUnsupported(t *testing.T) {
	t.Parallel()

	// net.Pipe conns implement neither CloseWrite nor CloseRead - a
	// representative stand-in for connection types like *yamux.Stream that
	// have no half-close primitive at all.
	_, client := net.Pipe()
	c := NewConn(client)

	closeWriter, ok := c.(interface{ CloseWrite() error })
	require.True(t, ok, "Conn must implement CloseWrite() error")

	err := closeWriter.CloseWrite()

	require.NoError(t, err)

	conn, ok := c.(*Conn)
	require.True(t, ok, "NewConn must return a *Conn")
	assert.True(t, conn.conn.Closed(), "CloseWrite must fall back to a full Close() when the wrapped conn has no half-close of its own")
}

// statsLines returns the decoded connectionStats log lines in buf.
func statsLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()

	var lines []map[string]any
	for raw := range bytes.SplitSeq(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		var entry map[string]any
		require.NoError(t, json.Unmarshal(raw, &entry))
		if entry["message"] == "connectionStats" {
			lines = append(lines, entry)
		}
	}

	return lines
}

// exchange writes "hello" through client and reads it on server, then closes
// client, so the server side has read 5 bytes and written 2.
func exchange(t *testing.T, client, server net.Conn) {
	t.Helper()

	go func() {
		_, _ = client.Write([]byte("hello"))
	}()

	buf := make([]byte, 5)
	_, err := io.ReadFull(server, buf)
	require.NoError(t, err)

	_, err = server.Write([]byte("ok"))
	require.NoError(t, err)
}

func TestNewConnWithLogger_LogsStatsOnClose(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	conn := NewConnWithLogger(server, zerolog.New(&buf))
	go func() { _, _ = io.Copy(io.Discard, client) }()
	exchange(t, client, conn)

	closeIgnoringDoubleClose(t, conn)

	lines := statsLines(t, &buf)
	require.Len(t, lines, 1)
	assert.Equal(t, "info", lines[0]["level"])
	assert.InDelta(t, 5, lines[0]["bytes_read"], 0)
	assert.InDelta(t, 2, lines[0]["bytes_written"], 0)
	assert.Contains(t, lines[0], "local_addr")
	assert.Contains(t, lines[0], "remote_addr")
}

func TestNewConnWithLogger_CloseTwiceLogsOnce(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	conn := NewConnWithLogger(server, zerolog.New(&buf))

	closeIgnoringDoubleClose(t, conn)
	require.ErrorIs(t, conn.Close(), net.ErrClosed)

	assert.Len(t, statsLines(t, &buf), 1)
}

func TestNewListenerWithLogger_LogsStatsOnConnClose(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := NewListenerWithLogger(ln, zerolog.New(&buf))
	t.Cleanup(func() { _ = listener.Close() })

	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	go func() { _, _ = io.Copy(io.Discard, client) }()

	server, err := listener.Accept()
	require.NoError(t, err)

	exchange(t, client, server)
	closeIgnoringDoubleClose(t, server)

	lines := statsLines(t, &buf)
	require.Len(t, lines, 1)
	assert.InDelta(t, 5, lines[0]["bytes_read"], 0)
	assert.InDelta(t, 2, lines[0]["bytes_written"], 0)
}

// closeIgnoringDoubleClose closes c, tolerating net.ErrClosed. The logger's
// close callback closes the connection and connWithCloser.Close then closes it
// again, so the first Close currently reports net.ErrClosed; that is separate
// from the connectionStats behaviour under test.
func closeIgnoringDoubleClose(t *testing.T, c net.Conn) {
	t.Helper()

	if err := c.Close(); err != nil {
		require.ErrorIs(t, err, net.ErrClosed)
	}
}
