package mod_safeline_waf_detection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baidu/go-lib/web-monitor/web_monitor"
	"github.com/bfenetworks/bfe/bfe_basic"
	"github.com/bfenetworks/bfe/bfe_http"
	"github.com/bfenetworks/bfe/bfe_module"
	t1k "github.com/chaitin/t1k-go"
	"github.com/chaitin/t1k-go/detection"
	protocol "github.com/chaitin/t1k-go/t1k"
)

type adapterAddrConn struct{ net.Conn }

func (adapterAddrConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 8443}
}
func adapterRequest(body string) *bfe_basic.Request {
	uri, _ := url.Parse("/upload?q=test")
	return &bfe_basic.Request{
		HttpRequest: &bfe_http.Request{Method: "POST", URL: uri, RequestURI: uri.String(), Proto: "HTTP/2.0", ProtoMajor: 2, ProtoMinor: 0, Host: "example.test", Header: bfe_http.Header{"Content-Length": []string{strconv.Itoa(len(body))}}, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)), RemoteAddr: "[2001:db8::20]:12345"},
		Session:     &bfe_basic.Session{IsSecure: true, Proto: "h2"}, Connection: adapterAddrConn{},
	}
}
func TestWriteDetectionRequestUsesActualTLSAndAddresses(t *testing.T) {
	body := "request body"
	req := adapterRequest(body)
	wrapped, err := WriteDetectionRequest(req, bytes.NewBufferString(body), new(bytes.Buffer))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := wrapped.Extra()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Scheme:https\n", "RemoteAddr:2001:db8::20\n", "RemotePort:12345\n", "LocalAddr:2001:db8::10\n", "LocalPort:8443\n"} {
		if !bytes.Contains(extra, []byte(want)) {
			t.Fatalf("metadata missing %q: %s", want, extra)
		}
	}
	header, err := wrapped.Header()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(header, []byte("POST /upload?q=test HTTP/2.0\r\n")) {
		t.Fatalf("header=%q", header)
	}
	size, reader, err := wrapped.Body()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	actual, err := io.ReadAll(reader)
	if err != nil || string(actual) != body || size != uint32(len(body)) {
		t.Fatalf("body=%q size=%d err=%v", actual, size, err)
	}
}
func TestWriteDetectionRequestRetainsDecodedChunkedBody(t *testing.T) {
	body := "decoded chunked body"
	req := adapterRequest(body)
	req.HttpRequest.Header.Del("Content-Length")
	req.HttpRequest.ContentLength = -1
	req.HttpRequest.TransferEncoding = []string{"chunked"}
	wrapped, err := WriteDetectionRequest(req, bytes.NewBufferString(body), new(bytes.Buffer))
	if err != nil {
		t.Fatal(err)
	}
	_, reader, err := wrapped.Body()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	actual, err := io.ReadAll(reader)
	if err != nil || string(actual) != body {
		t.Fatalf("decoded body=%q err=%v", actual, err)
	}
}

func TestWriteDetectionRequestPreservesOriginalTargetAfterRewrite(t *testing.T) {
	for _, test := range []struct {
		name, method, target, wantURI, wantHost string
	}{
		{"path and query", "GET", "/public?token=secret", "/public?token=secret", "rewritten.example"},
		{"escaped path and query", "POST", "/original%2Fpath?token=a%2Bb", "/original%2Fpath?token=a%2Bb", "rewritten.example"},
		{"absolute target", "GET", "http://original.example/public?token=secret", "/public?token=secret", "original.example"},
		{"asterisk target", "OPTIONS", "*", "*", "rewritten.example"},
		{"CONNECT authority", "CONNECT", "original.example:443", "/", "original.example:443"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := adapterRequest("body")
			rewritten, _ := url.Parse("/internal?new=value")
			req.HttpRequest.Method = test.method
			req.HttpRequest.RequestURI = test.target
			req.HttpRequest.URL = rewritten
			req.HttpRequest.Host = "rewritten.example"
			wrapped, err := WriteDetectionRequest(req, bytes.NewBufferString("body"), nil)
			if err != nil {
				t.Fatal(err)
			}
			header, err := wrapped.Header()
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("%s %s HTTP/2.0\r\nHost: %s\r\n", test.method, test.wantURI, test.wantHost)
			if !bytes.HasPrefix(header, []byte(want)) {
				t.Fatalf("header=%q, want prefix %q", header, want)
			}
			if req.HttpRequest.URL != rewritten || rewritten.RequestURI() != "/internal?new=value" || req.HttpRequest.RequestURI != test.target {
				t.Fatal("detection changed the request used for business forwarding")
			}
		})
	}
}

func TestWriteDetectionRequestRejectsInvalidOriginalTarget(t *testing.T) {
	req := adapterRequest("")
	req.HttpRequest.RequestURI = "/bad%zz"
	if _, err := WriteDetectionRequest(req, new(bytes.Buffer), nil); err == nil {
		t.Fatal("invalid original target was replaced by the valid rewritten URL")
	}
}

type adapterWAFState struct {
	active    int64
	created   int64
	firstDone chan struct{}
	messages  chan adapterWAFMessage
}

type adapterWAFMessage struct {
	header string
	body   string
}

func adapterModule(t *testing.T, silentFirst bool) (*ModuleSafelineWaf, *adapterWAFState) {
	t.Helper()
	state := &adapterWAFState{firstDone: make(chan struct{}), messages: make(chan adapterWAFMessage, 16)}
	server, err := t1k.NewFromSocketFactoryWithPoolSize(func() (net.Conn, error) {
		client, peer := net.Pipe()
		index := atomic.AddInt64(&state.created, 1)
		atomic.AddInt64(&state.active, 1)
		go func() {
			defer func() {
				peer.Close()
				atomic.AddInt64(&state.active, -1)
				if index == 1 {
					close(state.firstDone)
				}
			}()
			message := adapterWAFMessage{}
			for {
				section, err := protocol.ReadFullSection(peer)
				if err != nil {
					return
				}
				if tag := section.Header().Tag.Strip(); tag == protocol.TAG_HEADER || tag == protocol.TAG_BODY {
					var data bytes.Buffer
					if err := section.WriteBody(&data); err != nil {
						return
					}
					if tag == protocol.TAG_HEADER {
						message.header = data.String()
					} else {
						message.body = data.String()
					}
				}
				if !section.Header().Tag.IsLast() {
					continue
				}
				state.messages <- message
				message = adapterWAFMessage{}
				if silentFirst && index == 1 {
					io.Copy(io.Discard, peer)
					return
				}
				if err := protocol.WriteSection(protocol.MakeSimpleSection(protocol.TAG_HEADER|protocol.MASK_FIRST|protocol.MASK_LAST, []byte(".")), peer); err != nil {
					return
				}
			}
		}()
		return client, nil
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	m := NewModuleSafelineWaf()
	m.snServer = server
	m.conf = &ConfModSafelineWaf{}
	m.conf.Basic.ReqTimeOut = 80
	m.logger = NewSafelineWafLogger()
	m.bufPool = &sync.Pool{New: func() interface{} { return new(bytes.Buffer) }}
	return m, state
}
func adapterDetectionRequest() *detection.HttpRequest {
	req := adapterRequest("body")
	wrapped, _ := WriteDetectionRequest(req, bytes.NewBufferString("body"), new(bytes.Buffer))
	return wrapped
}
func TestSafelineDetectTimeoutReleasesConnectionBeforeNextRequest(t *testing.T) {
	m, state := adapterModule(t, true)
	started := time.Now()
	if _, err := m.safelineDetect(adapterDetectionRequest()); err == nil {
		t.Fatal("silent detection succeeded")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("timeout took %v", elapsed)
	}
	select {
	case <-state.firstDone:
	case <-time.After(time.Second):
		t.Fatal("timed out detection left WAF connection active")
	}
	if active := atomic.LoadInt64(&state.active); active != 0 {
		t.Fatalf("active workers after timeout=%d", active)
	}
	m.conf.Basic.ReqTimeOut = 1000
	result, err := m.safelineDetect(adapterDetectionRequest())
	if err != nil || result == nil || !result.Passed() {
		t.Fatalf("next request result=%+v err=%v", result, err)
	}
}

type adapterTrackedBody struct {
	io.Reader
	closed int
}

func (b *adapterTrackedBody) Close() error { b.closed++; return nil }
func TestDetectionPreservesForwardedBodyAndCloseOwnership(t *testing.T) {
	m, _ := adapterModule(t, false)
	body := strings.Repeat("upload", 2048)
	original := &adapterTrackedBody{Reader: strings.NewReader(body)}
	req := adapterRequest(body)
	req.HttpRequest.Body = original
	action, response := m.detection(req)
	if action != bfe_module.BfeHandlerGoOn || response != nil {
		t.Fatalf("action=%d response=%+v", action, response)
	}
	actual, err := io.ReadAll(req.HttpRequest.Body)
	if err != nil || string(actual) != body {
		t.Fatalf("forwarded bytes=%d want=%d err=%v", len(actual), len(body), err)
	}
	if original.closed != 0 {
		t.Fatal("detection closed input body")
	}
	req.HttpRequest.Body.Close()
	if original.closed != 1 {
		t.Fatalf("original closes=%d", original.closed)
	}
}
func TestDetectionAcceptsNilBody(t *testing.T) {
	m, _ := adapterModule(t, false)
	req := adapterRequest("")
	req.HttpRequest.Body = nil
	action, response := m.detection(req)
	if action != bfe_module.BfeHandlerGoOn || response != nil {
		t.Fatalf("action=%d response=%+v", action, response)
	}
	body, err := io.ReadAll(req.HttpRequest.Body)
	if err != nil || len(body) != 0 {
		t.Fatalf("body=%q err=%v", body, err)
	}
	req.HttpRequest.Body.Close()
}

func TestDetectionBodyLimitBoundsPreReadAndPreservesForwarding(t *testing.T) {
	for _, test := range []struct {
		name    string
		limit   int64
		body    string
		want    string
		chunked bool
	}{
		{name: "unlimited", body: "prefix-suffix", want: "prefix-suffix"},
		{name: "truncated", limit: 6, body: "prefix-suffix", want: "prefix"},
		{name: "exact", limit: 6, body: "prefix", want: "prefix"},
		{name: "short", limit: 6, body: "pre", want: "pre"},
		{name: "chunked", limit: 6, body: "prefix-suffix", want: "prefix", chunked: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, state := adapterModule(t, false)
			m.conf.Basic.MaxDetectBodySize = test.limit
			source := strings.NewReader(test.body)
			original := &adapterTrackedBody{Reader: source}
			req := adapterRequest(test.body)
			req.HttpRequest.Body = original
			if test.chunked {
				req.HttpRequest.ContentLength = -1
				req.HttpRequest.TransferEncoding = []string{"chunked"}
				req.HttpRequest.Header.Del("Content-Length")
			}
			originalLength := req.HttpRequest.Header.Get("Content-Length")
			detectionLength := originalLength
			if test.chunked {
				detectionLength = strconv.Itoa(len(test.want))
			}
			action, response := m.detection(req)
			if action != bfe_module.BfeHandlerGoOn || response != nil {
				t.Fatalf("action=%d response=%+v", action, response)
			}
			if source.Len() != len(test.body)-len(test.want) {
				t.Fatalf("BFE pre-read beyond detection limit: unread=%d", source.Len())
			}
			select {
			case message := <-state.messages:
				if message.body != test.want || !strings.Contains(message.header, "Content-Length: "+detectionLength+"\r\n") {
					t.Fatalf("WAF received body=%q header=%q", message.body, message.header)
				}
			default:
				t.Fatal("body was not submitted for detection")
			}
			if original.closed != 0 || req.HttpRequest.Header.Get("Content-Length") != originalLength {
				t.Fatal("detection changed forwarding headers or closed the input")
			}
			forwarded, err := io.ReadAll(req.HttpRequest.Body)
			if err != nil || string(forwarded) != test.body {
				t.Fatalf("forwarded=%q err=%v", forwarded, err)
			}
			req.HttpRequest.Body.Close()
			if original.closed != 1 {
				t.Fatalf("original closes=%d", original.closed)
			}
		})
	}
}

var adapterInputError = errors.New("input interrupted")

type adapterPartialBody struct{ stage, closed int }

func (b *adapterPartialBody) Read(p []byte) (int, error) {
	b.stage++
	switch b.stage {
	case 1:
		return copy(p, "prefix"), adapterInputError
	case 2:
		return copy(p, "suffix"), io.EOF
	default:
		return 0, io.EOF
	}
}
func (b *adapterPartialBody) Close() error { b.closed++; return nil }
func TestDetectionReadFailurePreservesConsumedPrefix(t *testing.T) {
	m, _ := adapterModule(t, false)
	original := &adapterPartialBody{}
	req := adapterRequest("prefixsuffix")
	req.HttpRequest.Body = original
	action, response := m.detection(req)
	if action != bfe_module.BfeHandlerGoOn || response != nil {
		t.Fatalf("action=%d response=%+v", action, response)
	}
	body, err := io.ReadAll(req.HttpRequest.Body)
	if err != nil || string(body) != "prefixsuffix" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	req.HttpRequest.Body.Close()
	if original.closed != 1 {
		t.Fatalf("original closes=%d", original.closed)
	}
}

func adapterConfig(t *testing.T, address string, connections int) string {
	t.Helper()
	root := t.TempDir()
	confDir := filepath.Join(root, ModSafelineWaf)
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("[basic]\nSafelineAddress=%q\nDetectConn=%d\n[log]\nLogPrefix=safeline_waf\nLogDir=%q\nRotateWhen=NEXTHOUR\nBackUpCount=1\n", address, connections, filepath.Join(root, "log"))
	if err := os.WriteFile(filepath.Join(confDir, ModSafelineWaf+".conf"), []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestMaxDetectBodySizeConfiguration(t *testing.T) {
	for _, test := range []struct {
		size int64
		ok   bool
	}{
		{size: 0, ok: true},
		{size: 1048576, ok: true},
		{size: 4294967295, ok: true},
		{size: -1},
		{size: 4294967296},
	} {
		t.Run(strconv.FormatInt(test.size, 10), func(t *testing.T) {
			root := adapterConfig(t, "127.0.0.1:8000", 1)
			path := filepath.Join(root, ModSafelineWaf, ModSafelineWaf+".conf")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			config := strings.Replace(string(data), "[basic]\n", fmt.Sprintf("[basic]\nMaxDetectBodySize=%d\n", test.size), 1)
			if err := os.WriteFile(path, []byte(config), 0644); err != nil {
				t.Fatal(err)
			}
			cfg, logger, err := ConfLoad(path, root)
			if test.ok {
				if err != nil || cfg.Basic.MaxDetectBodySize != test.size {
					t.Fatalf("cfg=%+v err=%v", cfg, err)
				}
				logger.log.Close()
			} else if err == nil {
				logger.log.Close()
				t.Fatal("invalid body limit accepted")
			}
		})
	}
}
func TestInitWarmsEveryConfiguredConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 3)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-acceptDone
		for {
			select {
			case c := <-accepted:
				c.Close()
			default:
				return
			}
		}
	})
	m := NewModuleSafelineWaf()
	t.Cleanup(func() {
		if m.snServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := m.snServer.Shutdown(ctx); err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}
		if m.logger != nil {
			m.logger.log.Close()
		}
	})
	if err := m.Init(bfe_module.NewBfeCallbacks(), web_monitor.NewWebHandlers(), adapterConfig(t, listener.Addr().String(), 3)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		select {
		case c := <-accepted:
			defer c.Close()
		case <-time.After(time.Second):
			t.Fatalf("Init established %d of 3 configured connections", i)
		}
	}
}
func TestInitContinuesWithoutWAFFilterWhenDetectorCannotBeConnected(t *testing.T) {
	m := NewModuleSafelineWaf()
	t.Cleanup(func() {
		if m.logger != nil {
			m.logger.log.Close()
		}
	})
	callbacks := bfe_module.NewBfeCallbacks()
	if err := m.Init(callbacks, web_monitor.NewWebHandlers(), adapterConfig(t, "missing-port", 2)); err != nil {
		t.Fatalf("detector failure must not prevent BFE startup: %v", err)
	}
	if m.snServer == nil {
		t.Fatal("expected lazy SDK creation before failed warmup")
	}
	if _, err := m.snServer.GetConn(); !errors.Is(err, t1k.ErrClosed) {
		t.Fatalf("SDK left open after failed warmup: %v", err)
	}
	action, response := callbacks.GetHandlerList(bfe_module.HandleAfterLocation).FilterRequest(adapterRequest(""))
	if action != bfe_module.BfeHandlerGoOn || response != nil {
		t.Fatalf("request without WAF should continue: action=%d response=%+v", action, response)
	}
	if total := m.detectData.detail.ReqTotalCount.Get(); total != 0 {
		t.Fatalf("WAF callback was registered after failed startup: handled %d requests", total)
	}
}
