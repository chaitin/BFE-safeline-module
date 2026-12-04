package mod_safeline_waf_detection

import (
	"bytes"
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bfenetworks/bfe/bfe_basic"
	"github.com/chaitin/t1k-go/detection"
)

// The final buffer argument is retained for source compatibility. BFE has
// already decoded the HTTP body; do not serialize and parse its framing again.
func WriteDetectionRequest(req *bfe_basic.Request, reqBody *bytes.Buffer, _ *bytes.Buffer) (*detection.HttpRequest, error) {
	if req == nil || req.HttpRequest == nil || req.HttpRequest.URL == nil || reqBody == nil {
		return nil, fmt.Errorf("missing BFE request or body buffer")
	}
	incoming := req.HttpRequest
	// Match the original http.ReadRequest adaptation: detect the client's
	// request target even if an earlier BFE filter has rewritten incoming.URL.
	rawURL := incoming.RequestURI
	justAuthority := incoming.Method == http.MethodConnect && !strings.HasPrefix(rawURL, "/")
	if justAuthority {
		rawURL = "http://" + rawURL
	}
	requestURL, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse original request URI: %w", err)
	}
	if justAuthority {
		requestURL.Scheme = ""
	}
	host := requestURL.Host
	if host == "" {
		host = incoming.Host
	}
	headers := http.Header(incoming.Header).Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Del("Transfer-Encoding")
	contentLength := int64(reqBody.Len())
	if incoming.ContentLength > contentLength {
		// Bounded detection must not disguise the known full request length.
		contentLength = incoming.ContentLength
	}
	if reqBody.Len() > 0 || incoming.ContentLength != 0 || len(incoming.TransferEncoding) > 0 {
		headers.Set("Content-Length", strconv.FormatInt(contentLength, 10))
	}
	realReq := &http.Request{
		Method: incoming.Method, URL: requestURL, Proto: incoming.Proto,
		ProtoMajor: incoming.ProtoMajor, ProtoMinor: incoming.ProtoMinor,
		Host: host, Header: headers, RemoteAddr: incoming.RemoteAddr,
		RequestURI: incoming.RequestURI, ContentLength: contentLength,
		Body: ioutil.NopCloser(bytes.NewReader(reqBody.Bytes())),
	}
	detectCtx := detection.New()
	detectCtx.Protocol = realReq.Proto
	if req.Session != nil && req.Session.IsSecure {
		detectCtx.Scheme = "https"
	}
	if req.Connection != nil {
		if local, ok := req.Connection.LocalAddr().(*net.TCPAddr); ok {
			detectCtx.LocalAddr = local.IP.String()
			detectCtx.LocalPort = uint16(local.Port)
		}
	}
	detectCtx.ProxyName = HostName
	if clientIP, clientPort, err := net.SplitHostPort(incoming.RemoteAddr); err == nil {
		detectCtx.RemoteAddr = clientIP
		if port, err := strconv.ParseUint(clientPort, 10, 16); err == nil {
			detectCtx.RemotePort = uint16(port)
		}
	}
	return detection.MakeHttpRequestInCtx(realReq, detectCtx), nil
}
