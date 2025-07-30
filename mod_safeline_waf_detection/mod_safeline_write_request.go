package mod_safeline_waf_detection

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/bfenetworks/bfe/bfe_basic"
	"github.com/bfenetworks/bfe/bfe_modules/mod_safeline_waf_detection/pkg/detection"
)

func WriteDetectionRequest(req *bfe_basic.Request, reqBody *bytes.Buffer, detectBody *bytes.Buffer) (*detection.HttpRequest, error) {
	var err error

	basicReqParam := fmt.Sprintf("%s %s %s\r\nHost: %s\r\n", req.HttpRequest.Method, req.HttpRequest.RequestURI, req.HttpRequest.Proto, req.HttpRequest.Host)
	_, err = detectBody.Write([]byte(basicReqParam))
	if err != nil {
		return nil, fmt.Errorf("write startLine error: %s, info: %+v", err.Error(), basicReqParam)
	}

	err = req.HttpRequest.Header.Write(detectBody)
	if err != nil {
		return nil, fmt.Errorf("write httpRequest header error: %s", err.Error())
	}

	if req.HttpRequest.Body != nil {
		_, err = detectBody.WriteString("\r\n")
		if err != nil {
			return nil, err
		}

		detectBody.Write(reqBody.Bytes())
		detectBody.WriteString("\r\n")
	}
	realReq, err := http.ReadRequest(bufio.NewReader(detectBody))
	if err != nil {
		return nil, fmt.Errorf("build request error: %s, header info: %+v", err.Error(), req.HttpRequest.Header)
	}

	detectCtx := detection.New()
	rawProto := req.Protocol()
	scheme := strings.Split(rawProto, "/")
	if len(scheme) > 0 {
		detectCtx.Scheme = strings.ToLower(scheme[0])
	}
	detectCtx.ProxyName = HostName

	if clientIP, clientPort, err := net.SplitHostPort(req.HttpRequest.RemoteAddr); err == nil {
		detectCtx.RemoteAddr = clientIP
		if port, err := strconv.ParseUint(clientPort, 10, 16); err == nil {
			detectCtx.RemotePort = uint16(port)
		}
	}

	detectReq := detection.MakeHttpRequestInCtx(realReq, detectCtx)
	return detectReq, nil
}
