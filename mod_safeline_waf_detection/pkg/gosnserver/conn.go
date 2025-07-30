package gosnserver

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/bfenetworks/bfe/bfe_modules/mod_safeline_waf_detection/pkg/detection"
)

type conn struct {
	socket  net.Conn
	server  *Server
	failing bool
}

func makeConn(socket net.Conn, server *Server) *conn {
	return &conn{
		socket:  socket,
		server:  server,
		failing: false,
	}
}

func (c *conn) onErr(err error) {
	if err != nil {
		// re-open socket to recover from possible error state
		if c.socket != nil {
			c.socket.Close()
		}
		sock, errConnect := c.server.socketFactory()
		if errConnect != nil {
			c.failing = true
		}
		c.socket = sock
	}
}

func (c *conn) Close() {
	c.socket.Close()
}

func (c *conn) DetectRequestInCtx(ctx context.Context, dc *detection.DetectionContext) (*detection.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		err := c.socket.SetDeadline(deadline)
		if err != nil {
			return nil, err
		}
	}
	ret, err := DetectRequestInCtx(c.socket, dc)
	c.onErr(err)
	return ret, err
}

func (c *conn) DetectResponseInCtx(ctx context.Context, dc *detection.DetectionContext) (*detection.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		err := c.socket.SetDeadline(deadline)
		if err != nil {
			return nil, err
		}
	}
	ret, err := DetectResponseInCtx(c.socket, dc)
	c.onErr(err)
	return ret, err
}

func (c *conn) Detect(ctx context.Context, dc *detection.DetectionContext) (*detection.Result, *detection.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		err := c.socket.SetDeadline(deadline)
		if err != nil {
			return nil, nil, err
		}
	}
	retReq, retRsp, err := Detect(c.socket, dc)
	c.onErr(err)
	return retReq, retRsp, err
}

func (c *conn) DetectHttpRequest(ctx context.Context, req *http.Request) (*detection.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		err := c.socket.SetDeadline(deadline)
		if err != nil {
			return nil, err
		}
	}
	ret, err := DetectHttpRequest(c.socket, req)
	c.onErr(err)
	return ret, err
}

func (c *conn) DetectRequest(ctx context.Context, req detection.Request) (*detection.Result, error) {
	if deadline, ok := ctx.Deadline(); ok {
		err := c.socket.SetDeadline(deadline)
		if err != nil {
			return nil, err
		}
	}
	ret, err := DetectRequest(c.socket, req)
	c.onErr(err)
	return ret, err
}

func (c *conn) Heartbeat() {
	err := c.socket.SetDeadline(time.Time{})
	if err != nil {
		c.onErr(err)
		return
	}
	err = DoHeartbeat(c.socket)
	c.onErr(err)
}
