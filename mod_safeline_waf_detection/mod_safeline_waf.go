package mod_safeline_waf_detection

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/baidu/go-lib/web-monitor/web_monitor"
	"github.com/bfenetworks/bfe/bfe_basic"
	bufio "github.com/bfenetworks/bfe/bfe_bufio"
	"github.com/bfenetworks/bfe/bfe_http"
	"github.com/bfenetworks/bfe/bfe_module"
	"github.com/bfenetworks/bfe/bfe_util/json"
	t1k "github.com/chaitin/t1k-go"
	"github.com/chaitin/t1k-go/detection"
)

const (
	ModSafelineWaf = "mod_safeline_waf_detection"

	SafelineEvenetId = "safeline-event-id"
)

type ModuleSafelineWaf struct {
	name       string
	conf       *ConfModSafelineWaf
	logger     *SafelineWafLogger
	snServer   *t1k.Server
	detectData *DetectData
	bufPool    *sync.Pool
}

func NewModuleSafelineWaf() *ModuleSafelineWaf {
	m := new(ModuleSafelineWaf)
	m.name = ModSafelineWaf
	m.detectData = NewDetectData()
	return m
}

func (m *ModuleSafelineWaf) Name() string {
	return m.name
}

func (m *ModuleSafelineWaf) Init(cbs *bfe_module.BfeCallbacks, whs *web_monitor.WebHandlers, cr string) error {
	var (
		err  error
		conf *ConfModSafelineWaf
		log  *SafelineWafLogger
	)

	confPath := bfe_module.ModConfPath(cr, m.name)
	if conf, log, err = ConfLoad(confPath, cr); err != nil {
		return fmt.Errorf("%s: conf load err %s", m.name, err.Error())
	}

	m.conf = conf
	m.logger = log
	m.bufPool = &sync.Pool{
		New: func() interface{} {
			return &bytes.Buffer{}
		},
	}

	// init go snserver (detect server)
	if m.snServer, err = t1k.NewWithPoolSize(m.conf.Basic.SafelineAddress, m.conf.Basic.DetectConn); err != nil {
		m.logger.log.Error("[Error] Can't init waf module, connect error: %s", err.Error())
		return nil
	}
	// Preserve eager startup: establish every configured connection before
	// registering the detection callback, using a bounded serial dial budget.
	warmupCtx, cancelWarmup := context.WithTimeout(context.Background(), t1k.DefaultConnectTimeout*time.Duration(m.conf.Basic.DetectConn))
	err = m.snServer.Warmup(warmupCtx)
	cancelWarmup()
	if err != nil {
		_ = m.snServer.Shutdown(context.Background())
		m.logger.log.Error("[Error] Can't init waf module, connect error: %s", err.Error())
		// Preserve startup fail-open: do not register WAF callbacks when the
		// detector is unavailable, but allow BFE's other modules to start.
		return nil
	}
	m.logger.log.Info("module safeline init with %d detection connection", m.conf.Basic.DetectConn)

	// add HandleAfterLocation callback
	if err = cbs.AddFilter(bfe_module.HandleAfterLocation, m.detection); err != nil {
		_ = m.snServer.Shutdown(context.Background())
		m.logger.log.Error("[Error] add filter HandleForward error %s", err.Error())
		return fmt.Errorf("%s.Init():AddFilter(bfe_module.HandleForward): %s", m.name, err.Error())
	}

	// register monitor handler for safeline waf
	err = web_monitor.RegisterHandlers(whs, web_monitor.WebHandleMonitor, m.detectData.MonitorHandlers())
	if err != nil {
		_ = m.snServer.Shutdown(context.Background())
		m.logger.log.Error("[Error] register WebHandleMonitor error %s", err.Error())
		return fmt.Errorf("%s.Init():RegisterHandlers(m.monitorHandlers): %s", m.name, err.Error())
	}

	return nil
}

// detection HandleBeforeLocation callback detect request
func (m *ModuleSafelineWaf) detection(req *bfe_basic.Request) (int, *bfe_http.Response) {
	var (
		res      *detection.Result
		err      error
		reqParam *detection.HttpRequest
		action   = bfe_module.BfeHandlerGoOn
		response = &bfe_http.Response{}
	)

	m.detectData.detail.ReqTotalCount.Inc(1) // total req count +1

	reqBody := m.bufPool.Get().(*bytes.Buffer)
	defer m.bufPool.Put(reqBody)
	defer reqBody.Reset()

	originalBody := req.HttpRequest.Body
	var length int64
	if originalBody != nil {
		var input io.Reader = originalBody
		if m.conf.Basic.MaxDetectBodySize > 0 {
			input = io.LimitReader(originalBody, m.conf.Basic.MaxDetectBodySize)
		}
		length, err = io.Copy(reqBody, input)
	}

	// rewrite request body
	defer func() {
		var tmpBody bytes.Buffer
		tmpBody.Write(reqBody.Bytes())
		// Retain unread bytes after bounded detection or an input error,
		// and preserve the original Close owner.
		var remaining io.Reader = &tmpBody
		if originalBody != nil {
			remaining = io.MultiReader(&tmpBody, originalBody)
		}
		req.HttpRequest.Body = &replayRequestBody{Reader: remaining, original: originalBody}
	}()

	if err != nil {
		m.logger.log.Error("[Error] safeline io.Copy error: %s, length: %d", err.Error(), length)
		return action, nil
	}

	reqParam, err = WriteDetectionRequest(req, reqBody, nil)
	if err != nil {
		m.logger.log.Error("[Error] safeline join detection param error: %s", err.Error())
		m.detectData.detail.ReqFailureCount.Inc(1) // failure req count +1
		return action, nil
	}
	reqParam.MaxBodySize = uint32(m.conf.Basic.MaxDetectBodySize)

	res, err = m.safelineDetect(reqParam)
	if err != nil {
		m.logger.log.Error("[Error] safeline detect error: %s", err.Error())
		m.detectData.detail.ReqFailureCount.Inc(1) // failure req count +1
		return action, nil
	}
	if res == nil {
		m.logger.log.Error("[Error] safeline detect returned no result")
		m.detectData.detail.ReqFailureCount.Inc(1)
		return action, nil
	}

	if res.Blocked() {
		m.detectData.detail.BlockCount.Inc(1)
		if response.Body, err = m.initResponseHeader(res); err != nil {
			return action, nil
		}
		response.StatusCode = m.conf.Basic.SafelineDetectBlockCode
		action = bfe_module.BfeHandlerResponse
		return action, response
	}

	return action, nil
}

// safelineDetect safeline waf detection
func (m *ModuleSafelineWaf) safelineDetect(req *detection.HttpRequest) (*detection.Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(m.conf.Basic.ReqTimeOut)*time.Millisecond)
	defer cancel()
	m.detectData.detail.DetectionCount.Inc(1)
	startTime := time.Now()
	defer m.calculateReqTime(startTime)
	return m.snServer.DetectRequestWithContext(ctx, req)
}

// calculateReqTime calculate safeline waf detect avaTime
func (m *ModuleSafelineWaf) calculateReqTime(startTime time.Time) {
	cost := time.Since(startTime).Seconds()
	m.detectData.mu.Lock()
	defer m.detectData.mu.Unlock()
	m.detectData.TotalReqTime += cost
	totalDetectCount := m.detectData.detail.DetectionCount.Get()
	m.detectData.AvaReqTime = fmt.Sprintf("%.5f", m.detectData.TotalReqTime/float64(totalDetectCount))
}

type replayRequestBody struct {
	io.Reader
	original io.Closer
}

func (b *replayRequestBody) Close() error {
	if b.original != nil {
		return b.original.Close()
	}
	return nil
}

// initResponseHeader init bfe_http response header
func (m *ModuleSafelineWaf) initResponseHeader(result *detection.Result) (io.ReadCloser, error) {
	var (
		buf        bytes.Buffer
		err        error
		t1kContext = make(map[string]interface{})
	)

	if err := json.Unmarshal(result.T1KContext, &t1kContext); err != nil {
		m.logger.log.Error("[Error] marshal t1k content error: %s", err.Error())
		return nil, err
	}
	if eventId, ok := t1kContext["event_id"]; ok && eventId != "" {
		eventId := fmt.Sprintf("%s: %s\r\n", SafelineEvenetId, eventId)

		_, err = buf.Write([]byte(eventId))
		if err != nil {
			return nil, err
		}
	}

	return io.NopCloser(bufio.NewReader(bytes.NewBuffer(buf.Bytes()))), nil
}
