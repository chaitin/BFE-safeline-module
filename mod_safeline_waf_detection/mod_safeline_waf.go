package mod_safeline_waf_detection

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"strconv"
	"sync"
	"time"

	"github.com/baidu/go-lib/web-monitor/web_monitor"
	"github.com/bfenetworks/bfe/bfe_basic"
	bufio "github.com/bfenetworks/bfe/bfe_bufio"
	"github.com/bfenetworks/bfe/bfe_http"
	"github.com/bfenetworks/bfe/bfe_module"
	"github.com/bfenetworks/bfe/bfe_modules/mod_safeline_waf_detection/pkg/detection"
	"github.com/bfenetworks/bfe/bfe_modules/mod_safeline_waf_detection/pkg/gosnserver"
	"github.com/bfenetworks/bfe/bfe_util/json"
	"golang.org/x/net/context"
)

const (
	ModSafelineWaf = "mod_safeline_waf_detection"

	SafelineEvenetId = "safeline-event-id"
)

type ModuleSafelineWaf struct {
	name       string
	conf       *ConfModSafelineWaf
	logger     *SafelineWafLogger
	snServer   *gosnserver.Server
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
	if m.snServer, err = gosnserver.NewWithPoolSize(m.conf.Basic.SafelineAddress, m.conf.Basic.DetectConn); err != nil {
		m.logger.log.Error("[Error] Can't init waf module, connect error: %s", err.Error())
		return nil
	}
	m.logger.log.Info("module safeline init with %d detection connection", m.conf.Basic.DetectConn)

	// add HandleAfterLocation callback
	if err = cbs.AddFilter(bfe_module.HandleAfterLocation, m.detection); err != nil {
		m.logger.log.Error("[Error] add filter HandleForward error %s", err.Error())
		return fmt.Errorf("%s.Init():AddFilter(bfe_module.HandleForward): %s", m.name, err.Error())
	}

	// register monitor handler for safeline waf
	err = web_monitor.RegisterHandlers(whs, web_monitor.WebHandleMonitor, m.detectData.MonitorHandlers())
	if err != nil {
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

	length, err := io.Copy(reqBody, req.HttpRequest.Body)

	// rewrite request body
	defer func() {
		var tmpBody bytes.Buffer
		io.Copy(&tmpBody, reqBody)
		req.HttpRequest.Body = ioutil.NopCloser(&tmpBody)
	}()

	if err != nil {
		m.logger.log.Error("[Error] safeline io.Copy error: %s, length: %d", err.Error(), length)
		return action, nil
	}

	detectBody := m.bufPool.Get().(*bytes.Buffer)
	reqParam, err = WriteDetectionRequest(req, reqBody, detectBody)
	if err != nil {
		detectBody.Reset()
		m.bufPool.Put(detectBody)
		m.logger.log.Error("[Error] safeline join detection param error: %s", err.Error())
		m.detectData.detail.ReqFailureCount.Inc(1) // failure req count +1
		return action, nil
	}

	res, err = m.safelineDetect(reqParam)
	// release buffer
	detectBody.Reset()
	m.bufPool.Put(detectBody)
	if err != nil || res == nil {
		m.logger.log.Error("[Error] safeline detect error: %s", err.Error())
		m.detectData.detail.ReqFailureCount.Inc(1) // failure req count +1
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
	var (
		err         error
		result      *detection.Result
		ch          = make(chan struct{}, 1)
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(m.conf.Basic.ReqTimeOut)*time.Millisecond)
	)
	defer cancel()

	go func() {
		defer close(ch)
		m.detectData.detail.DetectionCount.Inc(1) // total req count +1
		startTime := time.Now()
		if result, err = m.snServer.DetectRequest(ctx, req); err != nil {
			m.calculateReqTime(startTime)
			return
		}
		m.calculateReqTime(startTime)
		ch <- struct{}{}
	}()

	select {
	case <-ctx.Done(): // error one of timeout and detect api error
		if err != nil {
			return nil, err
		}
		return nil, errors.New("request detect timeout")
	case <-ch:
		return result, err
	}
}

// calculateReqTime calculate safeline waf detect avaTime
func (m *ModuleSafelineWaf) calculateReqTime(startTime time.Time) {
	cost, _ := strconv.ParseFloat(fmt.Sprintf("%.5f", float64(time.Since(startTime)/time.Second)), 64)
	m.detectData.TotalReqTime += cost
	totalDetectCount := m.detectData.detail.DetectionCount.Get()
	m.detectData.AvaReqTime = fmt.Sprintf("%.5f", m.detectData.TotalReqTime/float64(totalDetectCount))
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
