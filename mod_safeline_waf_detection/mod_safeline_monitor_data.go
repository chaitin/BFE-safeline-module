package mod_safeline_waf_detection

import (
	"github.com/baidu/go-lib/web-monitor/metrics"
	"sync"
)

type DetectData struct {
	mu           sync.RWMutex
	name         string
	metrics      metrics.Metrics
	detail       DetectDataDetail
	TotalReqTime float64
	AvaReqTime   string // 平均请求耗时
}

type DetectDataDetail struct {
	ReqFailureCount *metrics.Counter // 流量检测失败数
	BlockCount      *metrics.Counter // 流量检测拦截数
	DetectionCount  *metrics.Counter // 检测数
	ReqTotalCount   *metrics.Counter // 请求总数
}

func NewDetectData() *DetectData {
	d := new(DetectData)
	d.name = ModSafelineWaf
	d.metrics.Init(&d.detail, ModSafelineWaf, 0)

	return d
}

func (d *DetectData) MonitorHandlers() map[string]interface{} {
	handlers := map[string]interface{}{
		d.name:           d.getState,
		d.name + ".diff": d.getStateDiff,
	}
	return handlers
}

func (d *DetectData) getState(params map[string][]string) ([]byte, error) {
	s := d.metrics.GetAll()
	d.mu.RLock()
	s.StateData["AVA_REQ_TIME"] = d.AvaReqTime
	d.mu.RUnlock()
	return s.Format(params)
}

func (d *DetectData) getStateDiff(params map[string][]string) ([]byte, error) {
	s := d.metrics.GetDiff()
	return s.Format(params)
}
