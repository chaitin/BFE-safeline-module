package mod_safeline_waf_detection

import (
	"fmt"
	"os"

	"github.com/bfenetworks/bfe/bfe_util/access_log"
	"gopkg.in/gcfg.v1"
)

var (
	HostName = "BFE"
)

const DefaultDetectConnNumber = 9

type ConfModSafelineWaf struct {
	Basic struct {
		SafelineAddress         string // safeline address
		ReqTimeOut              int    // safeline waf request timeout limit
		SafelineDetectBlockCode int    // safeline return status code when detect blocked
		DetectConn              int    // detect connection number with detector-srv
		MaxDetectBodySize       int64  // maximum detection body bytes; 0 reads the full body
	}

	Log access_log.LogConfig
}

func ConfLoad(filePath string, confRoot string) (*ConfModSafelineWaf, *SafelineWafLogger, error) {
	var (
		err error
		cfg ConfModSafelineWaf
		log *SafelineWafLogger
	)

	HostName, err = os.Hostname()
	if err != nil {
		HostName = "BFE"
	}

	err = gcfg.ReadFileInto(&cfg, filePath)
	if err != nil {
		return nil, nil, fmt.Errorf("gcfg ReadFileInto Error: %s", err.Error())
	}

	if err = cfg.Log.Check(confRoot); err != nil {
		return nil, nil, fmt.Errorf("log config Check Error: %s", err.Error())
	}

	if cfg.Basic.DetectConn == 0 {
		cfg.Basic.DetectConn = DefaultDetectConnNumber
	}
	if cfg.Basic.DetectConn < 0 {
		return nil, nil, fmt.Errorf("DetectConn must be positive")
	}

	if cfg.Basic.ReqTimeOut == 0 {
		cfg.Basic.ReqTimeOut = 60000 // 60 seconds
	}
	if cfg.Basic.ReqTimeOut < 0 {
		return nil, nil, fmt.Errorf("ReqTimeOut must be positive")
	}
	if cfg.Basic.MaxDetectBodySize < 0 || cfg.Basic.MaxDetectBodySize > int64(^uint32(0)) {
		return nil, nil, fmt.Errorf("MaxDetectBodySize must be between 0 and 4294967295 bytes")
	}

	if cfg.Basic.SafelineDetectBlockCode == 0 {
		cfg.Basic.SafelineDetectBlockCode = 403
	}

	log = NewSafelineWafLogger()
	if err = log.Init(&cfg); err != nil {
		return nil, nil, fmt.Errorf("init log Error: %s", err.Error())
	}

	return &cfg, log, nil
}
