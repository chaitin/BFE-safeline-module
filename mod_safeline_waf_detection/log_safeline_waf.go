package mod_safeline_waf_detection

import (
	"fmt"

	"github.com/baidu/go-lib/log/log4go"
	"github.com/bfenetworks/bfe/bfe_util/access_log"
)

type SafelineWafLogger struct {
	log log4go.Logger // wrapper log info
}

func NewSafelineWafLogger() *SafelineWafLogger {
	return new(SafelineWafLogger)
}

func (swl *SafelineWafLogger) Init(conf *ConfModSafelineWaf) error {
	var err error
	logFormatter := "[%D %T] [%L] [%P] %M"
	swl.log, err = access_log.LoggerInitWithFormat(conf.Log, logFormatter)
	if err != nil {
		return fmt.Errorf("WafLogger.Init(): create logger error:%v", err)
	}
	return nil
}

func (swl *SafelineWafLogger) DumpLog(v interface{}) {
	swl.log.Info("%s", v)
}
