package gosnserver

import (
	"errors"
	"io"

	"github.com/bfenetworks/bfe/bfe_modules/mod_safeline_waf_detection/pkg/t1k"
)

func DoHeartbeat(s io.ReadWriter) error {
	if s == nil {
		return errors.New("socket closed")
	}

	h := t1k.MakeHeader(t1k.MASK_FIRST|t1k.MASK_LAST, 0)
	_, err := s.Write(h.Serialize())
	if err != nil {
		return err
	}
	_, err = readDetectionResult(s)
	return err
}
