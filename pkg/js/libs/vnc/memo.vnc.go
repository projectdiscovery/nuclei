// Warning - This is generated code
package vnc

import (
	"context"
	"errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

func memoizedisVNC(ctx context.Context, executionId string, host string, port int) (IsVNCResponse, error) {
	hash := protocolstate.MemoKey("vnc.isVNC", executionId, host, port)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return isVNC(ctx, executionId, host, port)
	})
	if err != nil {
		return IsVNCResponse{}, err
	}
	if value, ok := v.(IsVNCResponse); ok {
		return value, nil
	}

	return IsVNCResponse{}, errors.New("could not convert cached result")
}
