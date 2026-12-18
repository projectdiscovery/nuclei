// Warning - This is generated code
package rsync

import (
	"context"

	"errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

func memoizedisRsync(ctx context.Context, executionId string, host string, port int) (IsRsyncResponse, error) {
	hash := protocolstate.MemoKey("rsync.isRsync", executionId, host, port)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return isRsync(ctx, executionId, host, port)
	})
	if err != nil {
		return IsRsyncResponse{}, err
	}
	if value, ok := v.(IsRsyncResponse); ok {
		return value, nil
	}

	return IsRsyncResponse{}, errors.New("could not convert cached result")
}
