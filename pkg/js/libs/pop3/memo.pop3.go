// Warning - This is generated code
package pop3

import (
	"context"
	"errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

func memoizedisPoP3(ctx context.Context, executionId string, host string, port int) (IsPOP3Response, error) {
	hash := protocolstate.MemoKey("pop3.isPoP3", executionId, host, port)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return isPoP3(ctx, executionId, host, port)
	})
	if err != nil {
		return IsPOP3Response{}, err
	}
	if value, ok := v.(IsPOP3Response); ok {
		return value, nil
	}

	return IsPOP3Response{}, errors.New("could not convert cached result")
}
