// Warning - This is generated code
package smb

import (
	"context"
	"errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

func memoizedlistShares(ctx context.Context, executionId string, host string, port int, user string, password string) ([]string, error) {
	hash := protocolstate.MemoKey("smb.listShares", executionId, host, port, user, password)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return listShares(ctx, executionId, host, port, user, password)
	})
	if err != nil {
		return []string{}, err
	}
	if value, ok := v.([]string); ok {
		return value, nil
	}

	return []string{}, errors.New("could not convert cached result")
}

func memoizedlistDir(ctx context.Context, executionId string, host string, port int, user string, password string, share string, dir string) ([]ShareEntry, error) {
	hash := protocolstate.MemoKey("smb.listDir", executionId, host, port, user, password, share, dir)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return listDir(ctx, executionId, host, port, user, password, share, dir)
	})
	if err != nil {
		return []ShareEntry{}, err
	}
	if value, ok := v.([]ShareEntry); ok {
		return value, nil
	}

	return []ShareEntry{}, errors.New("could not convert cached result")
}

func memoizedreadFile(ctx context.Context, executionId string, host string, port int, user string, password string, share string, filePath string) (string, error) {
	hash := protocolstate.MemoKey("smb.readFile", executionId, host, port, user, password, share, filePath)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return readFile(ctx, executionId, host, port, user, password, share, filePath)
	})
	if err != nil {
		return "", err
	}
	if value, ok := v.(string); ok {
		return value, nil
	}

	return "", errors.New("could not convert cached result")
}

func memoizedlistTree(ctx context.Context, executionId string, host string, port int, user string, password string, share string, dir string) ([]ShareEntry, error) {
	hash := protocolstate.MemoKey("smb.listTree", executionId, host, port, user, password, share, dir)

	v, err, _ := protocolstate.Memoizer.Do(hash, func() (interface{}, error) {
		return listTree(ctx, executionId, host, port, user, password, share, dir)
	})
	if err != nil {
		return []ShareEntry{}, err
	}
	if value, ok := v.([]ShareEntry); ok {
		return value, nil
	}

	return []ShareEntry{}, errors.New("could not convert cached result")
}
