//go:build windows

package config

import "errors"

func mkFifo(path string) error {
	return errors.New("named pipes are not supported on Windows")
}
