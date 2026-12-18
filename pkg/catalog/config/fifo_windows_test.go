//go:build windows

package config

import "errors"

func mkFifo(path string) error {
	return errors.New("named pipes are not supported on Windows")
}

func openFifoWriter(path string) (int, error) {
	return -1, errors.New("named pipes are not supported on Windows")
}
