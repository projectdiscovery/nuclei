//go:build !windows

package config

import "syscall"

func mkFifo(path string) error {
	return syscall.Mkfifo(path, 0o600)
}

func openFifoWriter(path string) (int, error) {
	return syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
}
