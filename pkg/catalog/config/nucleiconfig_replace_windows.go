package config

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var replaceFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

// replaceConfigFileInPlace copies the temporary file over the target for when
// another process holds the target open without delete sharing. The base wrote
// the file in place, so this keeps that case working while the atomic replace
// covers readers that allow it.
func replaceConfigFileInPlace(temporaryPath, configFilePath string) error {
	contents, err := os.ReadFile(temporaryPath)
	if err != nil {
		return err
	}

	info, err := os.Stat(temporaryPath)
	if err != nil {
		return err
	}

	return os.WriteFile(configFilePath, contents, info.Mode().Perm())
}

func replaceTemplatesConfigFile(temporaryPath, configFilePath string) error {
	temporary, err := windows.UTF16PtrFromString(temporaryPath)
	if err != nil {
		return err
	}

	target, err := windows.UTF16PtrFromString(configFilePath)
	if err != nil {
		return err
	}

	moveFile := func() error {
		err := windows.MoveFileEx(temporary, target, windows.MOVEFILE_WRITE_THROUGH)
		if err != nil && errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return replaceConfigFileInPlace(temporaryPath, configFilePath)
		}
		return err
	}

	if _, err := os.Lstat(configFilePath); err != nil {
		if !os.IsNotExist(err) {
			return err
		}

		return moveFile()
	}

	replaced, _, callErr := replaceFile.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(unsafe.Pointer(temporary)),
		0,
		0,
		0,
		0,
	)
	if replaced != 0 {
		return nil
	}
	if errors.Is(callErr, windows.ERROR_FILE_NOT_FOUND) {
		return moveFile()
	}
	if errors.Is(callErr, windows.ERROR_SHARING_VIOLATION) {
		return replaceConfigFileInPlace(temporaryPath, configFilePath)
	}

	return callErr
}
