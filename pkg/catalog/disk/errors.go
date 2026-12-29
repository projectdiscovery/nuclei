package disk

import "errors"

var (
	ErrNoTemplatesFound = errors.New("no templates found")
	// ErrNoSuchPath says the catalog has no file under the path it was asked
	// for, as opposed to a path it could not read.
	ErrNoSuchPath = errors.New("no such path found")
)
