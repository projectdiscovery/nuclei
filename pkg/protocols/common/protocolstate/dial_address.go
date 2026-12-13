package protocolstate

import (
	"fmt"
	"net"
	"strconv"
)

// ValidateDialAddress rejects a host:port address whose port is empty or zero.
//
// Go reads an empty port as port 0, so a dial to "example.com:" sends a SYN to
// port 0 and the caller waits for an answer the target never sends. A template
// that builds its address as {{Host}}:{{Port}} reaches that address whenever the
// target names no port. The address is refused here, before any traffic leaves.
//
// An address that is not in host:port form is left to the caller, which reports
// it in its own words.
func ValidateDialAddress(address string) error {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}

	if port == "" {
		return fmt.Errorf("address %q has an empty port: refusing to dial port 0", address)
	}
	if number, convErr := strconv.Atoi(port); convErr == nil && number == 0 {
		return fmt.Errorf("address %q names port 0: refusing to dial", address)
	}

	return nil
}
