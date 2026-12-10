package http

import "github.com/pkg/errors"

func (request *Request) validate() error {
	if request.Race && request.NeedsRequestCondition() {
		return errors.New("'race' and 'req-condition' can't be used together")
	}

	if len(request.Fuzzing) > 0 && request.NeedsRequestCondition() {
		return errors.New("'fuzzing' and 'request-condition' can't be used together")
	}

	if request.Redirects && request.HostRedirects {
		return errors.New("'redirects' and 'host-redirects' can't be used together")
	}

	if request.ProtocolRedirects && !request.Redirects && !request.HostRedirects {
		return errors.New("'protocol-redirects' requires 'redirects' or 'host-redirects' to be enabled")
	}

	// Unsafe requests go to the rawhttp engine, which sends the bytes the author
	// wrote without normalizing them; a header a normal client would reject is
	// the point of the option, so the strict header checks do not apply to it.
	if !request.Unsafe {
		if err := request.validateRawRequests(); err != nil {
			return err
		}
	}

	return nil
}
