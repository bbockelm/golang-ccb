package jobproxy

import "errors"

// ErrNoConfinement reports that this platform has no way for the child to
// give up file access.
var ErrNoConfinement = errors.New("neither Landlock nor Seatbelt is available")
