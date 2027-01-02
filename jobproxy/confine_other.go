//go:build !darwin && !linux

package jobproxy

// ConfinementAvailable reports the mechanism Confine would use.
func ConfinementAvailable() (string, error) { return "", ErrNoConfinement }

// Confine reports that the process cannot be confined here.
func Confine() (string, error) { return "", ErrNoConfinement }

// confine is Confine.
func confine(bool) (string, error) { return Confine() }
