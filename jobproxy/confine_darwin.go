//go:build darwin

package jobproxy

// seatbeltProfile denies the process everything the sandbox governs: opening
// files, connecting, binding, starting processes. What it holds already --
// the listener, the socket pair, the connections it accepts -- it keeps.
const seatbeltProfile = "(version 1)(deny default)"

// ConfinementAvailable reports the mechanism Confine would use.
func ConfinementAvailable() (string, error) { return "seatbelt", nil }

// Confine applies a deny-all Seatbelt profile to the process. It cannot be
// lifted.
func Confine() (string, error) {
	if err := sandboxInit(seatbeltProfile); err != nil {
		return "", err
	}
	return "seatbelt", nil
}

// confine is Confine; Landlock is Linux's.
func confine(bool) (string, error) { return Confine() }
