//go:build race

package wscarrier

// raceDetector reports a build with the race detector, which slows the
// simulation by an order of magnitude.
const raceDetector = true
