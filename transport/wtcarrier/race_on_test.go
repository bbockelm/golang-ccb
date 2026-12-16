//go:build race

package wtcarrier

// raceDetector: memory measured under the race detector includes its own.
const raceDetector = true
