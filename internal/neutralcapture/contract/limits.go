// Package contract defines versioned limits of the neutral capture receipt.
package contract

// MaxAllocationWindowPoints is the native-neutral-capture/v2 point cap:
// two hours at 30-second nominal cadence, including both endpoints.
// It bounds the codec now. The draft provisional producer and advisory
// reducer must use this same cap when they are integrated. It does not
// replace the separate general CI job resource series limit.
const MaxAllocationWindowPoints = 241
