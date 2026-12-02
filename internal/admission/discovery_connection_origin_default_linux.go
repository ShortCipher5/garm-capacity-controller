//go:build !garm_review_onboarding_origin

package admission

// OnboardingOriginReviewEnabled is reserved for an explicit offline review
// build. Ordinary binaries cannot capture or consume the proposed storage.
const OnboardingOriginReviewEnabled = false
