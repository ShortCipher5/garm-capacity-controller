//go:build linux

package main

import "github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"

type currentObserverPressureArtifacts func(*observerPressurePilotApprovalBundle, [32]byte) (*observerSignedPressureLaunchInput, error)

// prepareCurrentObserverPressureFromFiles prepares only the dormant,
// current-pressure add-on. It does not acquire authority or start services.
// Its fixed protected artifact reader refuses the alternate history policy.
func prepareCurrentObserverPressureFromFiles(configPath string, bundle *observerPressurePilotApprovalBundle) (*dormantObserverPressureLaunch, error) {
	return prepareCurrentObserverPressureCandidate(configPath, bundle, readObserverPressureDeploymentArtifacts)
}

func prepareCurrentObserverPressureCandidate(configPath string, bundle *observerPressurePilotApprovalBundle, load currentObserverPressureArtifacts) (*dormantObserverPressureLaunch, error) {
	if bundle == nil || !observerPressureAuthorityLive(bundle.authority) || load == nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	snapshot, err := readSignedObserverConfig(configPath)
	if err != nil {
		return nil, err
	}
	if !observerPressureAuthorityLive(bundle.authority) {
		return nil, gatewayrpc.ErrConfiguration
	}
	input, err := load(bundle, snapshot.digest)
	if err != nil {
		return nil, err
	}
	if input == nil || !observerPressureAuthorityLive(bundle.authority) {
		return nil, gatewayrpc.ErrConfiguration
	}
	return preflightSignedObserverPressureSnapshot(snapshot, input)
}
