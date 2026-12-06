//go:build linux

package main

import (
	"encoding/json"
	"io"
)

// This explicit inspection path performs only local private-file reads. It never
// invokes a manager, host helper or native observer and never dials a service.
// In particular a successful report is not a start permit or a readiness proof.
func checkCapsuleConfig(path string, output io.Writer) error {
	c, err := loadCapsuleControl(path)
	if err != nil {
		return err
	}
	serverTLS, ownerTLS, err := capsuleTrust(c.Control)
	if err != nil {
		return err
	}
	enrollmentConfigured := c.Control.RetirementEnrollment != ""
	if enrollmentConfigured {
		enrollment, err := loadRetirementOwnerFile(c.Control.RetirementEnrollment)
		if err != nil {
			return err
		}
		if _, err := enrollment.client(ownerTLS, serverTLS); err != nil {
			return err
		}
	}
	return json.NewEncoder(output).Encode(struct {
		ConfigurationValid           bool   `json:"configuration_valid"`
		TLSRolesValid                bool   `json:"tls_roles_valid"`
		RetirementEnrollmentSupplied bool   `json:"retirement_enrollment_supplied"`
		ActivationAuthorized         bool   `json:"activation_authorized"`
		HostQualified                bool   `json:"host_qualified"`
		Mode                         string `json:"mode"`
	}{true, true, enrollmentConfigured, false, false, "local-read-only"})
}
