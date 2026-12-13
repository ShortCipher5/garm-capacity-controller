package managedgarm

import (
	"encoding/json"
	"testing"
)

func TestPrivatePreparationRequiresObservedUnpublishedIngress(t *testing.T) {
	for _, observation := range []struct {
		name string
		json string
		pass bool
	}{
		{"no publications", `{"HostConfig":{"PublishAllPorts":false},"NetworkSettings":{"Ports":{}}}`, true},
		{"unpublished image-declared port", `{"HostConfig":{"PublishAllPorts":false},"NetworkSettings":{"Ports":{"8443/tcp":null}}}`, true},
		{"configured localhost publication", `{"HostConfig":{"PublishAllPorts":false,"PortBindings":{"8443/tcp":[{"HostIP":"127.0.0.1","HostPort":"8443"}]}},"NetworkSettings":{"Ports":{}}}`, false},
		{"effective mapping absent from configuration", `{"HostConfig":{"PublishAllPorts":false},"NetworkSettings":{"Ports":{"8443/tcp":[{"HostIP":"0.0.0.0","HostPort":"8443"}]}}}`, false},
		{"publish-all with no observed mapping", `{"HostConfig":{"PublishAllPorts":true},"NetworkSettings":{"Ports":{}}}`, false},
		{"no publish-all evidence", `{"HostConfig":{},"NetworkSettings":{"Ports":{}}}`, false},
		{"no effective mapping evidence", `{"HostConfig":{"PublishAllPorts":false}}`, false},
	} {
		t.Run(observation.name, func(t *testing.T) {
			spec, containers := topologyFixture()
			prep := Preparation{Directory: "/private/deployment", GarmImage: spec.GarmImage, ControllerImage: spec.ControllerImage, IngressImage: spec.IngressImage, OmitIngressPublication: true}
			composed := composeDocument(prep, "private")["services"].(map[string]any)
			if _, mapped := composed["garm"].(map[string]any)["ports"]; mapped {
				t.Fatal("private installer published a port")
			}
			spec.RequireUnpublishedIngress = prep.OmitIngressPublication
			for i := range containers {
				raw := observation.json
				if i != 0 {
					raw = `{"HostConfig":{"PublishAllPorts":false},"NetworkSettings":{"Ports":null}}`
				}
				if err := json.Unmarshal([]byte(raw), &containers[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := validateContainers(spec, containers); (err == nil) != observation.pass {
				t.Fatalf("unpublished observation pass=%v, got %v", observation.pass, err)
			}
		})
	}
}
