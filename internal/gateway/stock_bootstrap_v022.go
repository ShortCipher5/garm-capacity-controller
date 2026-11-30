package gateway

import (
	"bytes"
	_ "embed"
	"text/template"

	common "github.com/cloudbase/garm-provider-common/params"
)

// Unmodified Apache-2.0 upstream source, cloudbase/garm v0.2.2
// fdb779af3b7e467cb71c6a77be2187e41bdfcef8:internal/templates/userdata/linux_wrapper.tmpl.
// The source is rendered for byte comparison only, never executed.
//
//go:embed stocktemplates/garm-v0.2.2-linux-wrapper.tmpl
var stock022Template string

var stock022Linux = template.Must(template.New("v0.2.2-linux").Parse(stock022Template))

const stock022Mode = "stock-fdb779af-linux-wrapper/safe-v1"

// Only the default Linux, no-proxy variant is supported. Do not absorb
// arbitrary templates or silently remove a configured proxy during rendering.
func expectedStock022Wrapper(b common.BootstrapInstance) []byte {
	var out bytes.Buffer
	context := struct {
		CallbackURL, MetadataURL, CallbackToken string
		HTTPProxy, HTTPSProxy, NoProxy          string
	}{CallbackURL: b.CallbackURL, MetadataURL: b.MetadataURL, CallbackToken: b.InstanceToken}
	if err := stock022Linux.Execute(&out, context); err != nil {
		return nil
	}
	return out.Bytes()
}

func safeStock022Wrapper(b common.BootstrapInstance) string {
	return "#!/bin/bash\nset +x\nset -e\nset -o pipefail\numask 077\nWORK_DIR=$(mktemp -d)\ntrap 'rm -rf -- \"$WORK_DIR\"' EXIT\nMETADATA_URL=" + shellLiteral(b.MetadataURL) + "\nCALLBACK_URL=" + shellLiteral(b.CallbackURL) + "\nBEARER_TOKEN=" + shellLiteral(b.InstanceToken) + `
if ! code=$(curl -sS -H "Authorization: Bearer $BEARER_TOKEN" --retry 5 --retry-delay 5 --retry-connrefused -w '%{http_code}' -o "$WORK_DIR/install.sh" "$METADATA_URL/install-script/") || [[ "$code" != 200 ]]; then
	CALLBACK_URL="${CALLBACK_URL%/}"
	[[ "$CALLBACK_URL" == */status ]] || CALLBACK_URL="$CALLBACK_URL/status"
	curl -fsS --retry 5 --retry-delay 5 --retry-connrefused -o /dev/null -X POST -H 'Accept: application/json' -H 'Content-Type: application/json' -H "Authorization: Bearer $BEARER_TOKEN" --data-binary '{"status":"failed","message":"failed to fetch install script"}' "$CALLBACK_URL" || true
	exit 1
fi
chmod 700 "$WORK_DIR/install.sh"
"$WORK_DIR/install.sh"
`
}
