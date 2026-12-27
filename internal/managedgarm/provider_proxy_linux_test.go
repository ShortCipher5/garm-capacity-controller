package managedgarm

import (
	"bytes"
	"strings"
	"testing"
)

func TestManagedStockProxyCanonicalPrivateBridgeOnly(t *testing.T) {
	base := []byte(managedStockConfiguration(strings.Repeat("a", 64), strings.Repeat("b", 32)))
	names := []string{"repo-one", "repo-two"}
	approved := "172.28.1.1:19446"
	legacy, err := RenderManagedProviderConfiguration(base, names)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderManagedProviderConfigurationWithStockProxy(base, []string{"repo-two", "repo-one"}, approved)
	if err != nil {
		t.Fatal(err)
	}
	section := "[proxy]\nhttp_proxy = \"http://172.28.1.1:19446\"\nhttps_proxy = \"http://172.28.1.1:19446\"\n"
	want := append(append(append([]byte(nil), base...), []byte(section)...), legacy[len(base):]...)
	if !bytes.Equal(got, want) || ValidateManagedProviderConfigurationWithStockProxy(got, names, approved) != nil {
		t.Fatal("canonical stock proxy config")
	}
	if validateProviderTOML(got, names) == nil || ValidateManagedProviderConfigurationWithStockProxy(legacy, names, approved) == nil || validateProviderTOML(legacy, names) != nil {
		t.Fatal("legacy boundary changed")
	}
	if ValidateManagedProviderConfigurationWithStockProxy(got, names, "172.28.1.2:19446") == nil || ValidateManagedProviderConfigurationWithStockProxy(got, names, "172.28.1.1:19447") == nil {
		t.Fatal("wrong approved endpoint")
	}
	for _, changed := range [][]byte{
		bytes.Replace(got, []byte("http://172.28.1.1"), []byte("http://172.28.1.2"), 1),
		bytes.Replace(got, []byte("http://172.28.1.1"), []byte("http://user:secret@172.28.1.1"), 1),
		bytes.Replace(got, []byte("[proxy]\n"), []byte("[proxy]\nno_proxy = \"*\"\n"), 1),
		bytes.Replace(got, []byte("[proxy]\n"), []byte("[proxy]\nno_proxy = \"api.github.com\"\n"), 1),
		bytes.Replace(got, []byte("environment_variables = []"), []byte("environment_variables = [\"HTTPS_PROXY=\"]"), 1),
		bytes.Replace(got, []byte("http://172.28.1.1"), []byte("https://172.28.1.1"), 1),
		append(append([]byte(nil), got...), []byte(section)...),
		bytes.Replace(got, []byte("[proxy]\n"), []byte("[proxy]\nca = \"/tmp/custom-ca\"\n"), 1),
		append([]byte("# alternate config\n"), got...),
	} {
		if ValidateManagedProviderConfigurationWithStockProxy(changed, names, approved) == nil {
			t.Fatal("proxy bypass accepted")
		}
	}
	if _, err := RenderManagedProviderConfigurationWithStockProxy(got, names, approved); err == nil {
		t.Fatal("adopted existing arbitrary config")
	}
}

func TestManagedStockProxyRejectURLAndNonPrivateAddress(t *testing.T) {
	base := []byte(managedStockConfiguration(strings.Repeat("a", 64), strings.Repeat("b", 32)))
	names := []string{"repo-one"}
	for _, endpoint := range []string{"", "127.0.0.1:19446", "0.0.0.0:19446", "169.254.1.1:19446", "8.8.8.8:19446", "100.64.1.1:19446", "224.0.0.1:19446", "10.2.1.1:0", "10.2.1.1:65536", "[::ffff:10.2.1.1]:19446", "[fc00::1]:19446", "localhost:19446", "http://10.2.1.1:19446", "user@10.2.1.1:19446", "10.2.1.1:19446/path", "10.2.1.1:19446?x", "10.2.1.1:019446", "10.02.1.1:19446", "10.2.1.1:19446 ", "10.2.1.1:19446\nno_proxy = \"*\""} {
		if _, err := RenderManagedProviderConfigurationWithStockProxy(base, names, endpoint); err == nil {
			t.Fatalf("renderer accepted %q", endpoint)
		}
		if ValidateManagedProviderConfigurationWithStockProxy(base, names, endpoint) == nil {
			t.Fatalf("validator accepted %q", endpoint)
		}
	}
	for _, endpoint := range []string{"10.2.1.1:19446", "172.16.1.1:19446", "192.168.1.1:19446"} {
		raw, err := RenderManagedProviderConfigurationWithStockProxy(base, names, endpoint)
		if err != nil || ValidateManagedProviderConfigurationWithStockProxy(raw, names, endpoint) != nil {
			t.Fatalf("private endpoint rejected %q: %v", endpoint, err)
		}
	}
}
