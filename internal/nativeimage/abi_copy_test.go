package nativeimage

import (
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/base64"
	"io"
	"testing"
)

// Inert ELF inputs, never executed. Reproduce on Linux amd64 using GNU ld:
// data.c: int runtime_data = 17;
// main.c: extern int runtime_data; int main(void) { return runtime_data != 17; }
// lib.map: libfixture.so.1 { global: runtime_data; local: *; };
// cc -shared -fPIC -Wl,-soname,libfixture.so.1 -Wl,--version-script=lib.map -o libfixture.so.1 data.c
// cc -fno-pie -no-pie -o consumer main.c ./libfixture.so.1
// gzip with mtime=0, then base64-encode.
func TestVersionedCopyRelocationIsProviderImport(t *testing.T) {
	const lib = "libfixture.so.1"
	const symbol = "runtime_data"
	consumer := readCopyFixture(t, copyFixtureConsumer)
	provider := readCopyFixture(t, copyFixtureProvider)
	imports := consumer.imports[lib]
	if len(imports) != 1 || imports[0] != (versionedSymbol{symbol, lib, elf.STT_OBJECT}) {
		t.Fatalf("unexpected COPY imports: %+v", imports)
	}
	if _, exists := consumer.exports[lib][symbol]; exists {
		t.Fatal("copied import must not be an export")
	}
	if kind, exists := provider.exports[lib][symbol]; !exists || kind != elf.STT_OBJECT || !provider.defined[lib] {
		t.Fatal("the real ABI namespace, distinct from BASE, must provide the object")
	}
	// The compiler emits unrelated libc imports; this isolates the fixture edge.
	consumer.needed = map[string][]string{lib: {lib}}
	consumer.imports = map[string][]versionedSymbol{lib: imports}
	dst := "usr/lib/" + lib
	m := Manifest{Files: map[string]File{dst: {}}}
	actual := map[string]elfVersions{"consumer": consumer, dst: provider}
	if !versionsSatisfied(m, actual) {
		t.Fatal("expected real provider to satisfy COPY")
	}
	delete(actual, dst)
	if versionsSatisfied(m, actual) {
		t.Fatal("missing provider accepted")
	}
	actual[dst] = provider
	delete(provider.exports[lib], symbol)
	if versionsSatisfied(m, actual) {
		t.Fatal("version label without copied object accepted")
	}
	provider.exports[lib][symbol] = elf.STT_FUNC
	if versionsSatisfied(m, actual) {
		t.Fatal("non-object provider accepted")
	}
}

func readCopyFixture(t *testing.T, blob string) elfVersions {
	t.Helper()
	compressed, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	b, err := io.ReadAll(io.LimitReader(zr, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	v, err := readVersions(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const copyFixtureConsumer = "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"

const copyFixtureProvider = "H4sIAAAAAAACA+1bX2gcRRifvT/1Yq/JxVZsbWlSUGyw3V7/YSqmvfSSdAtJ/5lA+yDD3u1ecuXutuzN1URQC0EwlEJRRATB16Av" +
	"ASvUB9EaKVXz0BaEPvbB0ghSItJSte05uzvf3exkNyn4oMj8jr3ffN/MN/93Zh++7+3+wYGIoiBAFO1FTQmhDOOLu3hdN0rQ/3Vo" +
	"rVs2hsJxPOZnlPLIsYtzsshxxc+8nVtVJ9MLDM00+sTZraDPZtWTN+/188+snXmhvQiz62Z23Xv9fF7xc4JrPwYVBPBzyM/Q36O3" +
	"iLECPT5g2o5Ru9gS47uh+Fnh2l3jrjtCBw6NoNt/WdP9fR/WZn4cmRuY2nn63sYth6HbcW4ek2e8HsdZPdezd1+ZPZ/vCevnALdU" +
	"PLaE6FMheiVEn6NPO/qtLupHXP1qlMgI+wLj0bJVwVWi2wRjhA8OD2HDtM3RYpWY9vBQtmRVzGE9VzK9vOAcnB/XcaFY0UvFN0xk" +
	"1yqkWDaxoRMdlYq5QnGc1GxTrVrqdrfv3i9Cf5De1PWFO/8b2BhgjBEuD3F5sJ6wzxbYBkgL+pmU/wVOCC/0lX0er+D2goOrnD7C" +
	"6W9w+iinv8npY0hCQkJCQkJCQkJC4r8MbfLXhHY2/tM2mnznGxKpX9Umv0vMNvLru3+gWfXn5+h/W0eGpt6jqcL5hv25nu8d23Px" +
	"bx3ac588Tat7i1XXUr/Z1nHGKTfLmJb/yC2/26lH63qkTS1ol+7s0y7dj2rKZe3aI7KGVrCbVZCo3yy0dfQ17X9v2/jnmZ6jNBvV" +
	"XhzRJnsiTlKbukWS2tkelQrzJ+r1+rxB/y7Hu6isvEZtffa/vE4zYey+0UpISEhISEhISEhISEhISEhISEhISEhISEhISEj8/wF+" +
	"puBX2sr04JeahIIsfxUTHzB5HZPBf3U9k8Ev9VnG4Me6Qci/+6huufbMKRX8ju8zGXymjzD5SSbbjFcyXssYfFjnmf/qE0yeifrb" +
	"nWbcItg/qHv9GWflHzIZfGYXmHyS5f/B5Oi/tH7gr74IGY/a6XMgm325c3OfmSvqlc7tu9Qdanrr9j1dLLl0/Z5f/mL/66Q7JytR" +
	"JuXXtzL9KUG/ielnBP1LbhtrUDLTbM9B1k23NfYN4CSrZ0Go57RbvrWxDwEfhPQ/bFwfu3mrAp3Rg8p/6pZPLVqHz139apTK+PVf" +
	"Mz0S9HPuuBJNx3+G664+2XjfADfcep5q7HPAHRTsR/8QBfvRr1KCy78Qos8qwX73R0LKo7xNqqRWKKh51HTDx6SM8467fRVhbFh4" +
	"tGTl9BI2iGVXsV4bR3mrfKpkEtOg+zOwhOOcX8S6besT2KwQewIVbN1x0a+VyxPUhJMwLUl8RR0/ftofjAeO9Q714/5DfU6kQN+J" +
	"Q71DB7NUPTyUBSU2qhYe0yuGExXgVITclhE+MHh4f+8gPjww8Gr/MB7u3T/Yj8W4ATFUYImAgyXCFHzRB0J4A1KrE2Wi5ygT2+Mx" +
	"SFUsYqqjlZqaqxVLxtaigVxpTK+OIdWYqFBLj4nt5Zw27WrRqvgETK1ss6Q7BZHqToB6qkTUUYsmiDlO/935UM0xb869Qt50e3mQ" +
	"pjXo5WIeObZOHVTjjEjNVatIpQtepovzj8/D9ezMb8Q4hMTnNN9pP5wwm3v0TAczuJcaLNwzCfE8ZndSRLi3gKe5dhXOfi13bEc5" +
	"e7gHge2Ac4yHRp8613+4p4Bbhf6LYUwj7M4DGe5B4G6u/5GA8RtcHn/vAk+HzB+Mv4KasUj8dwfwM8us30XBvjPlZ+EYXRSmRgT7" +
	"dMrP4ngTAr8p2MP9CPxlSPuAScEezn3glmXGP4UgzggmwM+xkP4D3md7JCp810H82XLj/4Q+bZw93N/px7T/DPljkRpxecwe4vFi" +
	"gh3M4zgbP9hDPNSVbf7pCGv/gmAP9+v8Nv8+DbP/SrBv3PNp4Xs6ZP5nmQ7s4bsomQ5eP/H9v8J04mcd2HeE2PMcCThX08z+eKT5" +
	"Hq4OeH9bQr6F393hMVaW7n97iP3tnR5fW2b8fwNyNoeY+DoAAA=="
