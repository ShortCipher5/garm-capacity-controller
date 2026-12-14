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
// extern int runtime_alias __attribute__((weak, alias("runtime_data")));
// main.c: extern int runtime_data, runtime_alias;
// int main(void) { return runtime_data != runtime_alias; }
// lib.map: libfixture.so.1 { global: runtime_data; runtime_alias; local: *; };
// cc -shared -fPIC -Wl,-soname,libfixture.so.1 -Wl,--version-script=lib.map -o libfixture.so.1 data.c
// cc -fno-pie -no-pie -o consumer main.c ./libfixture.so.1
// gzip with mtime=0, then base64-encode.
func TestVersionedCopyRelocationIsProviderImport(t *testing.T) {
	const lib = "libfixture.so.1"
	const symbol = "runtime_data"
	consumer := readCopyFixture(t, copyFixtureConsumer)
	provider := readCopyFixture(t, copyFixtureProvider)
	imports := consumer.imports[lib]
	if len(imports) != 2 {
		t.Fatalf("unexpected COPY imports: %+v", imports)
	}
	got := map[versionedSymbol]bool{}
	for _, imp := range imports {
		got[imp] = true
	}
	for _, name := range []string{symbol, "runtime_alias"} {
		if !got[versionedSymbol{name, lib, elf.STT_OBJECT}] {
			t.Fatalf("missing versioned COPY import: %s", name)
		}
		if _, exists := consumer.exports[lib][name]; exists {
			t.Fatal("copied import must not be an export")
		}
		if kind, exists := provider.exports[lib][name]; !exists || kind != elf.STT_OBJECT || !provider.defined[lib] {
			t.Fatal("the real ABI namespace, distinct from BASE, must provide both objects")
		}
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
	provider.exports[lib][symbol] = elf.STT_OBJECT
	provider.exportSizes[lib][symbol]--
	if versionsSatisfied(m, actual) {
		t.Fatal("provider smaller than copied object accepted")
	}
	provider.exportSizes[lib][symbol] += 2
	if versionsSatisfied(m, actual) {
		t.Fatal("provider larger than copied object accepted")
	}
	provider.exportSizes[lib][symbol]--
	if !versionsSatisfied(m, actual) {
		t.Fatal("restored exact provider rejected")
	}
	provider.runtimeExports = false
	actual[dst] = provider
	if versionsSatisfied(m, actual) {
		t.Fatal("provider with unverified runtime metadata accepted")
	}
	provider.runtimeExports = true
	actual[dst] = provider
	m.Files["lib/"+lib] = File{}
	actual["lib/"+lib] = elfVersions{defined: map[string]bool{lib: true}}
	if versionsSatisfied(m, actual) {
		t.Fatal("ambiguous candidate without copied object accepted")
	}
}

func readCopyFixture(t *testing.T, blob string) elfVersions {
	t.Helper()
	v, err := readVersions(bytes.NewReader(copyFixtureBytes(t, blob)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func copyFixtureBytes(t *testing.T, blob string) []byte {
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
	return b
}

func TestCopyProviderObjectExtent(t *testing.T) {
	f, err := elf.NewFile(bytes.NewReader(copyFixtureBytes(t, copyFixtureProvider)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	symbols, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, sym := range symbols {
		if sym.Name != "runtime_data" {
			continue
		}
		if !runtimeReadableObject(f, sym) {
			t.Fatal("fixture object must be readable")
		}
		provider := readCopyFixture(t, copyFixtureProvider)
		if provider.exportSizes["libfixture.so.1"][sym.Name] != sym.Size {
			t.Fatal("verified extent not reflected in provider evidence")
		}
		for name, change := range map[string]func(*elf.Symbol){
			"reserved section": func(s *elf.Symbol) { s.Section = elf.SHN_ABS },
			"outside section":  func(s *elf.Symbol) { sec := f.Sections[s.Section]; s.Value = sec.Addr + sec.Size },
			"section overrun":  func(s *elf.Symbol) { s.Size = f.Sections[s.Section].Size + 1 },
			"empty object":     func(s *elf.Symbol) { s.Size = 0 },
		} {
			t.Run(name, func(t *testing.T) {
				changed := sym
				change(&changed)
				if runtimeReadableObject(f, changed) {
					t.Fatal("unreadable extent accepted")
				}
			})
		}
		writable := f.Sections[sym.Section]
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && sym.Value >= p.Vaddr && sym.Value-p.Vaddr < p.Memsz {
				flags := p.Flags
				p.Flags &^= elf.PF_R
				if runtimeReadableObject(f, sym) {
					t.Fatal("unreadable LOAD accepted")
				}
				p.Flags = flags
				break
			}
		}
		// An allocated NOBITS object in a readable zero-fill tail is valid.
		bss := elf.Symbol{Section: sym.Section, Value: writable.Addr, Size: 4}
		load := &elf.Prog{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Vaddr: bss.Value, Memsz: 4, Flags: elf.PF_R}}
		zero := &elf.Section{SectionHeader: elf.SectionHeader{Type: elf.SHT_NOBITS, Flags: elf.SHF_ALLOC, Addr: bss.Value, Size: 4}}
		sections := append([]*elf.Section(nil), f.Sections...)
		sections[bss.Section] = zero
		f0 := &elf.File{Sections: sections, Progs: []*elf.Prog{load}}
		if !runtimeReadableObject(f0, bss) {
			t.Fatal("legitimate zero-filled source rejected")
		}
		return
	}
	t.Fatal("missing provider object fixture")
}

func TestCopyRelocationEvidenceRejectsHiddenIndexedTarget(t *testing.T) {
	f, err := elf.NewFile(bytes.NewReader(copyFixtureBytes(t, copyFixtureConsumer)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	symbols, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	indices, err := f.SectionByType(elf.SHT_GNU_VERSYM).Data()
	if err != nil {
		t.Fatal(err)
	}
	needs, err := f.DynamicVersionNeeds()
	if err != nil {
		t.Fatal(err)
	}
	index := make(map[uint16]providerVersion)
	for _, n := range needs {
		for _, v := range n.Needs {
			index[v.Index] = providerVersion{n.Name, v.Dep}
		}
	}
	if _, err := readCopyRelocations(f, symbols, indices, len(needs), index); err != nil {
		t.Fatalf("valid relocation fixture: %v", err)
	}
	for i := range symbols {
		if symbols[i].Name == "runtime_data" {
			symbols[i].Other = byte(elf.STV_HIDDEN)
			if _, err := readCopyRelocations(f, symbols, indices, len(needs), index); err == nil {
				t.Fatal("hidden indexed target must never anchor alias evidence")
			}
			return
		}
	}
	t.Fatal("missing indexed COPY target")
}

func TestVersionedCopyRejectsInconsistentRuntimeEvidence(t *testing.T) {
	good := copyFixtureBytes(t, copyFixtureConsumer)
	f, err := elf.NewFile(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	order := f.ByteOrder
	tags, err := readRuntimeDynamic(f)
	if err != nil || len(tags[elf.DT_RELA]) != 1 {
		t.Fatalf("invalid fixture: %v", err)
	}
	var rel *elf.Section
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_RELA && sec.Addr == tags[elf.DT_RELA][0] {
			rel = sec
			break
		}
	}
	if rel == nil {
		t.Fatal("fixture has no active relocation section")
	}
	relOffset := -1
	for i := int(rel.Offset); i < int(rel.Offset+rel.Size); i += 24 {
		if uint32(order.Uint64(good[i+8:])) == uint32(elf.R_X86_64_COPY) {
			relOffset = i
			break
		}
	}
	if relOffset < 0 {
		t.Fatal("fixture has no COPY")
	}
	dynamic := f.SectionByType(elf.SHT_DYNAMIC)
	tagOffset := func(want elf.DynTag) int {
		t.Helper()
		for i := int(dynamic.Offset); i < int(dynamic.Offset+dynamic.Size); i += 16 {
			if elf.DynTag(order.Uint64(good[i:])) == want {
				return i
			}
		}
		t.Fatalf("fixture lacks %v", want)
		return -1
	}
	for name, mutate := range map[string]func([]byte){
		"no COPY": func(b []byte) {
			value := order.Uint64(b[relOffset+8:])
			order.PutUint64(b[relOffset+8:], value&^0xffffffff)
		},
		"wrong destination": func(b []byte) {
			order.PutUint64(b[relOffset:], order.Uint64(b[relOffset:])+1)
		},
		"wrong COPY symbol index": func(b []byte) {
			order.PutUint64(b[relOffset+8:], uint64(elf.R_X86_64_COPY))
		},
		"wrong version record count": func(b []byte) {
			i := tagOffset(elf.DT_VERNEEDNUM)
			order.PutUint64(b[i+8:], order.Uint64(b[i+8:])+1)
		},
		"wrong loader string bounds": func(b []byte) {
			i := tagOffset(elf.DT_STRSZ)
			order.PutUint64(b[i+8:], order.Uint64(b[i+8:])-1)
		},
		"COPY covered by relative prefix": func(b []byte) {
			i := tagOffset(elf.DT_DEBUG)
			order.PutUint64(b[i:], uint64(elf.DT_RELACOUNT))
			order.PutUint64(b[i+8:], uint64((relOffset-int(rel.Offset))/24+1))
		},
		"truncated version aux chain": func(b []byte) {
			off := f.SectionByType(elf.SHT_GNU_VERNEED).Offset
			count := order.Uint16(b[off+2:])
			order.PutUint16(b[off+2:], count+1)
		},
		"invalid requested version hash": func(b []byte) {
			off := f.SectionByType(elf.SHT_GNU_VERNEED).Offset
			aux := order.Uint32(b[off+8:])
			order.PutUint32(b[off+uint64(aux):], 0)
		},
		"required entries after terminator": func(b []byte) {
			order.PutUint64(b[tagOffset(elf.DT_STRTAB):], uint64(elf.DT_NULL))
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := bytes.Clone(good)
			mutate(input)
			if _, err := readVersions(bytes.NewReader(input)); err == nil {
				t.Fatal("inconsistent COPY metadata must be rejected")
			}
		})
	}
}

const copyFixtureConsumer = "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" +
	"vQb/Py+wlPxQPQAA"

const copyFixtureProvider = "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"
