package nativeimage

import (
	"debug/elf"
	"io"
)

// elfVersions is sampled from the same hash-verified ELF descriptor as the
// ordinary inventory. This verifies declared GNU versions and mandatory
// versioned symbol names/types, not unversioned lookup/interposition, loader
// execution, symbol semantics or complete application ABI behavior.
type elfVersions struct {
	defined map[string]bool
	needed  map[string][]string
	imports map[string][]versionedSymbol
	exports map[string]map[string]elf.SymType
}

type versionedSymbol struct {
	name, version string
	kind          elf.SymType
}

func readVersions(r io.ReaderAt) (elfVersions, error) {
	f, e := elf.NewFile(r)
	if e != nil {
		return elfVersions{}, ErrImage
	}
	defer f.Close()
	if f.SectionByType(elf.SHT_DYNSYM) == nil && (f.SectionByType(elf.SHT_GNU_VERNEED) != nil || f.SectionByType(elf.SHT_GNU_VERDEF) != nil || f.SectionByType(elf.SHT_GNU_VERSYM) != nil) {
		return elfVersions{}, ErrImage
	}
	out := elfVersions{defined: map[string]bool{}, needed: map[string][]string{}, imports: map[string][]versionedSymbol{}, exports: map[string]map[string]elf.SymType{}}
	definitionIndex := map[uint16]string{}
	type providerVersion struct{ lib, ver string }
	neededIndex := map[uint16]providerVersion{}
	if f.SectionByType(elf.SHT_GNU_VERDEF) != nil {
		defs, e := f.DynamicVersions()
		if e != nil || len(defs) == 0 {
			return elfVersions{}, ErrImage
		}
		baseSeen := false
		for _, d := range defs {
			if d.Flags&elf.VER_FLG_BASE != 0 {
				if baseSeen || d.Index != 1 || d.Name == "" {
					return elfVersions{}, ErrImage
				}
				baseSeen = true
				continue
			}
			if d.Index <= 1 || definitionIndex[d.Index] != "" || d.Name == "" || out.defined[d.Name] {
				return elfVersions{}, ErrImage
			}
			definitionIndex[d.Index] = d.Name
			out.defined[d.Name] = true
		}
	}
	if f.SectionByType(elf.SHT_GNU_VERNEED) != nil {
		needs, e := f.DynamicVersionNeeds()
		if e != nil || len(needs) == 0 {
			return elfVersions{}, ErrImage
		}
		for _, n := range needs {
			if n.Name == "" || len(n.Needs) == 0 || out.needed[n.Name] != nil {
				return elfVersions{}, ErrImage
			}
			for _, v := range n.Needs {
				if v.Dep == "" || v.Index <= 1 || neededIndex[v.Index].ver != "" || definitionIndex[v.Index] != "" {
					return elfVersions{}, ErrImage
				}
				neededIndex[v.Index] = providerVersion{n.Name, v.Dep}
				out.needed[n.Name] = append(out.needed[n.Name], v.Dep)
			}
		}
	}
	if f.SectionByType(elf.SHT_DYNSYM) != nil {
		symbols, err := f.DynamicSymbols()
		if err != nil {
			return elfVersions{}, ErrImage
		}
		var indices []byte
		if table := f.SectionByType(elf.SHT_GNU_VERSYM); table != nil {
			indices, err = table.Data()
			// One entry per dynamic symbol, including the skipped null entry.
			if err != nil || table.Entsize != 2 || len(indices)/2 != len(symbols)+1 || len(indices)%2 != 0 {
				return elfVersions{}, ErrImage
			}
		} else if len(out.needed) != 0 {
			return elfVersions{}, ErrImage
		}
		var copies map[copyRelocation]bool
		for i, sym := range symbols {
			var index uint16
			if indices != nil {
				index = f.ByteOrder.Uint16(indices[2*(i+1):]) & 0x7fff
				// debug/elf deliberately returns an empty version for an
				// unresolved index. Do not treat malformed version metadata
				// as an unversioned import and silently skip its contract.
				if index > 1 && (!sym.HasVersion || sym.Version == "") {
					return elfVersions{}, ErrImage
				}
			}
			if sym.Name == "" {
				continue
			}
			bind, kind := elf.ST_BIND(sym.Info), elf.ST_TYPE(sym.Info)
			if sym.Section == elf.SHN_UNDEF {
				// Optional weak imports may legitimately remain unresolved.
				// Unversioned lookup/interposition needs a complete loader model.
				if bind == elf.STB_GLOBAL && sym.Version != "" {
					if sym.Library == "" || out.needed[sym.Library] == nil {
						return elfVersions{}, ErrImage
					}
					out.imports[sym.Library] = append(out.imports[sym.Library], versionedSymbol{sym.Name, sym.Version, kind})
				}
				continue
			}
			// GNU ELF binding 10 is STB_GNU_UNIQUE (not named by debug/elf).
			visibility := elf.ST_VISIBILITY(sym.Other)
			if sym.Version == "" || (bind != elf.STB_GLOBAL && bind != elf.STB_WEAK && bind != elf.SymBind(10)) || (visibility != elf.STV_DEFAULT && visibility != elf.STV_PROTECTED) {
				continue
			}
			if definitionIndex[index] != sym.Version {
				need, ok := neededIndex[index]
				if !ok || kind != elf.STT_OBJECT || need.lib != sym.Library || need.ver != sym.Version {
					return elfVersions{}, ErrImage
				}
				if copies == nil {
					copies, err = readCopyRelocations(f, symbols, indices)
					if err != nil {
						return elfVersions{}, err
					}
				}
				if !copies[copyRelocation{sym.Value, sym.Size, sym.Section, index, sym.Library, sym.Version}] {
					return elfVersions{}, ErrImage
				}
				// A copied object or same-location alias still requires a provider.
				out.imports[sym.Library] = append(out.imports[sym.Library], versionedSymbol{sym.Name, sym.Version, kind})
				continue
			}
			if out.exports[sym.Version] == nil {
				out.exports[sym.Version] = map[string]elf.SymType{}
			}
			if prior, exists := out.exports[sym.Version][sym.Name]; exists && prior != kind {
				return elfVersions{}, ErrImage
			}
			out.exports[sym.Version][sym.Name] = kind
		}
	}
	return out, nil
}

type copyRelocation struct {
	address, size    uint64
	section          elf.SectionIndex
	versionIndex     uint16
	library, version string
}

func runtimeFileRange(f *elf.File, addr, size, off uint64) bool {
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || addr < p.Vaddr {
			continue
		}
		delta := addr - p.Vaddr
		if delta > p.Filesz || size > p.Filesz-delta {
			continue
		}
		if off < p.Off || off-p.Off != delta {
			return false
		}
		n++
	}
	return n == 1
}
func readCopyRelocations(f *elf.File, symbols []elf.Symbol, indices []byte) (map[copyRelocation]bool, error) {
	result := map[copyRelocation]bool{}
	if indices == nil || f.Class != elf.ELFCLASS64 || !runtimeDynamicTable(f) ||
		!runtimeVersionTable(f, elf.SHT_GNU_VERSYM, elf.DT_VERSYM) || !runtimeVersionTable(f, elf.SHT_GNU_VERNEED, elf.DT_VERNEED) {
		return nil, ErrImage
	}
	if f.Machine != elf.EM_X86_64 || f.Data != elf.ELFDATA2LSB {
		return nil, ErrImage
	}
	want := uint32(elf.R_X86_64_COPY)
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil, ErrImage
	}
	isExecutable := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			isExecutable = true
		}
	}
	rela, e := f.DynValue(elf.DT_RELA)
	if e != nil {
		return nil, e
	}
	sizes, e := f.DynValue(elf.DT_RELASZ)
	if e != nil {
		return nil, e
	}
	ents, e := f.DynValue(elf.DT_RELAENT)
	if e != nil {
		return nil, e
	}
	symtab, e := f.DynValue(elf.DT_SYMTAB)
	if e != nil {
		return nil, e
	}
	syment, e := f.DynValue(elf.DT_SYMENT)
	if e != nil {
		return nil, e
	}
	if len(rela) == 0 && len(sizes) == 0 {
		return result, nil
	}
	if len(rela) != 1 || len(sizes) != 1 || len(ents) != 1 || ents[0] != 24 || len(symtab) != 1 || len(syment) != 1 || syment[0] != 24 || sizes[0] > 16<<20 || sizes[0]%24 != 0 {
		return nil, ErrImage
	}
	if sizes[0] == 0 {
		return result, nil
	}
	matched := false
	targets := map[uint64]bool{}
	for _, r := range f.Sections {
		if r.Type != elf.SHT_RELA || r.Link >= uint32(len(f.Sections)) || f.Sections[r.Link].Type != elf.SHT_DYNSYM {
			continue
		}
		if r.Addr != rela[0] || r.Size != sizes[0] {
			continue
		}
		syms := f.Sections[r.Link]
		if matched || r.Entsize != 24 || r.Flags&elf.SHF_ALLOC == 0 || syms.Addr != symtab[0] || syms.Entsize != 24 ||
			syms.Size != uint64(len(symbols)+1)*24 || !runtimeFileRange(f, r.Addr, r.Size, r.Offset) ||
			!runtimeFileRange(f, syms.Addr, syms.Size, syms.Offset) {
			return nil, ErrImage
		}
		matched = true
		b, e := r.Data()
		if e != nil {
			return nil, e
		}
		for i := 0; i < len(b); i += 24 {
			off, info := f.ByteOrder.Uint64(b[i:]), f.ByteOrder.Uint64(b[i+8:])
			if uint32(info) != want {
				continue
			}
			j := uint32(info >> 32)
			if !isExecutable || j == 0 || j > uint32(len(symbols)) || f.ByteOrder.Uint64(b[i+16:]) != 0 {
				return nil, ErrImage
			}
			if targets[off] {
				return nil, ErrImage
			}
			targets[off] = true
			sym := symbols[j-1]
			if elf.ST_TYPE(sym.Info) != elf.STT_OBJECT || sym.Section == elf.SHN_UNDEF || int(sym.Section) >= len(f.Sections) || sym.Value != off || sym.Size == 0 {
				return nil, ErrImage
			}
			sec := f.Sections[sym.Section]
			if sec.Flags&(elf.SHF_ALLOC|elf.SHF_WRITE) != (elf.SHF_ALLOC|elf.SHF_WRITE) || off < sec.Addr || off-sec.Addr > sec.Size || sym.Size > sec.Size-(off-sec.Addr) {
				return nil, ErrImage
			}
			if !runtimeWritableRange(f, off, sym.Size) {
				return nil, ErrImage
			}
			v := f.ByteOrder.Uint16(indices[2*j:]) & 0x7fff
			if v <= 1 || sym.Library == "" || sym.Version == "" {
				continue
			}
			result[copyRelocation{off, sym.Size, sym.Section, v, sym.Library, sym.Version}] = true
		}
	}
	if !matched {
		return nil, ErrImage
	}
	return result, nil
}

// Keep section-based analysis tied to the bytes the loader will use.
func runtimeVersionTable(f *elf.File, typ elf.SectionType, tag elf.DynTag) bool {
	sec := f.SectionByType(typ)
	if sec == nil || sec.Size == 0 || sec.Size > 16<<20 {
		return false
	}
	v, err := f.DynValue(tag)
	return err == nil && len(v) == 1 && v[0] == sec.Addr &&
		runtimeFileRange(f, sec.Addr, sec.Size, sec.Offset)
}

func runtimeDynamicTable(f *elf.File) bool {
	sec := f.SectionByType(elf.SHT_DYNAMIC)
	if sec == nil || sec.Size == 0 || sec.Size > 1<<20 || sec.Entsize != 16 || sec.Size%16 != 0 || !runtimeFileRange(f, sec.Addr, sec.Size, sec.Offset) {
		return false
	}
	n := 0
	for _, p := range f.Progs {
		if p.Type == elf.PT_DYNAMIC {
			if p.Vaddr != sec.Addr || p.Off != sec.Offset || p.Filesz != sec.Size {
				return false
			}
			n++
		}
	}
	return n == 1
}
func runtimeWritableRange(f *elf.File, addr, size uint64) bool {
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || addr < p.Vaddr {
			continue
		}
		delta := addr - p.Vaddr
		if delta > p.Memsz || size > p.Memsz-delta {
			continue
		}
		if p.Flags&elf.PF_W == 0 {
			return false
		}
		n++
	}
	return n == 1
}

func versionsSatisfied(m Manifest, actual map[string]elfVersions) bool {
	for _, v := range actual {
		for lib, needs := range v.needed {
			candidates := map[string]bool{}
			for p := range m.Files {
				if libraryCandidate(p, lib, m.Architecture) {
					candidates[p] = true
				}
			}
			for p := range m.Links {
				if libraryCandidate(p, lib, m.Architecture) {
					r, e := m.resolve(p)
					if e != nil {
						return false
					}
					candidates[r] = true
				}
			}
			if len(candidates) == 0 {
				return false
			}
			// Every possible loader candidate must satisfy the requirement. We do not
			// guess a search order that could select an older duplicate library.
			for p := range candidates {
				provider, ok := actual[p]
				if !ok {
					return false
				}
				for _, need := range needs {
					if !provider.defined[need] {
						return false
					}
				}
				for _, need := range v.imports[lib] {
					kind, ok := provider.exports[need.version][need.name]
					if !ok || !symbolTypeMatches(need.kind, kind) {
						return false
					}
				}
			}
		}
	}
	return true
}

// GNU indirect functions satisfy function imports; other incompatible types
// (notably TLS versus ordinary objects) do not. This is not a calling ABI proof.
func symbolTypeMatches(want, have elf.SymType) bool {
	return want == elf.STT_NOTYPE || want == have || want == elf.STT_FUNC && have == elf.STT_GNU_IFUNC
}
