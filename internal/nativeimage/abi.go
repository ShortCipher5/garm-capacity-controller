package nativeimage

import (
	"bytes"
	"debug/elf"
	"io"
)

// elfVersions is sampled from the same hash-verified ELF descriptor as the
// ordinary inventory. This verifies declared GNU versions and mandatory
// versioned symbol names/types, not unversioned lookup/interposition, loader
// execution, symbol semantics or complete application ABI behavior.
type elfVersions struct {
	defined        map[string]bool
	needed         map[string][]string
	imports        map[string][]versionedSymbol
	exports        map[string]map[string]elf.SymType
	copySizes      map[string]map[versionedSymbol]uint64
	exportSizes    map[string]map[string]uint64
	runtimeExports bool
}

type versionedSymbol struct {
	name, version string
	kind          elf.SymType
}

type providerVersion struct{ lib, ver string }

func readVersions(r io.ReaderAt) (elfVersions, error) {
	f, e := elf.NewFile(r)
	if e != nil {
		return elfVersions{}, ErrImage
	}
	defer f.Close()
	if f.SectionByType(elf.SHT_DYNSYM) == nil && (f.SectionByType(elf.SHT_GNU_VERNEED) != nil || f.SectionByType(elf.SHT_GNU_VERDEF) != nil || f.SectionByType(elf.SHT_GNU_VERSYM) != nil) {
		return elfVersions{}, ErrImage
	}
	out := elfVersions{defined: map[string]bool{}, needed: map[string][]string{}, imports: map[string][]versionedSymbol{}, exports: map[string]map[string]elf.SymType{}, copySizes: map[string]map[versionedSymbol]uint64{}, exportSizes: map[string]map[string]uint64{}}
	definitionIndex := map[uint16]string{}
	var definitionCount int
	neededIndex := map[uint16]providerVersion{}
	if f.SectionByType(elf.SHT_GNU_VERDEF) != nil {
		defs, e := f.DynamicVersions()
		if e != nil || len(defs) == 0 {
			return elfVersions{}, ErrImage
		}
		definitionCount = len(defs)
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
		if definitionCount > 0 {
			out.runtimeExports = runtimeProviderVersions(f, len(symbols), definitionCount)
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
					copies, err = readCopyRelocations(f, symbols, indices, len(out.needed), neededIndex)
					if err != nil {
						return elfVersions{}, err
					}
				}
				if !copies[copyRelocation{sym.Value, sym.Size, sym.Section, index, sym.Library, sym.Version}] {
					return elfVersions{}, ErrImage
				}
				// A copied object or same-location alias still requires a provider.
				needSymbol := versionedSymbol{sym.Name, sym.Version, kind}
				if out.copySizes[sym.Library] == nil {
					out.copySizes[sym.Library] = map[versionedSymbol]uint64{}
				}
				if prev := out.copySizes[sym.Library][needSymbol]; prev != 0 && prev != sym.Size {
					return elfVersions{}, ErrImage
				}
				out.copySizes[sym.Library][needSymbol] = sym.Size
				out.imports[sym.Library] = append(out.imports[sym.Library], needSymbol)
				continue
			}
			if out.exports[sym.Version] == nil {
				out.exports[sym.Version] = map[string]elf.SymType{}
				out.exportSizes[sym.Version] = map[string]uint64{}
			}
			prior, exists := out.exports[sym.Version][sym.Name]
			if exists && prior != kind {
				return elfVersions{}, ErrImage
			}
			out.exports[sym.Version][sym.Name] = kind
			var readableSize uint64
			if out.runtimeExports && kind == elf.STT_OBJECT && runtimeReadableObject(f, sym) {
				readableSize = sym.Size
			}
			if exists && out.exportSizes[sym.Version][sym.Name] != readableSize {
				// Ambiguous extents cannot satisfy COPY; retain the original
				// symbol-kind evidence for ordinary versioned imports.
				readableSize = 0
			}
			out.exportSizes[sym.Version][sym.Name] = readableSize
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
func readCopyRelocations(f *elf.File, symbols []elf.Symbol, indices []byte, needCount int, neededIndex map[uint16]providerVersion) (map[copyRelocation]bool, error) {
	result := map[copyRelocation]bool{}
	dynamic, err := readRuntimeDynamic(f)
	if indices == nil || f.Class != elf.ELFCLASS64 || err != nil ||
		!runtimeVersionTable(f, elf.SHT_GNU_VERSYM, dynamic[elf.DT_VERSYM]) || !runtimeVersionTable(f, elf.SHT_GNU_VERNEED, dynamic[elf.DT_VERNEED]) {
		return nil, ErrImage
	}
	dynsym := f.SectionByType(elf.SHT_DYNSYM)
	versym := f.SectionByType(elf.SHT_GNU_VERSYM)
	verneed := f.SectionByType(elf.SHT_GNU_VERNEED)
	if dynsym == nil || versym.Link >= uint32(len(f.Sections)) || f.Sections[versym.Link] != dynsym ||
		dynsym.Link >= uint32(len(f.Sections)) || verneed.Link != dynsym.Link ||
		!runtimeStringTable(f, f.Sections[dynsym.Link], dynamic[elf.DT_STRTAB], dynamic[elf.DT_STRSZ]) {
		return nil, ErrImage
	}
	count := dynamic[elf.DT_VERNEEDNUM]
	if len(count) != 1 || count[0] != uint64(needCount) || count[0] != uint64(verneed.Info) || !runtimeVersionNeeds(f, verneed, f.Sections[dynsym.Link], dynamic[elf.DT_NEEDED], needCount) {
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
	rela := dynamic[elf.DT_RELA]
	sizes := dynamic[elf.DT_RELASZ]
	ents := dynamic[elf.DT_RELAENT]
	symtab := dynamic[elf.DT_SYMTAB]
	syment := dynamic[elf.DT_SYMENT]
	if len(rela) == 0 && len(sizes) == 0 {
		return result, nil
	}
	if len(rela) != 1 || len(sizes) != 1 || len(ents) != 1 || ents[0] != 24 || len(symtab) != 1 || len(syment) != 1 || syment[0] != 24 || sizes[0] > 16<<20 || sizes[0]%24 != 0 {
		return nil, ErrImage
	}
	if sizes[0] == 0 {
		return result, nil
	}
	var relativeCount uint64
	if count := dynamic[elf.DT_RELACOUNT]; len(count) != 0 {
		if len(count) != 1 || count[0] > sizes[0]/24 {
			return nil, ErrImage
		}
		relativeCount = count[0]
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
		if matched || syms != dynsym || r.Entsize != 24 || r.Flags&elf.SHF_ALLOC == 0 || syms.Addr != symtab[0] || syms.Entsize != 24 ||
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
			if uint64(i/24) < relativeCount {
				if uint32(info) != uint32(elf.R_X86_64_RELATIVE) || info>>32 != 0 {
					return nil, ErrImage
				}
				continue
			}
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
			if v <= 1 {
				continue
			}
			bind, visibility := elf.ST_BIND(sym.Info), elf.ST_VISIBILITY(sym.Other)
			need, ok := neededIndex[v]
			if !ok || sym.Name == "" || sym.Library != need.lib || sym.Version != need.ver ||
				(bind != elf.STB_GLOBAL && bind != elf.STB_WEAK) ||
				(visibility != elf.STV_DEFAULT && visibility != elf.STV_PROTECTED) {
				return nil, ErrImage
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
func runtimeVersionTable(f *elf.File, typ elf.SectionType, address []uint64) bool {
	sec := f.SectionByType(typ)
	if sec == nil || sec.Size == 0 || sec.Size > 16<<20 {
		return false
	}
	return len(address) == 1 && address[0] == sec.Addr &&
		runtimeFileRange(f, sec.Addr, sec.Size, sec.Offset)
}

// For COPY providers, only trust sizes from the actual loader-facing
// symbol, version, and string tables. Ordinary ABI checks remain unchanged.
func runtimeProviderVersions(f *elf.File, symbolCount, definitionCount int) bool {
	dynamic, err := readRuntimeDynamic(f)
	if err != nil {
		return false
	}
	dynsym := f.SectionByType(elf.SHT_DYNSYM)
	versym := f.SectionByType(elf.SHT_GNU_VERSYM)
	verdef := f.SectionByType(elf.SHT_GNU_VERDEF)
	symEnt, versions := dynamic[elf.DT_SYMENT], dynamic[elf.DT_VERDEFNUM]
	if dynsym == nil || versym == nil || verdef == nil ||
		len(symEnt) != 1 || symEnt[0] != 24 || dynsym.Entsize != 24 || dynsym.Size != uint64(symbolCount+1)*24 ||
		len(versions) != 1 || versions[0] != uint64(definitionCount) || versions[0] != uint64(verdef.Info) ||
		versym.Link >= uint32(len(f.Sections)) || f.Sections[versym.Link] != dynsym ||
		dynsym.Link >= uint32(len(f.Sections)) || verdef.Link != dynsym.Link ||
		!runtimeVersionTable(f, elf.SHT_DYNSYM, dynamic[elf.DT_SYMTAB]) ||
		!runtimeVersionTable(f, elf.SHT_GNU_VERSYM, dynamic[elf.DT_VERSYM]) ||
		!runtimeVersionTable(f, elf.SHT_GNU_VERDEF, dynamic[elf.DT_VERDEF]) {
		return false
	}
	strSec := f.Sections[dynsym.Link]
	if !runtimeStringTable(f, strSec, dynamic[elf.DT_STRTAB], dynamic[elf.DT_STRSZ]) {
		return false
	}
	str, err := strSec.Data()
	if err != nil || uint64(len(str)) != strSec.Size {
		return false
	}
	b, err := verdef.Data()
	if err != nil || uint64(len(b)) != verdef.Size || definitionCount > len(b)/20 {
		return false
	}
	order := f.ByteOrder
	for i, off := 0, 0; i < definitionCount; i++ {
		if off > len(b)-20 {
			return false
		}
		record := b[off : off+20]
		count := int(order.Uint16(record[6:]))
		aux, next := int(order.Uint32(record[12:])), int(order.Uint32(record[16:]))
		limit := len(b) - off
		if order.Uint16(record) != 1 || count == 0 || aux < 20 || aux%4 != 0 ||
			(i == definitionCount-1) != (next == 0) {
			return false
		}
		if next != 0 {
			if next < 28 || next%4 != 0 || next > limit {
				return false
			}
			limit = next
		}
		for j := 0; j < count; j++ {
			if aux > limit-8 {
				return false
			}
			entry := b[off+aux : off+aux+8]
			nameOff, step := uint64(order.Uint32(entry)), int(order.Uint32(entry[4:]))
			if nameOff >= uint64(len(str)) || (j == count-1) != (step == 0) {
				return false
			}
			label := str[nameOff:]
			end := bytes.IndexByte(label, 0)
			if end <= 0 || (j == 0 && order.Uint32(record[8:]) != elfVersionHash(label[:end])) {
				return false
			}
			if step != 0 && (step < 8 || step%4 != 0 || step > limit-aux) {
				return false
			}
			aux += step
		}
		off += next
	}
	return true
}

// Validate the complete version-need chain as consumed by the loader;
// an abbreviated or overlapping section must not supply COPY provenance.
func runtimeVersionNeeds(f *elf.File, sec, strings *elf.Section, needed []uint64, count int) bool {
	b, err := sec.Data()
	if err != nil || uint64(len(b)) != sec.Size || count <= 0 || count > len(b)/16 {
		return false
	}
	str, err := strings.Data()
	if err != nil || uint64(len(str)) != strings.Size {
		return false
	}
	strAt := func(off uint64) []byte {
		if off >= uint64(len(str)) {
			return nil
		}
		s := str[off:]
		n := bytes.IndexByte(s, 0)
		if n <= 0 {
			return nil
		}
		return s[:n]
	}
	actual := make(map[string]bool)
	for _, off := range needed {
		name := strAt(off)
		if len(name) == 0 {
			return false
		}
		actual[string(name)] = true
	}
	order := f.ByteOrder
	for i, off := 0, 0; i < count; i++ {
		if off > len(b)-16 {
			return false
		}
		record := b[off : off+16]
		version, auxCount := order.Uint16(record), int(order.Uint16(record[2:]))
		name := strAt(uint64(order.Uint32(record[4:])))
		aux, next := int(order.Uint32(record[8:])), int(order.Uint32(record[12:]))
		limit := len(b) - off
		if version != 1 || auxCount <= 0 || len(name) == 0 || !actual[string(name)] ||
			aux < 16 || aux%4 != 0 || (i == count-1) != (next == 0) {
			return false
		}
		if next != 0 {
			if next < 32 || next%4 != 0 || next > limit {
				return false
			}
			limit = next
		}
		for j := 0; j < auxCount; j++ {
			if aux > limit-16 {
				return false
			}
			entry := b[off+aux : off+aux+16]
			label := strAt(uint64(order.Uint32(entry[8:])))
			step := int(order.Uint32(entry[12:]))
			if len(label) == 0 || order.Uint32(entry) != elfVersionHash(label) ||
				(j == auxCount-1) != (step == 0) {
				return false
			}
			if step != 0 && (step < 16 || step%4 != 0 || step > limit-aux) {
				return false
			}
			aux += step
		}
		off += next
	}
	return true
}

func elfVersionHash(name []byte) uint32 {
	var h uint32
	for _, c := range name {
		h = (h << 4) + uint32(c)
		top := h & 0xf0000000
		h ^= top >> 24
		h &^= top
	}
	return h
}

// Dynamic symbol names and provider/version names share the loader's strings.
func runtimeStringTable(f *elf.File, sec *elf.Section, addr, size []uint64) bool {
	if sec.Type != elf.SHT_STRTAB || sec.Size == 0 || sec.Size > 16<<20 {
		return false
	}
	return len(addr) == 1 && addr[0] == sec.Addr && len(size) == 1 && size[0] == sec.Size &&
		runtimeFileRange(f, sec.Addr, sec.Size, sec.Offset)
}

// The loader stops at the first DT_NULL. Padding never supplies runtime evidence.
func readRuntimeDynamic(f *elf.File) (map[elf.DynTag][]uint64, error) {
	sec := f.SectionByType(elf.SHT_DYNAMIC)
	if sec == nil || f.Class != elf.ELFCLASS64 || sec.Size == 0 || sec.Size > 1<<20 ||
		sec.Entsize != 16 || sec.Size%16 != 0 || !runtimeFileRange(f, sec.Addr, sec.Size, sec.Offset) {
		return nil, ErrImage
	}
	n := 0
	for _, p := range f.Progs {
		if p.Type == elf.PT_DYNAMIC {
			if p.Vaddr != sec.Addr || p.Off != sec.Offset || p.Filesz != sec.Size {
				return nil, ErrImage
			}
			n++
		}
	}
	if n != 1 {
		return nil, ErrImage
	}
	b, err := sec.Data()
	if err != nil || uint64(len(b)) != sec.Size {
		return nil, ErrImage
	}
	tags := make(map[elf.DynTag][]uint64)
	for i := 0; i < len(b); i += 16 {
		tag := elf.DynTag(f.ByteOrder.Uint64(b[i:]))
		if tag == elf.DT_NULL {
			return tags, nil
		}
		switch tag {
		case elf.DT_RELA, elf.DT_RELASZ, elf.DT_RELAENT, elf.DT_RELACOUNT, elf.DT_SYMTAB, elf.DT_SYMENT, elf.DT_STRTAB, elf.DT_STRSZ,
			elf.DT_VERNEED, elf.DT_VERNEEDNUM, elf.DT_VERDEF, elf.DT_VERDEFNUM, elf.DT_VERSYM, elf.DT_NEEDED:
			tags[tag] = append(tags[tag], f.ByteOrder.Uint64(b[i+8:]))
		}
	}
	return nil, ErrImage
}

// A COPY source must be wholly readable in the runtime image. Data backed
// by a normal PROGBITS section must map the same bytes; NOBITS belongs to
// the load segment's zero-filled tail and needn't have a file range.
func runtimeReadableObject(f *elf.File, sym elf.Symbol) bool {
	if sym.Section == elf.SHN_UNDEF || sym.Section >= elf.SHN_LORESERVE ||
		int(sym.Section) >= len(f.Sections) || sym.Size == 0 {
		return false
	}
	sec := f.Sections[sym.Section]
	if sec.Flags&elf.SHF_ALLOC == 0 || (sec.Type != elf.SHT_PROGBITS && sec.Type != elf.SHT_NOBITS) || sym.Value < sec.Addr {
		return false
	}
	sectionDelta := sym.Value - sec.Addr
	if sectionDelta > sec.Size || sym.Size > sec.Size-sectionDelta {
		return false
	}
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || sym.Value < p.Vaddr {
			continue
		}
		d := sym.Value - p.Vaddr
		if d > p.Memsz || sym.Size > p.Memsz-d {
			continue
		}
		if p.Flags&elf.PF_R == 0 {
			return false
		}
		if sec.Type == elf.SHT_PROGBITS {
			if d > p.Filesz || sym.Size > p.Filesz-d || sec.Offset+sectionDelta < sec.Offset ||
				sec.Offset+sectionDelta < p.Off || sec.Offset+sectionDelta-p.Off != d {
				return false
			}
		} else if d < p.Filesz {
			return false
		}
		n++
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
					if copySize := v.copySizes[lib][need]; copySize != 0 && (!provider.runtimeExports || provider.exportSizes[need.version][need.name] != copySize) {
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
