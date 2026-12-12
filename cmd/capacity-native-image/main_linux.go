//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"io"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--mkfs-exec" {
		if nativeimage.ExecMkfs() != nil {
			os.Exit(111)
		}
		return
	}
	var c nativeimage.Configuration
	var manifest string
	var checkSource bool
	var dirCapsule bool
	var inspectDirectory, expectedManifest, expectedImage string
	flag.BoolVar(&checkSource, "check-source", false, "Read-only candidate source inventory check; never build, mount or execute")
	flag.BoolVar(&dirCapsule, "dir-capsule", false, "Build the separately reviewed disposable Incus dir capsule runtime")
	flag.StringVar(&inspectDirectory, "inspect-completed", "", "Read-only local completed image directory; never mount or execute")
	flag.StringVar(&expectedManifest, "expected-manifest-sha256", "", "Independently approved canonical manifest digest for source check or completed inspection")
	flag.StringVar(&expectedImage, "expected-image-sha256", "", "Independently approved image digest for inspection")
	flag.StringVar(&manifest, "manifest", "", "Exact runtime inventory JSON")
	flag.StringVar(&c.Source, "source", "", "Root-owned supplied runtime filesystem")
	flag.StringVar(&c.Destination, "destination", "", "New exclusive output directory")
	flag.StringVar(&c.Mkfs, "mkfs", "", "Pinned mke2fs binary")
	flag.StringVar(&c.MkfsSHA256, "mkfs-sha256", "", "mke2fs SHA256")
	flag.StringVar(&c.Helper, "helper", "", "Pinned capacity-native-image executable")
	flag.StringVar(&c.HelperSHA256, "helper-sha256", "", "Image helper SHA256")
	flag.Parse()
	if flag.NArg() != 0 {
		os.Exit(2)
	}
	if checkSource {
		if dirCapsule || inspectDirectory != "" || expectedImage != "" || c != (nativeimage.Configuration{Source: c.Source}) {
			os.Exit(2)
		}
		result, e := nativeimage.CheckSource(context.Background(), c.Source, manifest, expectedManifest)
		if e != nil {
			fmt.Fprintln(os.Stderr, nativeimage.ErrImage)
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(result)
		return
	}
	if inspectDirectory != "" {
		if dirCapsule || manifest != "" || c != (nativeimage.Configuration{}) {
			os.Exit(2)
		}
		result, e := nativeimage.InspectCompleted(context.Background(), inspectDirectory, expectedManifest, expectedImage)
		if e != nil {
			fmt.Fprintln(os.Stderr, nativeimage.ErrImage)
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(result)
		return
	}
	if expectedManifest != "" || expectedImage != "" {
		os.Exit(2)
	}
	f, e := os.Open(manifest)
	if e != nil {
		fmt.Fprintln(os.Stderr, nativeimage.ErrImage)
		os.Exit(1)
	}
	d := json.NewDecoder(io.LimitReader(f, 8<<20))
	d.DisallowUnknownFields()
	var m nativeimage.Manifest
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		f.Close()
		fmt.Fprintln(os.Stderr, nativeimage.ErrImage)
		os.Exit(1)
	}
	f.Close()
	build := nativeimage.Build
	if dirCapsule {
		build = nativeimage.BuildDirCapsule
	}
	result, e := build(context.Background(), c, m)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(result)
}
