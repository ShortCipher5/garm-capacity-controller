//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type roleFiles struct {
	Previous  string `json:"previous"`
	Installed string `json:"installed"`
}

// Walk tokens to reject duplicate keys before comparing. Preserve number
// spelling, array order and all non-pin fields including the workflow policy.
func roleDocument(raw []byte, changes map[string]string) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(string, int) (any, error)
	value = func(field string, depth int) (any, error) {
		if depth > 64 {
			return nil, admission.ErrRenewal
		}
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t {
		case json.Delim('{'):
			obj := map[string]any{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				if e != nil || !ok {
					return nil, admission.ErrRenewal
				}
				if _, dup := obj[key]; dup {
					return nil, admission.ErrRenewal
				}
				v, e := value(key, depth+1)
				if e != nil {
					return nil, e
				}
				obj[key] = v
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, admission.ErrRenewal
			}
			return obj, nil
		case json.Delim('['):
			arr := []any{}
			for d.More() {
				v, e := value(field, depth+1)
				if e != nil {
					return nil, e
				}
				arr = append(arr, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, admission.ErrRenewal
			}
			return arr, nil
		}
		if changes != nil {
			if t == json.Number("1") && (field == "expected_generation" || field == "writer_generation") {
				return json.Number("2"), nil
			}
			if str, ok := t.(string); ok {
				if next, found := changes[str]; found {
					if strings.HasSuffix(field, "_leaf") || strings.HasSuffix(field, "_leaf_fingerprint") || field == "client_fingerprint" || field == "writer_authority_id" || field == "dir_lane_provisioners" {
						return next, nil
					}
					if next != str {
						return nil, admission.ErrRenewal
					}
				}
			}
		}
		return t, nil
	}
	doc, err := value("", 0)
	obj, ok := doc.(map[string]any)
	if err != nil || !ok || len(obj) == 0 {
		return nil, admission.ErrRenewal
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, admission.ErrRenewal
	}
	return doc, nil
}

func (c renewalConfig) checkFiles(p admission.DIRRenewalPlan) error {
	changes := map[string]string{}
	for _, pin := range p.Pins {
		changes[pin.Previous] = pin.Installed
	}
	for _, files := range c.Files {
		prev, err := securefiles.Read(files.Previous, 1<<20)
		if err != nil {
			return err
		}
		installed, err := securefiles.Read(files.Installed, 1<<20)
		if err != nil {
			return err
		}
		expected, e := roleDocument(prev, changes)
		current, err := roleDocument(installed, nil)
		if e != nil || err != nil || !reflect.DeepEqual(expected, current) {
			return admission.ErrRenewal
		}
	}
	return nil
}
