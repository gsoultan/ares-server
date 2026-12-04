// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package worker

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// KeySource opens a workspace's stored OSINT provider secret by name. It is
// satisfied by settings.Service; ok=false means the secret is not configured.
type KeySource interface {
	OSINTKey(tenantID, name string) (value string, ok bool, err error)
}

// KeySourceFunc adapts a function to KeySource.
type KeySourceFunc func(tenantID, name string) (string, bool, error)

// OSINTKey implements KeySource.
func (f KeySourceFunc) OSINTKey(tenantID, name string) (string, bool, error) {
	return f(tenantID, name)
}

// osintParamKeys maps a module to the job-param field each stored provider
// secret fills. Only these modules ever receive a key, and only the keys they
// use. The secret names match internal/settings.
var osintParamKeys = map[string]map[string]string{
	"breachintel": {"hibpKey": "osint.hibp.api_key"},
	"darkintel": {
		"intelxKey":     "osint.intelx.api_key",
		"webzToken":     "osint.webz.token",
		"hudsonRockKey": "osint.hudsonrock.api_key",
	},
}

// WithOSINTKeys sets where stored OSINT provider keys come from, so an
// operator configures a key once in Settings instead of pasting it into every
// job. It returns the processor for chaining.
func (p *Processor) WithOSINTKeys(k KeySource) *Processor {
	p.keys = k
	return p
}

// injectOSINTKeys fills the module's provider-key params from the workspace's
// stored secrets, leaving any key the job already set untouched. It returns the
// new params and the names of the param fields it filled (never the values).
// A secret that cannot be opened is skipped: the module then reports that
// source as skipped rather than the job failing.
func injectOSINTKeys(module, tenantID string, params json.RawMessage, k KeySource) (json.RawMessage, []string, error) {
	fields, ok := osintParamKeys[module]
	if !ok || k == nil {
		return params, nil, nil
	}
	obj := map[string]json.RawMessage{}
	if len(strings.TrimSpace(string(params))) > 0 {
		if err := json.Unmarshal(params, &obj); err != nil {
			return nil, nil, fmt.Errorf("params must be a JSON object: %w", err)
		}
	}
	var filled []string
	for field, secret := range fields {
		if cur, set := obj[field]; set {
			var s string
			if json.Unmarshal(cur, &s) == nil && s != "" {
				continue // the job carries its own key
			}
		}
		v, ok, err := k.OSINTKey(tenantID, secret)
		if err != nil || !ok || v == "" {
			continue
		}
		b, _ := json.Marshal(v)
		obj[field] = b
		filled = append(filled, field)
	}
	if len(filled) == 0 {
		return params, nil, nil
	}
	sort.Strings(filled)
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, nil, err
	}
	return out, filled, nil
}
