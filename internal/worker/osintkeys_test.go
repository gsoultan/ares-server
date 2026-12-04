// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package worker

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func fakeKeys(vals map[string]string) KeySource {
	return KeySourceFunc(func(tenantID, name string) (string, bool, error) {
		if tenantID != "t1" {
			return "", false, nil
		}
		if name == "osint.webz.token" && vals["fail"] != "" {
			return "", false, errors.New("sealed store offline")
		}
		v, ok := vals[name]
		return v, ok, nil
	})
}

func TestInjectOSINTKeysFillsOnlyMissing(t *testing.T) {
	k := fakeKeys(map[string]string{
		"osint.intelx.api_key":     "ix-stored",
		"osint.webz.token":         "wz-stored",
		"osint.hudsonrock.api_key": "hr-stored",
		"osint.hibp.api_key":       "hibp-stored",
	})
	out, filled, err := injectOSINTKeys("darkintel", "t1", json.RawMessage(`{"intelxKey":"ix-job","terms":["Example Corp"]}`), k)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	_ = json.Unmarshal(out, &got)
	if got["intelxKey"] != "ix-job" || got["webzToken"] != "wz-stored" || got["hudsonRockKey"] != "hr-stored" {
		t.Fatalf("params = %v", got)
	}
	if _, leaked := got["hibpKey"]; leaked {
		t.Fatal("darkintel received the HIBP key")
	}
	if !reflect.DeepEqual(filled, []string{"hudsonRockKey", "webzToken"}) {
		t.Fatalf("filled = %v", filled)
	}
}

func TestInjectOSINTKeysLeavesOtherModulesAlone(t *testing.T) {
	k := fakeKeys(map[string]string{"osint.hibp.api_key": "h"})
	in := json.RawMessage(`{"x":1}`)
	out, filled, err := injectOSINTKeys("webcheck", "t1", in, k)
	if err != nil || string(out) != string(in) || filled != nil {
		t.Fatalf("webcheck params changed: %s %v %v", out, filled, err)
	}
	out, filled, _ = injectOSINTKeys("breachintel", "t1", nil, k)
	if string(out) != `{"hibpKey":"h"}` || len(filled) != 1 {
		t.Fatalf("breachintel = %s %v", out, filled)
	}
}

func TestInjectOSINTKeysToleratesMissingAndFailingSecrets(t *testing.T) {
	k := fakeKeys(map[string]string{"fail": "1"})
	out, filled, err := injectOSINTKeys("darkintel", "t1", json.RawMessage(`{}`), k)
	if err != nil || filled != nil || string(out) != `{}` {
		t.Fatalf("got %s %v %v", out, filled, err)
	}
	if _, _, err := injectOSINTKeys("darkintel", "t1", json.RawMessage(`[1]`), k); err == nil {
		t.Fatal("non-object params accepted")
	}
	// Another workspace's keys are never used.
	k2 := fakeKeys(map[string]string{"osint.intelx.api_key": "ix"})
	if _, filled, _ := injectOSINTKeys("darkintel", "other", nil, k2); filled != nil {
		t.Fatal("used a key for the wrong workspace")
	}
}
