// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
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

type fakeTor struct {
	addr string
	err  error
}

func (f fakeTor) Proxy(context.Context) (string, error) { return f.addr, f.err }

func TestInjectTorProxy(t *testing.T) {
	ctx := context.Background()
	in := json.RawMessage(`{"torConfirm":true}`)
	out, note, err := injectTorProxy(ctx, "darkintel", in, fakeTor{addr: "127.0.0.1:4321"})
	if err != nil || !strings.Contains(string(out), `"torProxy":"127.0.0.1:4321"`) || !strings.Contains(note, "built-in") {
		t.Fatalf("got %s %q %v", out, note, err)
	}
	out, note, _ = injectTorProxy(ctx, "darkintel", in, fakeTor{err: errors.New("tor not installed")})
	var got map[string]any
	_ = json.Unmarshal(out, &got)
	if got["torConfirm"] != false || got["torUnavailable"] != "tor not installed" || !strings.Contains(note, "unavailable") {
		t.Fatalf("got %v %q", got, note)
	}
	// A job's own proxy, a job without confirmation and other modules are untouched.
	for _, c := range []struct{ mod, params string }{
		{"darkintel", `{"torConfirm":true,"torProxy":"10.0.0.5:9050"}`},
		{"darkintel", `{"torConfirm":false}`},
		{"breachintel", `{"torConfirm":true}`},
	} {
		out, note, _ := injectTorProxy(ctx, c.mod, json.RawMessage(c.params), fakeTor{addr: "x"})
		if string(out) != c.params || note != "" {
			t.Fatalf("%s %s changed: %s", c.mod, c.params, out)
		}
	}
}
