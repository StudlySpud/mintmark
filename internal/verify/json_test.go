package verify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// User Story 3 scenario 2 and FR-014: --json prints one object in every outcome, with the same
// verdict as the text output.

// decodeOne decodes stdout as exactly one JSON object, refusing unknown fields so that the test
// follows the contract.
func decodeOne(t *testing.T, out []byte) map[string]json.RawMessage {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(out))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("not a JSON object: %v\n%s", err, out)
	}
	if dec.More() {
		t.Fatalf("more than one JSON value:\n%s", out)
	}
	keys := []string{"format", "result", "base", "rotation_check", "operator_check", "counts", "changes", "failure", "trust_changes"}
	if len(obj) != len(keys) {
		t.Errorf("keys %v, want %v", obj, keys)
	}
	for _, k := range keys {
		if _, ok := obj[k]; !ok {
			t.Errorf("no %q in\n%s", k, out)
		}
	}
	if string(obj["format"]) != `"mintmark-verify/v1"` {
		t.Errorf("format %s", obj["format"])
	}
	return obj
}

func field[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return v
}

// sameVerdict checks that text and JSON modes agree on the exit code and the failure.
func sameVerdict(t *testing.T, text, js testkit.Result) {
	t.Helper()
	if text.Code != js.Code {
		t.Errorf("exit %d in text mode, %d in JSON mode", text.Code, js.Code)
	}
	obj := decodeOne(t, js.Stdout)
	if text.Code == 1 {
		f := field[Failure](t, obj["failure"])
		if first := strings.SplitN(string(text.Stdout), "\n", 2)[0]; first != "FAILED "+f.Check+": "+f.Path {
			t.Errorf("text %q, JSON failure %+v", first, f)
		}
	}
}

func TestVerify_US3_2_JSON_Verified(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	f.remove(p)
	f.remove(p + ".mint")
	added := f.mint("MYAPP_NEW", testkit.Fields{})

	js := f.verify("--json", "--base", "main")
	sameVerdict(t, f.verify("--base", "main"), js)
	obj := decodeOne(t, js.Stdout)
	if string(obj["result"]) != `"verified"` || string(obj["rotation_check"]) != `"done"` || string(obj["failure"]) != "null" {
		t.Errorf("result %s, rotation_check %s, failure %s", obj["result"], obj["rotation_check"], obj["failure"])
	}
	base := field[Base](t, obj["base"])
	if base.Ref != "main" || base.Commit != f.r.Git("rev-parse", "main") {
		t.Errorf("base %+v", base)
	}
	if c := field[Counts](t, obj["counts"]); c.SecretFiles != 2 || c.Receipts != 2 {
		t.Errorf("counts %+v", c)
	}
	changes := field[[]map[string]any](t, obj["changes"])
	want := []map[string]any{
		{"kind": "deleted", "minted_for": "app-host-01", "name": "MYAPP_DB_KEY", "service": "myapp",
			"rotation": "forbidden", "minted_by": "mint-01", "path": nil, "from_path": p, "sealed": false, "approval": nil},
		{"kind": "added", "minted_for": "app-host-01", "name": "MYAPP_NEW", "service": "myapp",
			"rotation": "allowed", "minted_by": "mint-01", "path": added, "from_path": nil, "sealed": false, "approval": nil},
	}
	if len(changes) != len(want) {
		t.Fatalf("changes %v", changes)
	}
	for i := range want {
		for k, v := range want[i] {
			if changes[i][k] != v {
				t.Errorf("changes[%d].%s = %v, want %v", i, k, changes[i][k], v)
			}
		}
		if len(changes[i]) != len(want[i]) {
			t.Errorf("changes[%d] has fields %v", i, changes[i])
		}
	}
}

func TestVerify_US3_2_JSON_NoBase(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	js := f.verify("--json")
	sameVerdict(t, f.verify(), js)
	obj := decodeOne(t, js.Stdout)
	if string(obj["base"]) != "null" || string(obj["changes"]) != "null" || string(obj["rotation_check"]) != `"skipped"` {
		t.Errorf("without --base: base %s, changes %s, rotation_check %s", obj["base"], obj["changes"], obj["rotation_check"])
	}
}

func TestVerify_US3_2_JSON_Failed(t *testing.T) {
	t.Run("rotation, with changes", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
		f.commitBase()
		f.mint("MYAPP_DB_KEY", testkit.Fields{Rotation: "forbidden"})
		js := f.verify("--json", "--base", "main")
		sameVerdict(t, f.verify("--base", "main"), js)
		obj := decodeOne(t, js.Stdout)
		if fl := field[Failure](t, obj["failure"]); fl.Check != CheckRotation || fl.Path != p || string(obj["result"]) != `"failed"` {
			t.Errorf("failure %+v, result %s", fl, obj["result"])
		}
		if cs := field[[]Change](t, obj["changes"]); len(cs) != 1 || cs[0].Kind != KindRotated {
			t.Errorf("changes %+v", cs)
		}
	})
	t.Run("earlier check, no changes", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_DB_KEY", testkit.Fields{})
		f.commitBase()
		f.remove(p + ".mint")
		js := f.verify("--json", "--base", "main")
		sameVerdict(t, f.verify("--base", "main"), js)
		obj := decodeOne(t, js.Stdout)
		if string(obj["changes"]) != "null" || string(obj["rotation_check"]) != `"skipped"` ||
			field[Failure](t, obj["failure"]).Check != CheckPairing {
			t.Errorf("changes %s, rotation_check %s, failure %s", obj["changes"], obj["rotation_check"], obj["failure"])
		}
	})
}

func TestVerify_US3_2_JSON_Error(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.commitBase()
	js := f.verify("--json", "--base", "nosuchbranch")
	if js.Code != 2 || len(js.Stderr) != 0 {
		t.Errorf("exit %d, stderr %q: a could-not-run error goes to stdout in JSON mode", js.Code, js.Stderr)
	}
	obj := decodeOne(t, js.Stdout)
	fl := field[Failure](t, obj["failure"])
	if string(obj["result"]) != `"error"` || fl.Check != CheckUsage || !strings.Contains(fl.Message, "nosuchbranch") {
		t.Errorf("result %s, failure %+v", obj["result"], fl)
	}
}
