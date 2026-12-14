package rotation

import (
	"maps"
	"testing"
)

func sec(host, service, name, rot, path string) Secret {
	return Secret{ID: ID{host, name}, Service: service, Rotation: rot, Path: path}
}

const (
	p1 = "hosts/app-host-01/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	p2 = "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	p3 = "hosts/lab-host/secrets/myapp/MYAPP_DATA_KEY.env.sops"
)

// TestReplacements_F46: the matching rule verify and accept share.
func TestReplacements_F46(t *testing.T) {
	for name, c := range map[string]struct {
		base, change []Secret
		want         map[ID]ID
	}{
		"same identity is not a replacement": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			change: []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			want:   map[ID]ID{},
		},
		"re-mint after a move, at the moved path": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "allowed", p2)},
			change: []Secret{sec("app-host-02", "myapp", "K", "allowed", p2)},
			want:   map[ID]ID{{"app-host-02", "K"}: {"app-host-01", "K"}},
		},
		"forbidden, deleted and minted under another host": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			change: []Secret{sec("app-host-02", "myapp", "K", "forbidden", p2)},
			want:   map[ID]ID{{"app-host-02", "K"}: {"app-host-01", "K"}},
		},
		"allowed, deleted and minted under another host: a deletion and an addition": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "allowed", p1)},
			change: []Secret{sec("app-host-02", "myapp", "K", "allowed", p2)},
			want:   map[ID]ID{},
		},
		"forbidden, the service renamed: still a replacement": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			change: []Secret{sec("app-host-02", "myapp2", "K", "forbidden", "hosts/app-host-02/secrets/myapp2/K.env.sops")},
			want:   map[ID]ID{{"app-host-02", "K"}: {"app-host-01", "K"}},
		},
		"forbidden, another name: not a replacement": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			change: []Secret{sec("app-host-02", "myapp", "L", "forbidden", "hosts/app-host-02/secrets/myapp/L.env.sops")},
			want:   map[ID]ID{},
		},
		"the old secret is still in the change, elsewhere: nothing replaced": {
			base:   []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1)},
			change: []Secret{sec("app-host-01", "myapp", "K", "forbidden", p3), sec("app-host-02", "myapp", "K", "forbidden", p1)},
			want:   map[ID]ID{},
		},
		"one old secret replaced once; the path match wins": {
			base: []Secret{sec("app-host-01", "myapp", "K", "forbidden", p2)},
			change: []Secret{
				sec("lab-host", "myapp", "K", "forbidden", p3),
				sec("app-host-02", "myapp", "K", "forbidden", p2),
			},
			want: map[ID]ID{{"app-host-02", "K"}: {"app-host-01", "K"}},
		},
		"two gone, two new: each matched once, in path order": {
			base: []Secret{sec("app-host-01", "myapp", "K", "forbidden", p1), sec("lab-host", "myapp", "K", "forbidden", p3)},
			change: []Secret{
				sec("app-host-02", "myapp", "K", "forbidden", p2),
				sec("x-host", "myapp", "K", "forbidden", "hosts/x-host/secrets/myapp/MYAPP_DATA_KEY.env.sops"),
			},
			want: map[ID]ID{{"app-host-02", "K"}: {"app-host-01", "K"}, {"x-host", "K"}: {"lab-host", "K"}},
		},
	} {
		if got := Replacements(c.base, c.change); !maps.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
