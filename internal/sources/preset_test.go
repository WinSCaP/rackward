package sources

import (
	"context"
	"slices"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
)

// A preset (decision 0060) is a form for another collector: its fields must be
// that collector's, with the same secrets, and its defaults among its options.
func TestPresetsAreTheirCollectorsFields(t *testing.T) {
	presets := 0
	for _, p := range specs {
		if p.As == "" {
			continue
		}
		presets++
		if !slices.Contains(collector.Kinds(), p.As) {
			t.Errorf("%s: preset of %q, which has no collector", p.Kind, p.As)
			continue
		}
		base, ok := spec(p.As)
		if !ok || base.As != "" {
			t.Errorf("%s: preset of %q, which has no form of its own", p.Kind, p.As)
			continue
		}
		for _, f := range p.Fields {
			i := slices.IndexFunc(base.Fields, func(b Field) bool { return b.Name == f.Name })
			if i < 0 {
				t.Errorf("%s.%s: not a setting of %s", p.Kind, f.Name, p.As)
				continue
			}
			if b := base.Fields[i]; b.Secret != f.Secret || b.Type != f.Type {
				t.Errorf("%s.%s: secret %v / %s, but %s has secret %v / %s", p.Kind, f.Name, f.Secret, f.Type, p.As, b.Secret, b.Type)
			}
			if f.Type == "select" {
				for _, o := range f.Options {
					if !slices.Contains(base.Fields[i].Options, o) {
						t.Errorf("%s.%s: option %q isn't one of %s's", p.Kind, f.Name, o, p.As)
					}
				}
				if d, _ := f.Default.(string); f.Default != nil && !slices.Contains(f.Options, d) {
					t.Errorf("%s.%s: default %v isn't an option", p.Kind, f.Name, f.Default)
				}
			}
		}
	}
	if presets == 0 {
		t.Error("no presets: the ESXi one is expected")
	}
}

// ESXi is offered with the servers and saved as "esxi", so the list shows it as
// added, but it is read by the snmp collector (decisions 0051, 0060).
func TestESXiIsAnSNMPSourceListedWithServers(t *testing.T) {
	ctx := context.Background()
	k := slices.IndexFunc(Kinds(), func(k KindSpec) bool { return k.Kind == "esxi" })
	if k < 0 {
		t.Fatal("esxi not offered")
	}
	if es := Kinds()[k]; es.Category != "servers" || es.As != "snmp" || es.Guide.Doc == "" {
		t.Fatalf("esxi = category %q, as %q, doc %q", es.Category, es.As, es.Guide.Doc)
	}
	c, _ := newCat(t, nil)
	in := Input{Name: "esxi-01", Kind: "esxi",
		Fields:  map[string]any{"target": "10.0.0.20", "version": "v3", "username": "rackward", "auth_protocol": "SHA", "priv_protocol": "AES"},
		Secrets: map[string]*string{"auth_password": s("auth-password-1"), "priv_password": s("priv-password-1")}}
	if err := c.Add(ctx, in); err != nil {
		t.Fatal(err)
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 1 || list[0].Kind != "esxi" {
		t.Fatalf("list %+v %v", list, err)
	}
	cs, err := c.Collectors(ctx)
	if err != nil || len(cs) != 1 || cs[0].Kind() != "snmp" {
		t.Fatalf("collectors %v %v", cs, err)
	}
	// Edited with its own form, it stays an ESXi source and keeps its passwords.
	if err := c.Update(ctx, "esxi-01", Input{Fields: map[string]any{"target": "10.0.0.20", "version": "v3", "username": "rackward2",
		"auth_protocol": "SHA", "priv_protocol": "AES"}}); err != nil {
		t.Fatal(err)
	}
	x, _ := c.stored(ctx, "esxi-01")
	if x.Kind != "esxi" || x.Fields["username"] != "rackward2" || x.Secrets["auth_password"] == "" {
		t.Fatalf("after edit: %+v", x)
	}
	// A setting the ESXi form doesn't have is refused, though snmp has it.
	in.Name, in.Fields["community"] = "esxi-02", "public"
	if err := c.Add(ctx, in); err == nil {
		t.Fatal("a community accepted on the ESXi form")
	}
}

// Aruba Instant is offered with the network and read by the snmp collector, with
// a v3 user or a community from the same form.
func TestArubaInstantIsAnSNMPSource(t *testing.T) {
	ctx := context.Background()
	c, _ := newCat(t, nil)
	v3 := Input{Name: "aruba-01", Kind: "aruba_iap",
		Fields:  map[string]any{"target": "10.0.0.30", "version": "v3", "username": "rackward", "auth_protocol": "SHA", "priv_protocol": "AES"},
		Secrets: map[string]*string{"auth_password": s("auth-password-1"), "priv_password": s("priv-password-1")}}
	// The form's defaults stay filled in when a community is used instead.
	v2c := Input{Name: "aruba-02", Kind: "aruba_iap",
		Fields:  map[string]any{"target": "10.0.0.31", "version": "v2c", "username": "rackward", "auth_protocol": "SHA", "priv_protocol": "AES"},
		Secrets: map[string]*string{"community": s("a-long-random-string")}}
	for _, in := range []Input{v3, v2c} {
		if err := c.Add(ctx, in); err != nil {
			t.Fatalf("%s: %v", in.Name, err)
		}
	}
	cs, err := c.Collectors(ctx)
	if err != nil || len(cs) != 2 || cs[0].Kind() != "snmp" || cs[1].Kind() != "snmp" {
		t.Fatalf("collectors %v %v", cs, err)
	}
	if k := slices.IndexFunc(Kinds(), func(k KindSpec) bool { return k.Kind == "aruba_iap" }); k < 0 || Kinds()[k].Category != "network" {
		t.Fatal("not offered with the network")
	}
}
