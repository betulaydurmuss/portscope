package target

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

var res = fakeResolver{
	"localhost":     {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
	"db.example":    {netip.MustParseAddr("192.0.2.10")},
	"mixed.example": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("198.51.100.7")},
}

func TestLoopbackOnlyByDefault(t *testing.T) {
	hs, err := Hosts(context.Background(), []string{"127.0.0.1", "::1", "localhost", "127.0.0.0/30"}, false, res)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 5 { // 127.0.0.0-3 plus ::1, duplicates removed
		t.Fatalf("hosts %v", hs)
	}
	for _, spec := range []string{"192.0.2.1", "db.example", "mixed.example", "192.0.2.0/30", "203.0.113.1-3", "::ffff:192.0.2.1"} {
		if _, err := Hosts(context.Background(), []string{spec}, false, res); !errors.Is(err, ErrRemote) {
			t.Errorf("%s: want ErrRemote, got %v", spec, err)
		}
	}
}

func TestRemoteWithPermission(t *testing.T) {
	hs, err := Hosts(context.Background(), []string{"192.0.2.10-12", "db.example"}, true, res)
	if err != nil || len(hs) != 3 {
		t.Fatalf("%v %v", hs, err)
	}
	if hs[0].String() != "192.0.2.10" {
		t.Fatal(hs[0].String())
	}
}

func TestHostErrors(t *testing.T) {
	for _, spec := range []string{"10.0.0.0/8", "nope.example", "1.2.3.4-2", "1.2.3.4-300", "bad/33"} {
		if _, err := Hosts(context.Background(), []string{spec}, true, res); err == nil {
			t.Errorf("%s accepted", spec)
		}
	}
	if _, err := Hosts(context.Background(), nil, false, res); err == nil {
		t.Error("empty target list accepted")
	}
}

func TestPorts(t *testing.T) {
	ps, err := Ports("443, 22,80-82,22")
	if err != nil || len(ps) != 5 || ps[0] != 22 || ps[4] != 443 {
		t.Fatalf("%v %v", ps, err)
	}
	if ps, _ := Ports("top"); len(ps) != len(Top) {
		t.Fatal("top")
	}
	if ps, _ := Ports("all"); len(ps) != 65535 {
		t.Fatal("all")
	}
	for _, bad := range []string{"0", "70000", "10-5", "x", "", "1-x"} {
		if _, err := Ports(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheckSize(t *testing.T) {
	hs := make([]Host, 20)
	all, _ := Ports("all")
	if CheckSize(hs, all) == nil {
		t.Fatal("20 hosts x all ports must be refused")
	}
	if CheckSize(hs[:1], all) != nil {
		t.Fatal("one host, all ports is fine")
	}
}
