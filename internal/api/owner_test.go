package api

import (
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// An address another device took doesn't carry what was allowed for the
// device that had it, and the device holding an address is the one the
// neighbor table names, not an old record.
func TestAddressChangesHands(t *testing.T) {
	f := newPageFixture(t)
	neighbors := map[netip.Addr]net.HardwareAddr{}
	f.srv.cfg.LookupMAC = func(ip netip.Addr) net.HardwareAddr { return neighbors[ip] }
	old, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	next, _ := net.ParseMAC("aa:bb:cc:00:00:02")
	x := netip.MustParseAddr("192.168.1.40")

	f.srv.Seen(x, old, "", "", "", f.now)
	if code := f.do("PUT", "/api/v1/devices/"+old.String()+"/allow/roblox.com", "", nil); code/100 != 2 {
		t.Fatalf("PUT allow = %d", code)
	}
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 1 || a[0].Clients[0] != x {
		t.Fatalf("allows = %+v, want roblox.com at %s", a, x)
	}

	// The old device left; the next one got its address.
	f.now = f.now.Add(time.Hour)
	f.srv.Seen(x, next, "", "", "", f.now)
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 0 {
		t.Errorf("allows after the address changed hands = %+v, want none", a)
	}
	if got := f.srv.deviceMAC(x); got.String() != next.String() {
		t.Errorf("deviceMAC = %s, want the device seen there last", got)
	}

	// The neighbor table, which follows the network as it is, wins over
	// the records: here it has the old device back at the address.
	neighbors[x] = old
	if got := f.srv.deviceMAC(x); got.String() != old.String() {
		t.Errorf("deviceMAC = %s, want the neighbor table's", got)
	}
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 0 {
		t.Errorf("allows = %+v: the records give the address to the next device, so neither gets it", a)
	}
	f.srv.Seen(x, old, "", "", "", f.now.Add(time.Minute))
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 1 {
		t.Errorf("allows once the old device is seen there again = %+v", a)
	}
}

// Forgetting a device takes back the sites allowed when it asked.
func TestForgetDropsRequests(t *testing.T) {
	f := newPageFixture(t)
	mac, _ := net.ParseMAC("aa:bb:cc:00:00:03")
	ip := netip.MustParseAddr("192.168.1.41")
	f.srv.Seen(ip, mac, "", "", "", f.now)
	if err := f.srv.requests.add(Request{ID: "r1", Time: f.now, Kind: RequestSite, Status: StatusAllowed, IP: ip.String(), MAC: mac.String(), Domain: "bet365.com"}); err != nil {
		t.Fatal(err)
	}
	f.srv.SyncAllows()
	if a := readAllows(t, f.allows); len(a) != 1 {
		t.Fatalf("allows = %+v", a)
	}
	if code := f.do("DELETE", "/api/v1/devices/"+mac.String(), "", nil); code != http.StatusNoContent {
		t.Fatalf("DELETE device = %d", code)
	}
	if a := readAllows(t, f.allows); len(a) != 0 {
		t.Errorf("allows after forgetting the device = %+v", a)
	}
	if got := f.srv.requests.list(); len(got) != 0 {
		t.Errorf("requests after forgetting the device = %+v", got)
	}
}
