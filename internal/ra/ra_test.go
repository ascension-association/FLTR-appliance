package ra

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestMessage(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0f}
	got := Message(PrefHigh, 10*time.Minute, mac)
	want := []byte{
		134, 0, 0, 0, // type, code, checksum (the kernel's)
		0, 0x08, 0x02, 0x58, // hop limit, flags (preference high), lifetime 600
		0, 0, 0, 0, // reachable time
		0, 0, 0, 0, // retransmission timer
		1, 1, 0x02, 0, 0, 0, 0, 0x0f, // source link-layer address
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Message = % x\nwant      % x", got, want)
	}

	// Withdrawal: lifetime 0, no MAC option without a MAC.
	got = Message(PrefHigh, 0, nil)
	if len(got) != 16 || got[6] != 0 || got[7] != 0 || got[5] != 0x08 {
		t.Errorf("withdrawal = % x", got)
	}
	// Lifetimes are capped at 9000 seconds.
	if got := Message(PrefMedium, 5*time.Hour, nil); got[5] != 0 || got[6] != 0x23 || got[7] != 0x28 {
		t.Errorf("capped = % x", got)
	}
	if got := Message(PrefLow, time.Minute, nil); got[5] != 0x18 {
		t.Errorf("low preference flags = %#x", got[5])
	}
}
