package filter

import (
	"fmt"
	"io"
)

// maxFeedBytes bounds an address feed once decompressed: the largest FLTR
// uses are a few megabytes, and a gzipped feed can grow without bound.
const maxFeedBytes = 64 << 20

var errFeedTooBig = fmt.Errorf("larger than %d MiB once decompressed", maxFeedBytes>>20)

// capped reads r, failing with errFeedTooBig past n bytes rather than
// stopping there: a cut-off list would drop what it didn't get to.
func capped(r io.Reader, n int64) io.Reader { return &capReader{r: r, left: n} }

type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, err := c.r.Read(one[:]); n > 0 {
			return 0, errFeedTooBig
		} else if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
