package relay

import (
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

// Rate is a token bucket: Burst frames at once, refilled at Burst per Per.
type Rate struct {
	Burst int
	Per   time.Duration
}

// Limits are counted per connection, never per IP address, so no IP table exists
// (docs/design.md, section 4). The global caps here and in Config (HeldBytes) and in the
// server (connections) bound the relay's memory whatever the number of sockets.
type Limits struct {
	Rates            map[byte]Rate // by client frame code; codes without an entry are unlimited
	MaxNotices       int           // Forget notices stored on the relay at once
	MaxRegistrations int           // push registrations stored at once; past it the oldest gives way
	MaxEndedMeets    int           // Meets nobody answered, kept as ended at once
}

func DefaultLimits() Limits {
	return Limits{
		Rates: map[byte]Rate{
			frame.CodeMeet:           {Burst: 30, Per: time.Minute},
			frame.CodeData:           {Burst: 20, Per: time.Second},
			frame.CodeReceived:       {Burst: 20, Per: time.Second},
			frame.CodeNotice:         {Burst: 10, Per: time.Minute},
			frame.CodeSubscribe:      {Burst: 10, Per: time.Minute},
			frame.CodeJoin:           {Burst: 30, Per: time.Minute},
			frame.CodeClose:          {Burst: 30, Per: time.Minute},
			frame.CodePushRegister:   {Burst: 2000, Per: time.Hour},
			frame.CodePushUnregister: {Burst: 2000, Per: time.Hour},
			frame.CodePing:           {Burst: 10, Per: 10 * time.Second},
		},
		MaxNotices:       5000,
		MaxRegistrations: 100_000,
		MaxEndedMeets:    100_000,
	}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// allow takes one token from the connection's bucket for this frame code.
func (c *Conn) allow(code byte, limits Limits, now time.Time) bool {
	rate, ok := limits.Rates[code]
	if !ok {
		return true
	}
	if c.buckets == nil {
		c.buckets = map[byte]*bucket{}
	}
	b := c.buckets[code]
	if b == nil {
		b = &bucket{tokens: float64(rate.Burst), last: now}
		c.buckets[code] = b
	}
	refill := now.Sub(b.last).Seconds() * float64(rate.Burst) / rate.Per.Seconds()
	b.tokens = min(float64(rate.Burst), b.tokens+refill)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
