package dnstxt

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type idleStream struct {
	conn  *dns.Conn
	timer *time.Timer
}

// tcpPool retains one idle connection per configured resolver. Active
// exchanges are bounded by the resolver admission gate.
type tcpPool struct {
	client dns.Client
	mu     sync.Mutex
	idle   map[string]*idleStream
}

// newTCPPool bounds individual exchanges within the overall lookup deadline.
func newTCPPool() *tcpPool {
	return &tcpPool{client: dns.Client{Net: "tcp", Timeout: time.Second}, idle: make(map[string]*idleStream)}
}

// ExchangeContext gives a connection to one query at a time and retries a stale stream once.
func (p *tcpPool) ExchangeContext(ctx context.Context, q *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
	p.mu.Lock()
	var conn *dns.Conn
	if stream := p.idle[server]; stream != nil {
		stream.timer.Stop()
		conn = stream.conn
	}
	delete(p.idle, server)
	p.mu.Unlock()
	reused := conn != nil
	for {
		if conn == nil {
			var err error
			conn, err = p.client.DialContext(ctx, server)
			if err != nil {
				return nil, 0, err
			}
		}
		reply, rtt, err := p.client.ExchangeWithConnContext(ctx, q, conn)
		if err != nil {
			_ = conn.Close()
			if reused && ctx.Err() == nil {
				conn = nil
				reused = false
				continue
			}
			return nil, 0, err
		}
		p.release(server, conn)
		return reply, rtt, nil
	}
}

// release expires unused streams and closes excess concurrent connections.
func (p *tcpPool) release(server string, conn *dns.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idle[server] != nil {
		_ = conn.Close()
		return
	}
	stream := &idleStream{conn: conn}
	p.idle[server] = stream
	stream.timer = time.AfterFunc(10*time.Second, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.idle[server] == stream {
			delete(p.idle, server)
			_ = conn.Close()
		}
	})
}
