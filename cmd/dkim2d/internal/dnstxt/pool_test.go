package dnstxt

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestTCPPoolReusesAStream proves two distinct DNS transactions share one TCP connection.
func TestTCPPoolReusesAStream(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	done := make(chan error, 1)
	go func() {
		stream, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = stream.Close() }()
		if err = stream.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			done <- err
			return
		}
		conn := &dns.Conn{Conn: stream}
		for range 2 {
			query, err := conn.ReadMsg()
			if err != nil {
				done <- err
				return
			}
			if err = conn.WriteMsg(new(dns.Msg).SetReply(query)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	pool := newTCPPool()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, owner := range []string{"a.example.test.", "b.example.test."} {
		query := new(dns.Msg).SetQuestion(owner, dns.TypeTXT)
		reply, _, err := pool.ExchangeContext(ctx, query, listener.Addr().String())
		if err != nil || reply == nil || reply.Id != query.Id || reply.Question[0].Name != owner {
			t.Fatal("stream transaction failed")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
