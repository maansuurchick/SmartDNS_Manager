package coretest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestNativeEncryptedDNS(t *testing.T) {
	testNativeEncryptedDNS(t, "127.0.0.1")
}

func TestNativeIPv6EncryptedDNS(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()
	testNativeEncryptedDNS(t, "::1")
}

func testNativeEncryptedDNS(t *testing.T, host string) {
	binaryPath := os.Getenv("SMARTDNS_C11_BINARY")
	if binaryPath == "" {
		t.Skip("set SMARTDNS_C11_BINARY to test the C11 development executable")
	}
	binaryPath, _ = filepath.Abs(binaryPath)
	for _, protocol := range []string{"https", "tls", "quic"} {
		t.Run(protocol, func(t *testing.T) {
			dir := t.TempDir()
			reply := func(query *dns.Msg) *dns.Msg {
				answer := new(dns.Msg).SetReply(query)
				answer.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.5"),
				}}
				return answer
			}
			cert := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, _ := io.ReadAll(r.Body)
				query := new(dns.Msg)
				if query.Unpack(wire) != nil {
					w.WriteHeader(400)
					return
				}
				wire, _ = reply(query).Pack()
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(wire)
			}))
			cert.Listener.Close()
			listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			cert.Listener = listener
			cert.StartTLS()
			defer cert.Close()
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: cert.TLS.Certificates[0].Certificate[0],
			}), 0600); err != nil {
				t.Fatal(err)
			}
			transport := cert.TLS.Clone()
			endpoint := cert.URL + "/dns-query"
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if protocol == "tls" {
				listener, err := tls.Listen("tcp", net.JoinHostPort(host, "0"), transport)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				server := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					_ = w.WriteMsg(reply(q))
				})}
				go server.ActivateAndServe()
				defer server.Shutdown()
				endpoint = "tls://" + listener.Addr().String()
			}
			if protocol == "quic" {
				transport.NextProtos = []string{"doq"}
				listener, err := quic.ListenAddr(net.JoinHostPort(host, "0"), transport, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				endpoint = "quic://" + listener.Addr().String()
				go func() {
					for {
						conn, err := listener.Accept(ctx)
						if err != nil {
							return
						}
						go func(conn quic.Connection) {
							for {
								stream, err := conn.AcceptStream(ctx)
								if err != nil {
									return
								}

								var length uint16
								if binary.Read(stream, binary.BigEndian, &length) != nil {
									return
								}
								wire := make([]byte, length)
								if _, err := io.ReadFull(stream, wire); err != nil {
									return
								}
								q := new(dns.Msg)
								if q.Unpack(wire) != nil || q.Id != 0 {
									return
								}
								wire, _ = reply(q).Pack()
								_ = binary.Write(stream, binary.BigEndian, uint16(len(wire)))
								_, _ = stream.Write(wire)
								stream.Close()
							}
						}(conn)
					}
				}()
			}
			probe, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			address := probe.Addr().String()
			probe.Close()
			hosts := filepath.Join(dir, "active.hosts")
			config := filepath.Join(dir, "dns.conf")
			if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"query_log_enabled":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hosts, []byte("1.1.1.1 local.test\n"), 0600); err != nil {
				t.Fatal(err)
			}
			content := fmt.Sprintf("listen %s\nhosts %s\nupstream %s\nca_file %s\n", address, hosts, endpoint, ca)
			if err := os.WriteFile(config, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			// A fresh panel worker must initialize TLS independently of the DNS role.
			data := filepath.Join(dir, "panel")
			if output, err := exec.CommandContext(ctx, binaryPath, "init", "--data", data).CombinedOutput(); err != nil {
				t.Fatalf("panel init: %v %s", err, output)
			}
			payload, _ := json.Marshal(map[string]string{"action": "engine", "command": "test", "argument": endpoint})
			request := filepath.Join(dir, "request")
			if err := os.WriteFile(request, append([]byte("POST /api/action\n"), payload...), 0600); err != nil {
				t.Fatal(err)
			}
			worker := exec.CommandContext(ctx, binaryPath, "rpc-task", "--data", data, "--dns-config", config, "--request", request)
			worker.Env = append(os.Environ(), "SSL_CERT_FILE="+ca)
			output, err := worker.CombinedOutput()
			first, _, _ := bytes.Cut(output, []byte("\n"))
			var header struct {
				Status int `json:"status"`
			}
			if err != nil || json.Unmarshal(first, &header) != nil || header.Status != 200 {
				t.Fatalf("isolated %s panel probe: %v %s", protocol, err, output)
			}
			command := exec.CommandContext(ctx, binaryPath, "-c", config)
			command.Stderr = os.Stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { command.Process.Signal(os.Interrupt); command.Wait() }()
			client := &dns.Client{Timeout: 500 * time.Millisecond}
			ready := false
			for i := 0; i < 30; i++ {
				r, _, err := client.Exchange(new(dns.Msg).SetQuestion("local.test.", dns.TypeA), address)
				if err == nil && len(r.Answer) == 1 {
					ready = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !ready {
				t.Fatal("C11 resolver did not start")
			}
			client.Timeout = 5 * time.Second
			answer, _, err := client.Exchange(new(dns.Msg).SetQuestion("remote.test.", dns.TypeA), address)
			if err != nil || answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) != 1 ||
				answer.Answer[0].(*dns.A).A.String() != "203.0.113.5" {
				t.Fatalf("%s C11 upstream failed: %v, %v", protocol, answer, err)
			}
			for _, domain := range []string{"second.test.", "third.test."} {
				response, _, err := client.Exchange(new(dns.Msg).SetQuestion(domain, dns.TypeA), address)
				if err != nil || response == nil || len(response.Answer) != 1 {
					t.Fatalf("persistent %s exchange failed: %v, %v", protocol, response, err)
				}
			}
			var concurrent sync.WaitGroup
			connection, err := dns.DialTimeout("tcp", address, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			connection.SetDeadline(time.Now().Add(3 * time.Second))
			for _, name := range []string{"local.test.", "remote.test."} {
				if err := connection.WriteMsg(new(dns.Msg).SetQuestion(name, dns.TypeA)); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 2; i++ {
				answer, err := connection.ReadMsg()
				if err != nil || answer == nil || len(answer.Answer) != 1 {
					t.Fatalf("TCP pipeline: %v %v", answer, err)
				}
			}
			connection.Close()
			failures := make(chan error, 8)
			for i := 0; i < 8; i++ {
				concurrent.Add(1)
				go func(worker int) {
					defer concurrent.Done()
					dnsClient := &dns.Client{Timeout: 5 * time.Second}
					for j := 0; j < 10; j++ {
						q := new(dns.Msg).SetQuestion(fmt.Sprintf("load-%d-%d.test.", worker, j), dns.TypeA)
						response, _, err := dnsClient.Exchange(q, address)
						if err != nil || response == nil || len(response.Answer) != 1 {
							failures <- fmt.Errorf("concurrent %s: %v, %v", protocol, response, err)
							return
						}
					}
				}(i)
			}
			concurrent.Wait()
			close(failures)
			for failure := range failures {
				t.Error(failure)
			}

			httpTransport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", config+".sock")
			}}
			defer httpTransport.CloseIdleConnections()
			control := &http.Client{Transport: httpTransport, Timeout: 5 * time.Second}
			res, err := control.Get("http://localhost/snapshot?limit=50")
			if err != nil {
				t.Fatal(err)
			}
			var runtime struct {
				Total int
				Rows  []json.RawMessage
			}
			err = json.NewDecoder(res.Body).Decode(&runtime)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || runtime.Total < 2 || len(runtime.Rows) < 2 {
				t.Fatalf("native telemetry failed: %+v, %v", runtime, err)
			}
			res, err = control.Post("http://localhost/explain", "application/json", bytes.NewBufferString(
				`{"domain":"local.test","type":"A"}`))
			if err != nil {
				t.Fatal(err)
			}
			var explanation struct {
				Path       string
				Diagnostic bool
			}
			err = json.NewDecoder(res.Body).Decode(&explanation)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || explanation.Path != "hosts" || !explanation.Diagnostic {
				t.Fatalf("native explain failed: %+v, %v", explanation, err)
			}
		})
	}
}
