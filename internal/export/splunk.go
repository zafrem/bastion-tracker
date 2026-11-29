package export

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// SplunkOptions configures delivery to a Splunk HTTP Event Collector (HEC).
type SplunkOptions struct {
	URL     string // for example https://splunk.example:8088
	Token   string
	Index   string // empty = the token's default index
	CAFile  string // extra certificate authority, for a collector with a private certificate
	Timeout time.Duration
}

// Splunk posts records to a Splunk HTTP Event Collector.
type Splunk struct {
	endpoint, token, index, host string
	client                       *http.Client
}

// NewSplunk checks the settings; it does not contact the collector.
func NewSplunk(opts SplunkOptions) (*Splunk, error) {
	u, err := url.Parse(opts.URL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("export splunk: url must look like https://host:8088, without credentials")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, errors.New("export splunk: url must use https (plain http is allowed only to this machine): the token travels with every request")
	}
	if opts.Token == "" {
		return nil, errors.New("export splunk: no token (set TRACKER_SPLUNK_HEC_TOKEN)")
	}
	if strings.Trim(u.Path, "/") == "" {
		u.Path = "/services/collector/event"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile) // #nosec G304 -- path from operator config
		if err != nil {
			return nil, fmt.Errorf("export splunk: ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("export splunk: ca_file holds no PEM certificate")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	host, _ := os.Hostname()
	return &Splunk{endpoint: u.String(), token: opts.Token, index: opts.Index, host: host,
		client: &http.Client{Timeout: opts.Timeout, Transport: transport,
			// A redirect would hand the token to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Name identifies the destination in logs and metrics.
func (s *Splunk) Name() string { return "splunk" }

type hecEvent struct {
	Time       json.Number `json:"time"`
	Host       string      `json:"host,omitempty"`
	Source     string      `json:"source"`
	SourceType string      `json:"sourcetype"`
	Index      string      `json:"index,omitempty"`
	Event      hecBody     `json:"event"`
}

type hecBody struct {
	Type   string          `json:"record_type"`
	Record json.RawMessage `json:"record"`
}

// The collector's reply codes that blame the data itself, so that sending it again cannot help. Others, such as a
// wrong token or index, are retried: the operator can correct them without losing records.
var hecBadData = map[int]bool{5: true, 6: true, 12: true, 13: true, 15: true}

// Send posts the batch in one request.
func (s *Splunk) Send(ctx context.Context, batch []Record) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, r := range batch {
		at := fmt.Sprintf("%d.%03d", r.Time.Unix(), r.Time.Nanosecond()/int(time.Millisecond))
		if err := enc.Encode(hecEvent{Time: json.Number(at), Host: s.host, Source: Source,
			SourceType: "bastion:" + r.Type, Index: s.index, Event: hecBody{r.Type, r.Data}}); err != nil {
			return fmt.Errorf("%w: %v", ErrRejected, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Splunk "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req) // #nosec G704 -- the collector address comes from operator config
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) // lets the connection be reused
		return nil
	}
	var reply struct {
		Text string `json:"text"`
		Code int    `json:"code"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&reply)
	err = fmt.Errorf("collector answered HTTP %d, code %d %q", resp.StatusCode, reply.Code, reply.Text)
	if resp.StatusCode == http.StatusBadRequest && hecBadData[reply.Code] {
		return fmt.Errorf("%w: %v", ErrRejected, err)
	}
	return err
}

// Close releases idle connections.
func (s *Splunk) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
