package agentclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Wire types mirroring internal/agent/netsvc (API.md). They are duplicated
// here on purpose so the app never imports agent packages.

// PingRequest is the body of POST /agent/v1/network/tools/ping.
type PingRequest struct {
	Host     string             `json:"host"`
	Iface    string             `json:"iface,omitempty"`
	Count    int                `json:"count,omitempty"`
	Interval contracts.Duration `json:"interval,omitempty"`
	Timeout  contracts.Duration `json:"timeout,omitempty"` // per reply, ≤10s
	Size     int                `json:"size,omitempty"`
	IPv6     bool               `json:"ipv6,omitempty"`
}

// PingEvent is one reply or timeout.
type PingEvent struct {
	Type  string  `json:"type"` // reply | timeout
	Seq   int     `json:"seq"`
	From  string  `json:"from,omitempty"`
	Bytes int     `json:"bytes,omitempty"`
	RTTMs float64 `json:"rtt_ms,omitempty"`
}

// PingSummary is the final ping summary.
type PingSummary struct {
	Host     string  `json:"host"`
	Addr     string  `json:"addr"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	MaxMs    float64 `json:"max_ms"`
}

// PingResult is the aggregated ping response.
type PingResult struct {
	Events    []PingEvent `json:"events"`
	Summary   PingSummary `json:"summary"`
	Truncated bool        `json:"truncated,omitempty"`
}

// TracerouteRequest is the body of POST /agent/v1/network/tools/traceroute.
type TracerouteRequest struct {
	Host    string             `json:"host"`
	Iface   string             `json:"iface,omitempty"`
	MaxHops int                `json:"max_hops,omitempty"`
	Wait    contracts.Duration `json:"wait,omitempty"`
	IPv6    bool               `json:"ipv6,omitempty"`
}

// Hop is one traceroute hop.
type Hop struct {
	TTL     int     `json:"ttl"`
	Addr    string  `json:"addr,omitempty"`
	RTTMs   float64 `json:"rtt_ms,omitempty"`
	Timeout bool    `json:"timeout,omitempty"`
	Note    string  `json:"note,omitempty"`
}

// TracerouteSummary is the final traceroute summary.
type TracerouteSummary struct {
	Host    string `json:"host"`
	Hops    int    `json:"hops"`
	Reached bool   `json:"reached"`
	Header  string `json:"header,omitempty"`
}

// TracerouteResult is the aggregated traceroute response.
type TracerouteResult struct {
	Events    []Hop             `json:"events"`
	Summary   TracerouteSummary `json:"summary"`
	Truncated bool              `json:"truncated,omitempty"`
}

// DNSRequest is the body of POST /agent/v1/network/tools/dns.
type DNSRequest struct {
	Name      string             `json:"name"`
	Type      string             `json:"type,omitempty"`
	Server    string             `json:"server,omitempty"`
	Transport string             `json:"transport,omitempty"`
	Timeout   contracts.Duration `json:"timeout,omitempty"`
	Iface     string             `json:"iface,omitempty"`
}

// DNSRecord is one resource record.
type DNSRecord struct {
	Section string `json:"section"`
	Name    string `json:"name"`
	RRType  string `json:"rr_type"`
	TTL     uint32 `json:"ttl"`
	Data    string `json:"data"`
}

// DNSSummary is the final DNS lookup result.
type DNSSummary struct {
	Name      string      `json:"name"`
	QType     string      `json:"qtype"`
	Server    string      `json:"server"`
	Rcode     string      `json:"rcode"`
	RTTMs     float64     `json:"rtt_ms"`
	Truncated bool        `json:"truncated,omitempty"`
	Records   []DNSRecord `json:"records"`
}

// DNSResult is the aggregated DNS response.
type DNSResult struct {
	Events    []DNSRecord `json:"events"`
	Summary   DNSSummary  `json:"summary"`
	Truncated bool        `json:"truncated,omitempty"`
}

// TCPTestRequest is the body of POST /agent/v1/network/tools/tcp-test.
type TCPTestRequest struct {
	Host    string             `json:"host"`
	Port    int                `json:"port"`
	Iface   string             `json:"iface,omitempty"`
	Timeout contracts.Duration `json:"timeout,omitempty"`
	IPv6    bool               `json:"ipv6,omitempty"`
}

// TCPTestResult is the TCP test outcome.
type TCPTestResult struct {
	Host   string  `json:"host"`
	Addr   string  `json:"addr"`
	Port   int     `json:"port"`
	Open   bool    `json:"open"`
	RTTMs  float64 `json:"rtt_ms,omitempty"`
	Local  string  `json:"local,omitempty"`
	Error  string  `json:"error,omitempty"`
	Result string  `json:"result"` // open | refused | timeout | error
}

// Neighbor is one ARP/NDP entry.
type Neighbor struct {
	Link  string `json:"link"`
	IP    string `json:"ip"`
	MAC   string `json:"mac,omitempty"`
	State string `json:"state"`
}

// Interface is a host network interface as reported by the agent.
type Interface struct {
	Name       string          `json:"name"`
	Index      int             `json:"index"`
	Kind       string          `json:"kind"`
	MAC        string          `json:"mac,omitempty"`
	MTU        int             `json:"mtu"`
	AdminUp    bool            `json:"admin_up"`
	OperState  string          `json:"oper_state"`
	Addrs      []string        `json:"addrs"`
	SpeedMbps  int             `json:"speed_mbps,omitempty"`
	Driver     string          `json:"driver,omitempty"`
	USBPath    string          `json:"usb_path,omitempty"`
	Parent     string          `json:"parent,omitempty"`
	VLANID     int             `json:"vlan_id,omitempty"`
	Management bool            `json:"management"`
	Owner      string          `json:"owner,omitempty"`
	DHCP       json.RawMessage `json:"dhcp,omitempty"`
}

// CaptureSpec is the body of POST /agent/v1/pcap/captures.
type CaptureSpec struct {
	ID         string             `json:"id,omitempty"`
	Interface  string             `json:"interface"`
	Filter     string             `json:"filter,omitempty"`
	Duration   contracts.Duration `json:"duration,omitempty"`
	MaxBytes   int64              `json:"max_bytes,omitempty"`
	Count      int                `json:"count,omitempty"`
	Snaplen    int                `json:"snaplen,omitempty"`
	Background bool               `json:"background,omitempty"`
	Persistent bool               `json:"persistent,omitempty"`
}

// Capture is a capture's status.
type Capture struct {
	Spec       CaptureSpec `json:"spec"`
	State      string      `json:"state"` // running | completed | stopped | failed
	File       string      `json:"file"`
	Bytes      int64       `json:"bytes"`
	StartedAt  time.Time   `json:"started_at"`
	EndedAt    time.Time   `json:"ended_at,omitzero"`
	StopReason string      `json:"stop_reason,omitempty"`
	Error      string      `json:"error,omitempty"`
}

// RingSpec is the body of POST /agent/v1/pcap/rings.
type RingSpec struct {
	ID         string             `json:"id"`
	Interface  string             `json:"interface"`
	Filter     string             `json:"filter,omitempty"`
	PreWindow  contracts.Duration `json:"pre_window"`
	PostWindow contracts.Duration `json:"post_window,omitempty"`
	FileMB     int                `json:"file_mb,omitempty"`
	FileCount  int                `json:"file_count,omitempty"`
	Snaplen    int                `json:"snaplen,omitempty"`
	Rearm      bool               `json:"rearm,omitempty"`
	Persistent bool               `json:"persistent,omitempty"`
}

// RingOutput is one merged pre/post-trigger file.
type RingOutput struct {
	File        string          `json:"file"`
	TriggeredAt time.Time       `json:"triggered_at"`
	Stats       json.RawMessage `json:"stats,omitempty"`
	Error       string          `json:"error,omitempty"`
}

// Ring is a pre-trigger ring's status.
type Ring struct {
	Spec        RingSpec     `json:"spec"`
	State       string       `json:"state"` // armed | triggered | merging | done | stopped | failed
	StartedAt   time.Time    `json:"started_at"`
	TriggeredAt time.Time    `json:"triggered_at,omitzero"`
	QuotaBytes  int64        `json:"quota_bytes"`
	Outputs     []RingOutput `json:"outputs,omitempty"`
	Error       string       `json:"error,omitempty"`
}

// PcapFile is one capture file in the agent's pcap directory.
type PcapFile struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// MaxToolDuration bounds one tool call (the agent caps runs at 5 minutes).
const MaxToolDuration = 5*time.Minute + 30*time.Second

// long runs a call on the no-timeout client bounded by MaxToolDuration
// (or ctx's own deadline when sooner).
func (c *Client) long(ctx context.Context, method, path string, q url.Values, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, MaxToolDuration)
	defer cancel()
	return c.do(ctx, c.poll, method, path, q, in, out)
}

func seg(s string) string { return url.PathEscape(s) }

// Ping runs ping on the agent.
func (c *Client) Ping(ctx context.Context, req PingRequest) (PingResult, error) {
	var r PingResult
	err := c.long(ctx, http.MethodPost, "/agent/v1/network/tools/ping", nil, req, &r)
	return r, err
}

// Traceroute runs traceroute on the agent.
func (c *Client) Traceroute(ctx context.Context, req TracerouteRequest) (TracerouteResult, error) {
	var r TracerouteResult
	err := c.long(ctx, http.MethodPost, "/agent/v1/network/tools/traceroute", nil, req, &r)
	return r, err
}

// DNSLookup runs a DNS query on the agent.
func (c *Client) DNSLookup(ctx context.Context, req DNSRequest) (DNSResult, error) {
	var r DNSResult
	err := c.long(ctx, http.MethodPost, "/agent/v1/network/tools/dns", nil, req, &r)
	return r, err
}

// TCPTest attempts one TCP connection from the agent.
func (c *Client) TCPTest(ctx context.Context, req TCPTestRequest) (TCPTestResult, error) {
	var r TCPTestResult
	err := c.long(ctx, http.MethodPost, "/agent/v1/network/tools/tcp-test", nil, req, &r)
	return r, err
}

// Neighbors lists the ARP/NDP table, optionally for one interface.
func (c *Client) Neighbors(ctx context.Context, iface string) ([]Neighbor, error) {
	var q url.Values
	if iface != "" {
		q = url.Values{"iface": {iface}}
	}
	var p contracts.Page[Neighbor]
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/network/tools/neighbors", q, nil, &p)
	return p.Items, err
}

// Interfaces lists host network interfaces.
func (c *Client) Interfaces(ctx context.Context) ([]Interface, error) {
	var p contracts.Page[Interface]
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/network/interfaces", nil, nil, &p)
	return p.Items, err
}

// StartCapture starts a capture.
func (c *Client) StartCapture(ctx context.Context, spec CaptureSpec) (Capture, error) {
	var r Capture
	err := c.do(ctx, c.hc, http.MethodPost, "/agent/v1/pcap/captures", nil, spec, &r)
	return r, err
}

// ListCaptures lists captures.
func (c *Client) ListCaptures(ctx context.Context) ([]Capture, error) {
	var p contracts.Page[Capture]
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/pcap/captures", nil, nil, &p)
	return p.Items, err
}

// GetCapture returns one capture.
func (c *Client) GetCapture(ctx context.Context, id string) (Capture, error) {
	var r Capture
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/pcap/captures/"+seg(id), nil, nil, &r)
	return r, err
}

// StopCapture stops a running capture.
func (c *Client) StopCapture(ctx context.Context, id string) (Capture, error) {
	var r Capture
	err := c.do(ctx, c.hc, http.MethodPost, "/agent/v1/pcap/captures/"+seg(id)+"/stop", nil, nil, &r)
	return r, err
}

// StartRing arms a pre-trigger ring.
func (c *Client) StartRing(ctx context.Context, spec RingSpec) (Ring, error) {
	var r Ring
	err := c.do(ctx, c.hc, http.MethodPost, "/agent/v1/pcap/rings", nil, spec, &r)
	return r, err
}

// ListRings lists pre-trigger rings.
func (c *Client) ListRings(ctx context.Context) ([]Ring, error) {
	var p contracts.Page[Ring]
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/pcap/rings", nil, nil, &p)
	return p.Items, err
}

// GetRing returns one ring.
func (c *Client) GetRing(ctx context.Context, id string) (Ring, error) {
	var r Ring
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/pcap/rings/"+seg(id), nil, nil, &r)
	return r, err
}

// TriggerRing triggers an armed ring (409 unless armed).
func (c *Client) TriggerRing(ctx context.Context, id string) (Ring, error) {
	var r Ring
	err := c.do(ctx, c.hc, http.MethodPost, "/agent/v1/pcap/rings/"+seg(id)+"/trigger", nil, nil, &r)
	return r, err
}

// StopRing stops a ring without merging.
func (c *Client) StopRing(ctx context.Context, id string) (Ring, error) {
	var r Ring
	err := c.do(ctx, c.hc, http.MethodPost, "/agent/v1/pcap/rings/"+seg(id)+"/stop", nil, nil, &r)
	return r, err
}

// ListPcapFiles lists capture files on the agent.
func (c *Client) ListPcapFiles(ctx context.Context) ([]PcapFile, error) {
	var p contracts.Page[PcapFile]
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/pcap/files", nil, nil, &p)
	return p.Items, err
}

// DownloadPcapFile streams a capture file. The caller closes the reader.
func (c *Client) DownloadPcapFile(ctx context.Context, name string) (io.ReadCloser, error) {
	return c.stream(ctx, "/agent/v1/pcap/files/"+seg(name))
}

// DownloadCapture streams the file of capture id. The caller closes the reader.
func (c *Client) DownloadCapture(ctx context.Context, id string) (io.ReadCloser, error) {
	return c.stream(ctx, "/agent/v1/pcap/captures/"+seg(id)+"/file")
}

func (c *Client) stream(ctx context.Context, p string) (io.ReadCloser, error) {
	resp, err := c.Do(ctx, http.MethodGet, p, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, ResponseError(resp)
	}
	return resp.Body, nil
}
