// JSON mirror of the host-agent network-service API (internal/agent/netsvc/API.md),
// proxied 1:1 by csd-app under /api/v1/network, /api/v1/services and /api/v1/captures.
// Go durations are strings ("60s"); Go time.Duration without a text marshaller (DHCP
// client lease) is integer nanoseconds.

export type RFC3339 = string;
export type GoDuration = string;

export interface Page<T> {
  items: T[];
  next_cursor?: string;
}

// ---------- interfaces ----------

export type IfaceKind = 'ethernet' | 'wifi' | 'usb-ethernet' | 'vlan' | 'bridge' | 'loopback' | 'other';
export type IfaceOwner = 'networkmanager' | 'dhcpcd' | 'systemd-networkd' | 'csd' | '';

export interface DhcpClientLease {
  addr: string;
  router?: string;
  dns?: string[];
  server?: string;
  /** nanoseconds */
  duration: number;
  /** nanoseconds (T1) */
  renew_after: number;
  acquired: RFC3339;
}

export interface DhcpClientStatus {
  running: boolean;
  lease?: DhcpClientLease;
  last_error?: string;
  attempts: number;
  since: RFC3339;
}

export interface NetInterface {
  name: string;
  index: number;
  kind: IfaceKind;
  mac?: string;
  mtu: number;
  admin_up: boolean;
  oper_state: string;
  addrs: string[] | null;
  speed_mbps?: number;
  driver?: string;
  usb_path?: string;
  parent?: string;
  vlan_id?: number;
  management: boolean;
  owner?: IfaceOwner;
  dhcp?: DhcpClientStatus;
}

export interface Snapshot {
  link: string;
  exists: boolean;
  admin_up: boolean;
  addrs?: string[];
  routes?: { link: string; dst: string; gateway?: string; metric?: number }[];
  dhcp: boolean;
  parent?: string;
  vlan_id?: number;
}

export type TxState = 'pending' | 'confirmed' | 'reverted';

export interface Transaction {
  id: string;
  link: string;
  description: string;
  state: TxState;
  created_at: RFC3339;
  deadline: RFC3339;
  before: Snapshot;
  revert_error?: string;
}

export interface ChangeResult {
  applied: boolean;
  pending: boolean;
  transaction?: Transaction;
  interface?: NetInterface;
}

export interface ChangeOpts {
  takeover?: boolean;
  revert_after?: GoDuration;
  persistent?: boolean;
}

export interface StaticRequest extends ChangeOpts {
  addrs: string[];
  gateway?: string;
  gateway6?: string;
}

export interface VlanRequest {
  parent: string;
  id: number;
  name?: string;
  persistent?: boolean;
}

// ---------- tools ----------

export type ToolName = 'ping' | 'traceroute' | 'dns' | 'tcp-test';

export interface PingRequest {
  host: string;
  iface?: string;
  count?: number;
  interval?: GoDuration;
  timeout?: GoDuration;
  size?: number;
  ipv6?: boolean;
}
export interface TracerouteRequest {
  host: string;
  iface?: string;
  max_hops?: number;
  wait?: GoDuration;
  ipv6?: boolean;
}
export interface DnsRequest {
  name: string;
  type?: string;
  server?: string;
  transport?: 'udp' | 'tcp';
  timeout?: GoDuration;
  iface?: string;
}
export interface TcpTestRequest {
  host: string;
  port: number;
  iface?: string;
  timeout?: GoDuration;
  ipv6?: boolean;
}

export interface PingEvent {
  type: 'reply' | 'timeout';
  seq: number;
  from?: string;
  bytes?: number;
  rtt_ms?: number;
}
export interface PingSummary {
  type: 'summary';
  host: string;
  addr: string;
  sent: number;
  received: number;
  loss_pct: number;
  min_ms: number;
  avg_ms: number;
  max_ms: number;
}
export interface HopEvent {
  type: 'hop';
  ttl: number;
  addr?: string;
  rtt_ms?: number;
  timeout?: boolean;
  note?: string;
}
export interface TraceSummary {
  type: 'summary';
  host: string;
  hops: number;
  reached: boolean;
  header?: string;
}
export interface DnsRecord {
  type: 'record';
  section: string;
  name: string;
  rr_type: string;
  ttl: number;
  data: string;
}
export interface DnsSummary {
  type: 'summary';
  name: string;
  qtype: string;
  server: string;
  rcode: string;
  rtt_ms: number;
  truncated?: boolean;
  records?: DnsRecord[];
}
export interface TcpSummary {
  type: 'summary';
  host: string;
  addr: string;
  port: number;
  open: boolean;
  rtt_ms?: number;
  local?: string;
  error?: string;
  result: 'open' | 'refused' | 'timeout' | 'error';
}

export type ToolEvent = { type: string; [k: string]: unknown };

export interface Neighbor {
  link: string;
  ip: string;
  mac?: string;
  state: string;
}

// ---------- process supervisor ----------

export interface ProcStatus {
  state: 'starting' | 'running' | 'backoff' | 'stopped' | 'exited' | 'failed';
  pid?: number;
  restarts: number;
  started_at?: RFC3339;
  last_exit?: RFC3339;
  last_error?: string;
}

// ---------- dnsmasq ----------

export interface DnsmasqDhcp {
  enabled: boolean;
  subnet: string;
  range_start?: string;
  range_end?: string;
  gateway?: string;
  dns_servers?: string[];
  lease_time?: GoDuration;
  domain?: string;
}
export interface DnsLocalRecord {
  name: string;
  addrs: string[];
  wildcard?: boolean;
}
export interface DnsmasqDns {
  enabled: boolean;
  records?: DnsLocalRecord[];
  upstreams?: string[];
  use_system_resolv?: boolean;
}
export interface DnsmasqSpec {
  id: string;
  interface: string;
  dhcp: DnsmasqDhcp;
  dns: DnsmasqDns;
  persistent: boolean;
}
export interface DnsmasqStatus {
  spec: DnsmasqSpec;
  paths?: { config: string; leases: string; pid: string };
  process: ProcStatus;
}
export interface DhcpLease {
  expires?: RFC3339;
  infinite?: boolean;
  mac?: string;
  iaid?: string;
  ip: string;
  hostname?: string;
  client_id?: string;
}

// ---------- NAT ----------

export interface NatRule {
  id: string;
  from_interface?: string;
  from_subnet?: string;
  to: string;
  masquerade: boolean;
  persistent: boolean;
}
export interface NatStatus {
  rules: NatRule[] | null;
  ip_forward_managed: boolean;
  previous_ip_forward?: string;
}

// ---------- Wi-Fi AP ----------

export type WifiSecurity = 'wpa2' | 'wpa3' | 'wpa2-wpa3';

export interface WifiApSpec {
  id: string;
  interface: string;
  ssid: string;
  security: WifiSecurity;
  channel: number;
  country: string;
  hidden?: boolean;
  confirm_management?: boolean;
  persistent: boolean;
}
/** Create request: the spec plus the write-only passphrase. */
export interface WifiApRequest extends WifiApSpec {
  passphrase: string;
}
export interface WifiApStatus {
  spec: WifiApSpec;
  state: string;
  process?: ProcStatus;
}
export interface ServiceApSpec {
  id: string;
  ap: WifiApSpec;
  address: string;
  range_start?: string;
  range_end?: string;
  lease_time?: GoDuration;
  records?: DnsLocalRecord[];
  dns_upstreams?: string[];
  upstream?: string;
  persistent: boolean;
}
export interface ServiceApRequest extends ServiceApSpec {
  passphrase: string;
}
export interface ServiceApStatus {
  spec: ServiceApSpec;
  state: string;
  address_added: boolean;
  ap?: WifiApStatus;
  dnsmasq?: DnsmasqStatus;
  nat?: NatRule;
}

// ---------- NTP ----------

export interface NtpServer {
  host: string;
  pool?: boolean;
  iburst?: boolean;
  prefer?: boolean;
}
export interface NtpConfig {
  servers: NtpServer[];
  serve_interfaces?: string[];
  persistent: boolean;
}
export interface NtpTracking {
  ref_id: string;
  ref_name: string;
  stratum: number;
  ref_time?: RFC3339;
  system_offset_s: number;
  last_offset_s: number;
  rms_offset_s: number;
  frequency_ppm: number;
  residual_freq_ppm: number;
  skew_ppm: number;
  root_delay_s: number;
  root_dispersion_s: number;
  update_interval_s: number;
  leap: string;
  synced: boolean;
}
export interface NtpSource {
  mode: string;
  state: string;
  name: string;
  stratum: number;
  poll_log2: number;
  reach: number;
  last_rx_s: number;
  adjusted_offset_s: number;
  measured_offset_s: number;
  error_s: number;
}
export interface NtpStatus {
  config: NtpConfig;
  tracking?: NtpTracking;
  sources: NtpSource[] | null;
  timezone?: string;
  errors?: string[];
}

// ---------- syslog ----------

export interface SyslogReceiverConfig {
  id: string;
  interfaces: string[];
  port?: number;
  udp: boolean;
  tcp: boolean;
  max_message?: number;
  persistent: boolean;
}
export interface SyslogReceiverStats {
  received: number;
  dropped: number;
  oversize: number;
  errors: number;
  tcp_conns: number;
  tcp_rejected: number;
  last_received_ns?: number;
}
export interface SyslogReceiverStatus {
  config: SyslogReceiverConfig;
  state: 'running' | 'stopped' | 'failed' | string;
  listen?: string[];
  error?: string;
  stats: SyslogReceiverStats;
}
export interface SyslogStats {
  received: number;
  dropped_out: number;
  out_len: number;
  out_cap: number;
  ring_size: number;
  last_seq: number;
  receivers: Record<string, SyslogReceiverStats> | null;
}
export interface SyslogMessage {
  seq: number;
  received: RFC3339;
  receiver: string;
  transport: string;
  remote: string;
  local: string;
  format: string;
  facility: number;
  severity: number;
  timestamp?: RFC3339;
  hostname?: string;
  app?: string;
  procid?: string;
  msgid?: string;
  structured_data?: string;
  message: string;
}
export interface SyslogMessagePage {
  items: SyslogMessage[] | null;
  next_seq: number;
  missed?: number;
}

// ---------- packet capture ----------

export interface PcapLimits {
  max_concurrent: number;
  max_capture_bytes: number;
  ring_quota_bytes: number;
  max_ring_file_mb: number;
  max_ring_files: number;
  max_duration: GoDuration;
  default_duration: GoDuration;
  max_window: GoDuration;
}
export interface PcapLimitsResponse {
  limits: PcapLimits;
  usage: { running: number; ring_bytes: number };
}
export interface CaptureSpec {
  id?: string;
  interface: string;
  filter?: string;
  duration?: GoDuration;
  max_bytes?: number;
  count?: number;
  snaplen?: number;
  background?: boolean;
  persistent?: boolean;
}
export type CaptureState = 'running' | 'completed' | 'stopped' | 'failed' | string;
export interface Capture {
  spec: CaptureSpec & { id: string };
  state: CaptureState;
  file: string;
  bytes: number;
  started_at: RFC3339;
  ended_at?: RFC3339;
  stop_reason?: string;
  error?: string;
}
export interface RingSpec {
  id: string;
  interface: string;
  filter?: string;
  pre_window: GoDuration;
  post_window?: GoDuration;
  file_mb?: number;
  file_count?: number;
  snaplen?: number;
  rearm?: boolean;
  persistent?: boolean;
}
export interface MergeStats {
  files: number;
  packets: number;
  dropped: number;
  truncated: number;
  first?: RFC3339;
  last?: RFC3339;
}
export interface RingOutput {
  file: string;
  triggered_at: RFC3339;
  stats: MergeStats;
  error?: string;
}
export type RingState = 'armed' | 'triggered' | 'merging' | 'stopped' | 'failed' | string;
export interface Ring {
  spec: RingSpec;
  state: RingState;
  started_at: RFC3339;
  triggered_at?: RFC3339;
  quota_bytes: number;
  outputs?: RingOutput[] | null;
  error?: string;
}
export interface PcapFile {
  name: string;
  size: number;
  mod_time: RFC3339;
}
export interface FilterValidation {
  valid: boolean;
  program?: string;
}

// ---------- console → PCAP (PROVISIONAL: response shape not yet specified) ----------

export type ConvertFormat = 'pcap' | 'pcapng';

export interface ConvertStats {
  lines: number;
  long_lines: number;
  packets: number;
  bytes: number;
  truncated: number;
  synthesized: number;
  skipped: number;
  skip_reasons: Record<string, number>;
  interfaces: string[];
}
export interface ConvertResult {
  /** Path relative to the files root, e.g. "pcap/console-20261128T101500Z.pcap". */
  path: string;
  name: string;
  size?: number;
  parser?: string;
  format?: string;
  stats: ConvertStats;
}
