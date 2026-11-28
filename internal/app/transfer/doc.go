// Package transfer implements file-transfer clients and servers (§60, §61).
//
// # Clients
//
// Client.Run performs one get (remote -> local files root) or put (local ->
// remote) over TFTP, FTP, FTPS (explicit or implicit), SFTP or SCP (legacy
// rcp protocol over golang.org/x/crypto/ssh). Every transfer supports:
//   - source-address or interface binding (Request.SourceAddress /
//     Request.Interface) so traffic leaves through the management or lab
//     interface chosen by the operator;
//   - progress counters, an overall timeout, an idle timeout and
//     cancellation through the context;
//   - an optional throughput limit (bytes per second, token bucket);
//   - credentials resolved at run time through a CredentialProvider by
//     reference. Secrets never appear in Request, Job, logs or errors.
//
// JobManager runs transfers asynchronously with bounded concurrency and a
// bounded job history.
//
// # Servers
//
// Services (TFTP, HTTP, HTTPS, FTP, FTPS, SFTP+SCP) are created from a
// ServerConfig and run under ServiceManager. Each service:
//   - is chrooted to a directory inside the files root via os.Root, so
//     neither ".." nor symlinks can escape it;
//   - binds only the explicit addresses (or named interfaces) it is
//     configured with. Wildcard addresses (0.0.0.0, ::) are refused unless
//     AllowAllInterfaces is set. FTP passive data sockets bind to the same
//     local IP the control connection arrived on and only accept the
//     control connection's peer;
//   - is either persistent (re-created at boot by the caller from
//     ServiceManager.PersistentConfigs) or temporary (auto-stops after
//     ServerConfig.Duration, default 1h);
//   - has uploads disabled by default; when enabled, uploads are written to
//     a temp file and renamed into place, and are bounded by MaxFileSize and
//     a per-run UploadQuota;
//   - authenticates users with passwords looked up via CredentialProvider
//     (constant-time compare) and, for SFTP/SCP, authorized public keys. The
//     SSH host key is generated once (ed25519) and persisted under StateDir.
//
// # TFTP single-port mode and the patched pin/tftp
//
// The TFTP server runs github.com/pin/tftp/v3 in single-port mode: every
// transfer is answered from the bound service socket, so no per-transfer
// socket is ever opened. Standard TFTP (a new ephemeral socket per
// transfer) was rejected because the library binds that socket to the
// destination address reported by IP_PKTINFO and silently falls back to
// the wildcard address when the control message is missing or the request
// came in on a broadcast address, which would break the explicit-bind rule
// above; it also breaks link-local binds (no zone) and starts a second
// transfer for every retransmitted request.
//
// Upstream v3.2.0 single-port mode has a crash bug: the dispatcher looked
// up a transfer's channel under the server lock, released the lock and only
// then sent the packet, while chanConnection.close (called under the lock
// at the end of every transfer: success, abort, timeout) closed that
// channel. A client retransmitting a request or packet as its transfer
// ended (for example an upload rejected by policy or quota) could make the
// server panic with "send on closed channel" and take csd-app down.
// Avoiding our own abort path would not help (normal ends close the
// channel too), and recovering is not possible (the panic is in the
// library's serve loop). The module is therefore replaced (go.mod
// `replace`) by third_party/pin-tftp, v3.2.0 with a minimal patch: the
// non-blocking send happens while the lock is held, and close is
// idempotent. TestTFTPRejectedRequestFlood reproduces the race under -race
// against upstream and guards the fix. Drop the copy once an upstream
// release fixes it (third_party/pin-tftp/PATCHED.md).
//
// # Privileged ports
//
// The protocol default ports are privileged (TFTP 69, FTP 21, SSH 22, HTTP
// 80, HTTPS 443, FTPS implicit 990). Binding them as the unprivileged csd
// user requires CAP_NET_BIND_SERVICE, e.g. in the systemd unit:
//
//	AmbientCapabilities=CAP_NET_BIND_SERVICE
//	CapabilityBoundingSet=CAP_NET_BIND_SERVICE
//
// or `setcap cap_net_bind_service=+ep /usr/bin/csd-app`. Alternatively
// configure unprivileged ports (e.g. 6969, 2121, 2222, 8080, 8443); all
// ports are configurable per bind address. When a bind fails with EACCES on
// a port below 1024 the error says so explicitly. Port 22 is usually taken
// by the host sshd: bind SFTP to a different address or port.
package transfer
