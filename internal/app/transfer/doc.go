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
