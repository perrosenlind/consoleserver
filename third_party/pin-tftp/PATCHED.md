# pin/tftp v3.2.0, patched

Copy of github.com/pin/tftp/v3 v3.2.0 (MIT, see LICENSE) with the upstream
tests removed and two changes, both marked `consoleserver patch`:

1. `single_port.go`: the single-port dispatcher sends a packet to a
   transfer's channel while still holding `Server.mu`. Upstream released the
   lock first, so a packet arriving while the transfer ended (any end:
   success, abort, timeout) raced with `chanConnection.close()` and could
   panic with "send on closed channel", taking the whole server process
   down. The send is non-blocking, so holding the lock cannot stall.
2. `connection.go`: `chanConnection.close()` is idempotent.

Wired in through a `replace` directive in the root go.mod. Drop this
directory and the replace once an upstream release fixes the race
(regression test: internal/app/transfer TestTFTPRejectedUploadFlood).
