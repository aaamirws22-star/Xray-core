// Xray bridge: exposes the upstream server's background workers without
// binding its own UDP listeners. This file is additive only; it does not
// modify any upstream wire behavior. The Xray inbound feeds DNS packets to
// Server.HandlePacket and writes the returned responses back, while this
// method starts the exact same deferred-session processors and session
// cleanup loop that Server.Run starts.
package udpserver

import "context"

// StartBackground starts the deferred-session processors and the session
// cleanup loop exactly as Server.Run does, but without opening UDP
// listeners. The caller feeds packets via HandlePacket and must call the
// returned stop function (and wait for done) on shutdown.
func (s *Server) StartBackground(ctx context.Context) (stop func(), done <-chan struct{}) {
	runCtx, cancel := context.WithCancel(ctx)
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		s.sessionCleanupLoop(runCtx)
	}()
	s.deferredDNSSession.Start(runCtx)
	s.deferredConnectSession.Start(runCtx)
	return cancel, cleanupDone
}
