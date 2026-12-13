package mux

// CoreServices counts the core services, 0 to CoreServices-1, which each
// session routes from a table of its own. Services CoreServices to 255 are
// extensions, routed from an ExtensionTable sessions share.
const CoreServices = 16

// ExtensionHandler serves a stream of an extension service; owner is the
// session's Config.Owner.
type ExtensionHandler func(owner any, st *Stream)

// ExtensionTable routes the extension services. One table serves every
// session given it: it is filled before the first of them starts and only
// read after.
type ExtensionTable struct {
	handlers [256 - CoreServices]ExtensionHandler
}

// Set has service, an extension service, routed to h.
func (t *ExtensionTable) Set(service byte, h ExtensionHandler) {
	if service < CoreServices {
		panic("mux: core service in an extension table")
	}
	t.handlers[service-CoreServices] = h
}

// serviceDispatch is a stream to hand to the handler of its service once the
// record that opened it is read.
type serviceDispatch struct {
	handler   func(*Stream)
	extension ExtensionHandler
	stream    *Stream
}

// RegisterService installs the handler of an internal service. Like every
// service handler it runs on the read loop, outside the session lock, and
// must hand the stream off without blocking: no further record is read
// while it runs.
func (s *Session) RegisterService(service byte, handler func(*Stream)) {
	if service < 1 || service >= CoreServices {
		panic("mux: invalid internal service")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.Services[service] = handler
}

func (s *Session) routeServiceLocked(st *Stream, service byte) {
	if s.rosterOnly && service != 1 {
		st.refuseLocked()
		return
	}
	if service == 0 {
		if s.cfg.RefuseApplication {
			st.refuseLocked()
			return
		}
		// A handler for application streams takes them instead of
		// AcceptStream.
		if h := s.cfg.Services[0]; h != nil {
			s.dispatch = append(s.dispatch, serviceDispatch{handler: h, stream: st})
			return
		}
		select {
		case s.accept <- st:
		default:
			st.refuseLocked()
		}
		return
	}
	if service < CoreServices {
		if h := s.cfg.Services[service]; h != nil {
			s.dispatch = append(s.dispatch, serviceDispatch{handler: h, stream: st})
			return
		}
	} else if t := s.cfg.Extensions; t != nil {
		if h := t.handlers[service-CoreServices]; h != nil {
			s.dispatch = append(s.dispatch, serviceDispatch{extension: h, stream: st})
			return
		}
	}
	st.refuseLocked()
}

// RestrictToRoster resets every open stream and refuses new ones but roster
// sync, while a final roster exchange tells the peer why it is being
// disconnected.
func (s *Session) RestrictToRoster() {
	s.mu.Lock()
	s.rosterOnly = true
	open := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		open = append(open, st)
	}
drain:
	for {
		select {
		case st := <-s.accept:
			st.refuseLocked()
		default:
			break drain
		}
	}
	s.mu.Unlock()
	for _, st := range open {
		st.Reset(CodeRefused)
	}
}

func (st *Stream) finishServiceLocked() {
	if st.serviceTimer == nil {
		return
	}
	st.serviceTimer.Stop()
	st.serviceTimer = nil
	st.s.pendingServices--
}

func (st *Stream) refuseLocked() {
	st.err = &ResetError{Code: CodeRefused}
	st.discardLocked()
	st.s.queueResetLocked(st.id, CodeRefused)
	st.cond.Broadcast()
}
