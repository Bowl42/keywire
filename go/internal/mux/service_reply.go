package mux

// ReplyAndClose sends a service rejection without waiting for flow-control
// credit on the read loop. A peer withholding credit gets a reset instead.
func (st *Stream) ReplyAndClose(status byte) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.err != nil || st.closeWrite {
		return
	}
	if st.sendWindow == 0 || s.connSend == 0 {
		st.refuseLocked()
		return
	}
	st.sendWindow--
	s.connSend--
	st.out.Write([]byte{status})
	st.closeWrite = true
	s.markReadyLocked(st)
	st.cond.Broadcast()
}
