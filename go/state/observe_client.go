package state

import (
	"context"
	"io"
)

// Info asks the Node of itself. It fails if the Node's frame bound
// exceeds the Client's. Subsequent requests on the same connection use
// the advertised bound. Info returns ErrFull past 64 live connections.
func (cl *Client) Info(ctx context.Context) (result Info, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "info", "", nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedInfo(ctx)
	completed = true
	return
}

// Command submits command name. Submitting the same id again never runs
// it twice. It returns a *Rejection if the Node refused the command, a
// *Failure if it could not take it, and ErrOutcomeUnknown if the
// connection or ctx ended after it was sent and before the answer, the
// Node cannot tell whether its commit took effect, or its answer broke the
// protocol (then also ErrInvalidExchange). It drops the command's result;
// CommandResult returns it.
func (cl *Client) Command(ctx context.Context, id [16]byte, name string, payload []byte) error {
	_, err := cl.CommandResult(ctx, id, name, payload)
	return err
}

// CommandResult is Command, returning the result the command's handler
// set (Call.SetResult) once it is accepted: empty if it set none or the
// Node predates results. A resend under the same id within the outcome
// window gets the same result, the handler not run again.
func (cl *Client) CommandResult(ctx context.Context, id [16]byte, name string, payload []byte) (result []byte, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "command", name, id[:])
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedCommand(ctx, id, name, payload)
	completed = true
	return
}

// Outcome reads back the outcome of this device's command id without
// sending its payload. Only OutcomeAccepted and OutcomeRejected are
// definitive; within the outcome window a resend under the same id
// remains the way to settle a command (spec/state.md, 2.4). It drops an
// accepted command's result; OutcomeResult returns it.
func (cl *Client) Outcome(ctx context.Context, id [16]byte) (OutcomeStatus, error) {
	st, _, err := cl.OutcomeResult(ctx, id)
	return st, err
}

// OutcomeResult is Outcome, returning also the result of an accepted
// command: empty if its handler set none or the Node predates results.
func (cl *Client) OutcomeResult(ctx context.Context, id [16]byte) (status OutcomeStatus, result []byte, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "read_outcome", "", id[:])
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	status, result, err = cl.observedOutcome(ctx, id)
	completed = true
	return
}

// Query asks the Node query name of args and returns its answer.
func (cl *Client) Query(ctx context.Context, name string, args []byte) (result []byte, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "query", name, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedQuery(ctx, name, args)
	completed = true
	return
}

// ReadLog returns up to limit entries of log just before before, under
// epoch, in one LogBatch in log order: fewer when the log starts later. It
// fails with Failure "stale" once the log has moved on from epoch or no
// longer keeps those entries. The Node sends them in pages, the latest
// first; each must end where the one after it began.
func (cl *Client) ReadLog(ctx context.Context, log string, epoch [16]byte, before, limit uint64) (result LogBatch, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "read_log", log, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedReadLog(ctx, log, epoch, before, limit)
	completed = true
	return
}

// ReadBlob writes blob name to w from o.From, one Write per chunk, each
// verified against the blob's hash list first. On an error the BlobInfo
// tells where to resume: Next is the chunk boundary after the last chunk
// w took and Digest the blob's (o.From, if the error came before the Node
// told them). A Node whose blob changed since o.From answers changed.
func (cl *Client) ReadBlob(ctx context.Context, name string, w io.Writer, o BlobRead) (result BlobInfo, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "read_blob", name, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedReadBlob(ctx, name, w, o)
	completed = true
	return
}

// WriteBlob writes size bytes of r as a blob under prefix and returns the
// name the Node gave it. It reads r once to hash it, then sends the
// chunks the Node's sink does not already hold: called again with the
// same bytes after a cut, it resumes. A chunk of r that changed since it
// was hashed fails changed before it is sent.
func (cl *Client) WriteBlob(ctx context.Context, prefix string, r io.ReaderAt, size uint64) (result string, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "write_blob", prefix, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedWriteBlob(ctx, prefix, r, size)
	completed = true
	return
}

// Subscribe follows collection on the Node from cursor from (nil for
// every live row).
func (cl *Client) Subscribe(ctx context.Context, collection string, from *Cursor) (result *Subscription, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "subscribe", collection, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else if err != nil {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedSubscribe(ctx, collection, from)
	completed = true
	return
}

// SubscribeLog follows log on the Node from from.
func (cl *Client) SubscribeLog(ctx context.Context, log string, from LogFrom) (result *LogSubscription, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "subscribe_log", log, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else if err != nil {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedSubscribeLog(ctx, log, from)
	completed = true
	return
}

// OpenChannel opens channel name with payload. Ending ctx abandons the
// channel.
func (cl *Client) OpenChannel(ctx context.Context, name string, payload []byte) (result Channel, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "open_channel", name, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else if err != nil {
				report.finish(err)
			}
		}()
	}
	result, err = cl.observedOpenChannel(ctx, name, payload)
	completed = true
	return
}
