package observe_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/observe"
)

func TestLogSaysWhyConnectionsAndStreamsEnded(t *testing.T) {
	var out bytes.Buffer
	o := observe.Log(slog.New(slog.NewTextHandler(&out, nil)))
	ctx := context.Background()
	o.Event(ctx, observe.Event{Name: "keywire.conn.down", Attrs: []observe.Attr{observe.S("conn", "7"), observe.MS("reason", "path_reset"), observe.D("lifetime", 40*time.Second)}})
	o.Event(ctx, observe.Event{Name: "keywire.stream.end", Attrs: []observe.Attr{observe.S("stream", "7/3"), observe.MS("how", "conn_ended"), observe.I("bytes_in", 12)}})
	o.Event(ctx, observe.Event{Name: "keywire.stream.end", Attrs: []observe.Attr{observe.S("stream", "7/5"), observe.MS("how", "closed")}})
	o.Event(ctx, observe.Event{Name: "keywire.conn.up", Attrs: []observe.Attr{observe.S("conn", "8")}})
	_, end := o.Start(ctx, observe.Op{Name: "keywire.connect"})
	end(observe.End{})
	got := out.String()
	for _, want := range []string{"conn=7 reason=path_reset lifetime=40s", "stream=7/3 how=conn_ended bytes_in=12"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "7/5") || strings.Contains(got, "conn=8") || strings.Count(got, "\n") != 2 {
		t.Fatalf("logged more than endings:\n%s", got)
	}
}
