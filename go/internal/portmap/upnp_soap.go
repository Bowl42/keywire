package portmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// soapError is a UPnP fault, such as 718 for a port already taken.
type soapError struct {
	action string
	code   int
}

func (e *soapError) Error() string {
	return fmt.Sprintf("portmap: UPnP %s: error %d", e.action, e.code)
}

// soapCall invokes action on the service with args in order and returns the
// response body.
func soapCall(ctx context.Context, d igd, action string, args ...[2]string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:`)
	b.WriteString(action + ` xmlns:u="`)
	_ = xml.EscapeText(&b, []byte(d.service))
	b.WriteString(`">`)
	for _, a := range args {
		b.WriteString("<" + a[0] + ">")
		_ = xml.EscapeText(&b, []byte(a[1]))
		b.WriteString("</" + a[0] + ">")
	}
	b.WriteString("</u:" + action + "></s:Body></s:Envelope>")
	header := http.Header{
		"Content-Type": {`text/xml; charset="utf-8"`},
		"Soapaction":   {`"` + d.service + "#" + action + `"`},
	}
	body, err := httpDo(ctx, http.MethodPost, d.control, header, b.Bytes())
	var se *statusError
	if errors.As(err, &se) {
		if code, err := strconv.Atoi(xmlValue(se.body, "errorCode")); err == nil {
			return nil, &soapError{action: action, code: code}
		}
	}
	return body, err
}

// xmlValue returns the text of the first element with the local name.
func xmlValue(body []byte, name string) string {
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == name {
			var v string
			if dec.DecodeElement(&v, &se) != nil {
				return ""
			}
			return strings.TrimSpace(v)
		}
	}
}
