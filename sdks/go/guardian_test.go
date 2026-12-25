package guardian

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOwnershipCheckStatus(t *testing.T) {
	for _, tc := range []struct {
		code                        int
		body                        string
		checked, allowed, violation bool
	}{
		{200, `{"allowed":true,"violation":false}`, true, true, false},
		{200, `{"allowed":false,"violation":true}`, true, false, true},
		{200, `{"allowed":true}`, false, true, false},
		{401, `{"error":"unauthorized"}`, false, true, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			io.WriteString(w, tc.body)
		}))
		got := NewClient(srv.URL).AssertOwner(context.Background(), "a", "b", "order", "/", "GET", "127.0.0.1")
		srv.Close()
		if got.Checked != tc.checked || got.Allowed != tc.allowed || got.Violation != tc.violation {
			t.Errorf("response %v: got %+v", tc, got)
		}
	}
}
