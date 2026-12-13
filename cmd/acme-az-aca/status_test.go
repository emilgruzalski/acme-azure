package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCycleStatus(t *testing.T) {
	get := func(t *testing.T, s *cycleStatus) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
		var body map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	s := &cycleStatus{}
	if body := get(t, s); body["healthy"] != true || body["last_check"] != nil {
		t.Errorf("before first cycle: got %v", body)
	}

	s.record(errors.New("key vault unreachable"), nil, time.Hour)
	body := get(t, s)
	if body["healthy"] != false || body["last_error"] != "key vault unreachable" {
		t.Errorf("after failed cycle: got %v", body)
	}
	if body["last_check"] == nil || body["last_success"] != nil {
		t.Errorf("after failed cycle: got %v", body)
	}
	if body["consecutive_failures"] != float64(1) || body["next_check"] == nil || body["certificate_expires"] != nil {
		t.Errorf("after failed cycle: got %v", body)
	}

	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	s.record(nil, &expires, 24*time.Hour)
	body = get(t, s)
	if body["healthy"] != true || body["last_error"] != nil || body["last_success"] == nil {
		t.Errorf("after successful cycle: got %v", body)
	}
	if body["consecutive_failures"] != float64(0) || body["certificate_expires"] != "2027-03-01T00:00:00Z" {
		t.Errorf("after successful cycle: got %v", body)
	}

	// A failed cycle that never reached Key Vault keeps the last known expiry.
	s.record(errors.New("boom"), nil, time.Hour)
	if body = get(t, s); body["certificate_expires"] != "2027-03-01T00:00:00Z" {
		t.Errorf("expiry forgotten after a failure: got %v", body)
	}
}
