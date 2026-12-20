package graphql

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// FuzzCheck checks arbitrary GraphQL requests, as JSON and as
// application/graphql bodies. It must not panic, also for deeply nested or
// self-referencing queries.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		`{"query":"{ user(id: 1) { name posts { title } } }"}`,
		`[{"query":"{ a }"},{"query":"{ b }"}]`,
		`{"query":"query Q($id: ID!) { user(id: $id) { ...F } } fragment F on User { name ...F }","variables":{"id":"1"}}`,
		`{"query":"{ __schema { types { name } } }"}`,
		`{"query":"{ a: x b: x c: x }"}`,
		`{ user { name } }`,
		`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`,
		`{"query":`, ``,
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	g, err := New(Config{Paths: []string{"/graphql"}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, body []byte, raw bool) {
		r := httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if raw {
			r.Header.Set("Content-Type", "application/graphql")
		}
		g.Check(r, body)
	})
}
