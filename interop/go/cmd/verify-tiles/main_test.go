package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

func TestHashOnlyTiles(t *testing.T) {
	leaf := tlog.RecordHash([]byte("independent expected receipt"))
	tree := tlog.Tree{N: 1, Hash: leaf}
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path != "/tile/0/000.p/1" {
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Write(leaf[:])
	}))
	defer server.Close()
	if err := inclusion(tree, 0, leaf, &tileReader{base: server.URL}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"tamper", "truncate"} {
		if err := inclusion(tree, 0, leaf, &tileReader{base: server.URL, mode: mode}); err == nil {
			t.Fatalf("%s accepted", mode)
		}
	}
	bad := leaf
	bad[0] ^= 1
	if err := inclusion(tree, 0, bad, &tileReader{base: server.URL}); err == nil {
		t.Fatal("wrong leaf accepted")
	}
	for _, path := range paths {
		if strings.Contains(path, "entries") {
			t.Fatal("entry requested")
		}
	}
	if _, err := (&tileReader{base: server.URL}).ReadTiles([]tlog.Tile{{H: 8, L: -1, W: 1}}); err == nil {
		t.Fatal("entry tile accepted")
	}
	t.Logf("accepted independently expected leaf; rejected mutations; hash requests: %v", paths)
}
