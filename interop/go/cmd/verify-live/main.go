// verify-live checks an exact gateway-returned note against pinned vkeys.
package main

import (
	"fmt"
	"os"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	if len(os.Args) != 4 {
		panic("usage: verify-live NOTE LOG_VKEY WITNESS_VKEY")
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	l, err := note.NewVerifier(os.Args[2])
	if err != nil {
		panic(err)
	}
	w, err := torchwood.NewCosignatureVerifier(os.Args[3])
	if err != nil {
		panic(err)
	}
	n, err := note.Open(b, note.VerifierList(l, w))
	if err != nil {
		panic(err)
	}
	if len(n.Sigs) != 2 {
		panic("expected log and required external witness")
	}
	// Requiring the external key is intentional: log-only acceptance is insufficient.
	if _, err := note.Open(b, note.VerifierList(w)); err != nil {
		panic(err)
	}
	fmt.Printf("PASS: gateway note verified by pinned log and external witness %s\n", w.Name())
}
