// verify-tiles verifies signed checkpoints and hash-only C2SP tiles.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type tileReader struct {
	base  string
	mode  string
	paths []string
}

func (*tileReader) Height() int                     { return 8 }
func (*tileReader) SaveTiles([]tlog.Tile, [][]byte) {}
func (r *tileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, tile := range tiles {
		if tile.L < 0 {
			return nil, fmt.Errorf("entry request forbidden")
		}
		path := torchwood.TilePath(tile)
		parsed, err := torchwood.ParseTilePath(path)
		if err != nil || parsed != tile {
			return nil, fmt.Errorf("path roundtrip: %s", path)
		}
		r.paths = append(r.paths, path)
		client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect forbidden") }}
		resp, err := client.Get(r.base + "/" + path)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, int64(tile.W*32+1)))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 || len(b) != tile.W*32 {
			return nil, fmt.Errorf("%s: status %d length %d", path, resp.StatusCode, len(b))
		}
		switch r.mode {
		case "tamper":
			b[0] ^= 1
		case "truncate":
			b = b[:len(b)-1]
		}
		if len(b) != tile.W*32 {
			return nil, fmt.Errorf("truncated tile rejected: %s", path)
		}
		data[i] = b
	}
	return data, nil
}

func checkpoint(file, logKey, witnessKey string) (tlog.Tree, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return tlog.Tree{}, err
	}
	l, err := note.NewVerifier(logKey)
	if err != nil {
		return tlog.Tree{}, err
	}
	w, err := torchwood.NewCosignatureVerifier(witnessKey)
	if err != nil {
		return tlog.Tree{}, err
	}
	n, err := note.Open(b, note.VerifierList(l, w))
	if err != nil {
		return tlog.Tree{}, err
	}
	if len(n.Sigs) != 2 {
		return tlog.Tree{}, fmt.Errorf("both pinned signatures required")
	}
	lines := strings.Split(n.Text, "\n")
	if len(lines) != 4 || lines[0] != l.Name() {
		return tlog.Tree{}, fmt.Errorf("checkpoint framing/origin")
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size <= 0 {
		return tlog.Tree{}, fmt.Errorf("invalid size")
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != 32 {
		return tlog.Tree{}, fmt.Errorf("invalid root")
	}
	tree := tlog.Tree{N: size}
	copy(tree.Hash[:], root)
	return tree, nil
}

func inclusion(tree tlog.Tree, index int64, leaf tlog.Hash, r *tileReader) error {
	reader := tlog.TileHashReader(tree, r)
	hashes, err := reader.ReadHashes([]int64{tlog.StoredHashIndex(0, index)})
	if err != nil {
		return err
	}
	if len(hashes) != 1 || hashes[0] != leaf {
		return fmt.Errorf("tile leaf differs from independently expected leaf")
	}
	p, err := tlog.ProveRecord(tree.N, index, reader)
	if err != nil {
		return err
	}
	return tlog.CheckRecord(p, tree.N, tree.Hash, index, leaf)
}

func main() {
	if len(os.Args) != 8 {
		panic("usage: verify-tiles URL OLD_NOTE NEW_NOTE LOG_VKEY WITNESS_VKEY INDEX LEAF_INPUT_HEX")
	}
	old, err := checkpoint(os.Args[2], os.Args[4], os.Args[5])
	must(err)
	next, err := checkpoint(os.Args[3], os.Args[4], os.Args[5])
	must(err)
	if next.N <= old.N {
		panic("tree did not grow")
	}
	index, err := strconv.ParseInt(os.Args[6], 10, 64)
	must(err)
	input, err := hex.DecodeString(os.Args[7])
	must(err)
	if len(input) != 32 {
		panic("expected 32-byte independently derived leaf input")
	}
	leaf := tlog.RecordHash(input)
	r := &tileReader{base: os.Args[1]}
	must(inclusion(old, index, leaf, r))
	must(inclusion(next, index, leaf, r))
	p, err := tlog.ProveTree(next.N, old.N, tlog.TileHashReader(next, r))
	must(err)
	must(tlog.CheckTree(p, next.N, next.Hash, old.N, old.Hash))
	for _, mode := range []string{"tamper", "truncate"} {
		if inclusion(next, index, leaf, &tileReader{base: r.base, mode: mode}) == nil {
			panic(mode + " accepted")
		}
	}
	bad := leaf
	bad[0] ^= 1
	if inclusion(next, index, bad, &tileReader{base: r.base}) == nil {
		panic("wrong leaf accepted")
	}
	badRoot := old.Hash
	badRoot[0] ^= 1
	if tlog.CheckTree(p, next.N, next.Hash, old.N, badRoot) == nil {
		panic("wrong root accepted")
	}
	fmt.Printf("PASS: pinned signed checkpoints %d -> %d; receipt inclusion at %d in both; consistency; tampered/truncated tiles and wrong leaf/root rejected; hash-only requests %v\n", old.N, next.N, index, r.paths)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
