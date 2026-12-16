package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // G505: Git's object format is SHA-1
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// gitRepo builds a Git repository in memory: loose objects, one branch and
// an index. Everything it writes is a function of its input, so the same
// history gives the same bytes; no git binary is needed.
type gitRepo struct {
	objects map[string][]byte // hex id → zlib-compressed object
}

func newGitRepo() *gitRepo { return &gitRepo{objects: map[string][]byte{}} }

// put stores an object and returns its id.
func (g *gitRepo) put(kind string, data []byte) [20]byte {
	raw := append([]byte(fmt.Sprintf("%s %d\x00", kind, len(data))), data...)
	id := sha1.Sum(raw) //nolint:gosec // G401: Git object ids
	h := hex.EncodeToString(id[:])
	if _, ok := g.objects[h]; !ok {
		var buf bytes.Buffer
		w, _ := zlib.NewWriterLevel(&buf, zlib.BestSpeed) // level is valid
		_, _ = w.Write(raw)
		_ = w.Close()
		g.objects[h] = buf.Bytes()
	}
	return id
}

// tree stores the tree objects of files (slash path → file) and returns
// the root tree's id.
func (g *gitRepo) tree(files map[string]*file) [20]byte {
	type entry struct {
		name string
		mode string
		id   [20]byte
	}
	var walk func(prefix string) [20]byte
	walk = func(prefix string) [20]byte {
		subdirs := map[string]bool{}
		var entries []entry
		for name, f := range files {
			rest, ok := strings.CutPrefix(name, prefix)
			if !ok {
				continue
			}
			if dir, _, isDir := strings.Cut(rest, "/"); isDir {
				subdirs[dir] = true
				continue
			}
			mode := "100644"
			if f.exec {
				mode = "100755"
			}
			entries = append(entries, entry{rest, mode, g.put("blob", f.data)})
		}
		for dir := range subdirs {
			entries = append(entries, entry{dir, "40000", walk(prefix + dir + "/")})
		}
		// Git orders tree entries by name, a directory as if it ended in "/".
		key := func(e entry) string {
			if e.mode == "40000" {
				return e.name + "/"
			}
			return e.name
		}
		sort.Slice(entries, func(i, j int) bool { return key(entries[i]) < key(entries[j]) })
		var buf bytes.Buffer
		for _, e := range entries {
			fmt.Fprintf(&buf, "%s %s\x00", e.mode, e.name)
			buf.Write(e.id[:])
		}
		return g.put("tree", buf.Bytes())
	}
	return walk("")
}

// gitIdentity is the author and committer of the generated history.
const gitIdentity = "Breakpoint Events <team@example.org>"

// commit stores a commit object and returns its id; parent may be nil.
func (g *gitRepo) commit(tree [20]byte, parent *[20]byte, msg string, when time.Time) [20]byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "tree %x\n", tree)
	if parent != nil {
		fmt.Fprintf(&buf, "parent %x\n", *parent)
	}
	stamp := fmt.Sprintf("%s %d +0000", gitIdentity, when.Unix())
	fmt.Fprintf(&buf, "author %s\ncommitter %s\n\n%s\n", stamp, stamp, strings.TrimRight(msg, "\n"))
	return g.put("commit", buf.Bytes())
}

// index returns a version 2 index for files, with empty stat data: Git
// re-reads the files once and then treats them as unchanged.
func (g *gitRepo) index(files map[string]*file) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	buf.WriteString("DIRC")
	_ = binary.Write(&buf, binary.BigEndian, uint32(2))
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(names))) //nolint:gosec // G115: file count
	for _, n := range names {
		f := files[n]
		start := buf.Len()
		buf.Write(make([]byte, 24)) // ctime, mtime, dev, ino
		mode := uint32(0o100644)
		if f.exec {
			mode = 0o100755
		}
		_ = binary.Write(&buf, binary.BigEndian, mode)
		buf.Write(make([]byte, 8))                                                         // uid, gid
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(f.data)))                      //nolint:gosec // G115: file size
		id := sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(f.data))), f.data...)) //nolint:gosec // G401: Git object ids
		buf.Write(id[:])
		flags := len(n)
		if flags > 0xfff {
			flags = 0xfff
		}
		_ = binary.Write(&buf, binary.BigEndian, uint16(flags)) //nolint:gosec // G115: bounded above
		buf.WriteString(n)
		// NUL-terminated, padded to a multiple of eight bytes.
		for pad := 8 - (buf.Len()-start)%8; pad > 0; pad-- {
			buf.WriteByte(0)
		}
	}
	sum := sha1.Sum(buf.Bytes()) //nolint:gosec // G401: index checksum
	buf.Write(sum[:])
	return buf.Bytes()
}

// files returns the .git directory with branch main at head, the index of
// the work tree.
func (g *gitRepo) files(head [20]byte, work map[string]*file) map[string]*file {
	out := map[string]*file{
		".git/HEAD":            {data: []byte("ref: refs/heads/main\n")},
		".git/config":          {data: []byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n")},
		".git/refs/heads/main": {data: []byte(hex.EncodeToString(head[:]) + "\n")},
		".git/index":           {data: g.index(work)},
	}
	for h, data := range g.objects {
		out[path.Join(".git/objects", h[:2], h[2:])] = &file{data: data}
	}
	return out
}
