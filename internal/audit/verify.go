package audit

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Point is a separately retained checkpoint for detecting truncation (R19b).
type Point struct {
	Seq  uint64
	Hash string
}

// Report summarizes a verification snapshot without holding the state lock.
type Report struct {
	Files, Records             int
	FirstSeq, LastSeq          uint64
	LastHash                   string
	EarlierMissing, Unfinished bool
}
type recovery struct {
	size, cut           int64
	unfinished, newline bool
}

func damage(name string) error { return fmt.Errorf("damaged audit file %q", name) }
func number(name string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(name, ".log"))
	return n
}
func files(dir string) ([]string, error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe audit directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("cannot read audit directory")
	}
	var names []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		n := number(e.Name())
		if n < 1 || n > 99999999 || fmt.Sprintf("%08d.log", n) != e.Name() {
			return nil, damage(e.Name())
		}
		if len(names) > 0 && n != number(names[len(names)-1])+1 {
			return nil, damage(e.Name())
		}
		names = append(names, e.Name())
	}
	return names, nil
}

// Verify checks a streaming snapshot, so rotation after listing cannot invalidate it (R19b).
func Verify(dir string, expect *Point) (Report, error) {
	if _, err := os.Lstat(filepath.Join(dir, "audit")); os.IsNotExist(err) {
		return Report{}, errors.New("no audit files")
	}
	names, err := files(filepath.Join(dir, "audit"))
	if err != nil {
		return Report{}, err
	}
	if len(names) == 0 {
		return Report{}, errors.New("no audit files")
	}
	r, _, err := scan(filepath.Join(dir, "audit"), names, expect, false)
	return r, err
}
func scan(dir string, names []string, expect *Point, repair bool) (Report, recovery, error) {
	var r Report
	var tail recovery
	checked := false
	if expect != nil && (expect.Seq == 0 || !validHash(expect.Hash)) {
		return r, tail, errors.New("invalid audit checkpoint")
	}
	r.EarlierMissing = len(names) > 0 && number(names[0]) != 1
	for i, name := range names {
		path := filepath.Join(dir, name)
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > MaxFileSize {
			return r, tail, damage(name)
		}
		f, err := os.Open(path)
		if err != nil {
			return r, tail, damage(name)
		}
		// Bound this read even if the writer keeps appending to the listed newest file.
		tail, err = readFile(io.LimitReader(f, st.Size()), name, i == len(names)-1, repair, &r, expect, &checked)
		closeErr := f.Close()
		if err != nil {
			return r, tail, err
		}
		if closeErr != nil {
			return r, tail, damage(name)
		}
		if tail.size == 0 && i != len(names)-1 {
			return r, tail, damage(name)
		}
		r.Files++
	}
	if expect != nil && !checked {
		if r.FirstSeq > expect.Seq {
			return r, tail, errors.New("audit checkpoint precedes first record; cannot be checked")
		}
		return r, tail, errors.New("audit log ends before checkpoint")
	}
	return r, tail, nil
}
func readFile(src io.Reader, name string, newest, repair bool, r *Report, expect *Point, checked *bool) (recovery, error) {
	b := bufio.NewReaderSize(src, maxLine)
	var tail recovery
	for {
		line, err := b.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return tail, nil
		}
		if err != nil && err != io.EOF {
			return tail, damage(name)
		}
		complete := err == nil
		if complete {
			line = line[:len(line)-1]
		}
		if !complete {
			if !newest {
				return tail, damage(name)
			}
			r.Unfinished = true
			tail.unfinished = true
			if !repair {
				return tail, nil
			}
		}
		rec, hash, parseErr := parse(line)
		if !complete && errors.Is(parseErr, errChecksum) {
			tail.cut = int64(len(line))
			return tail, nil
		}
		if parseErr != nil || tail.size+int64(len(line))+1 > MaxFileSize {
			return tail, damage(name)
		}
		if r.Records == 0 {
			if !r.EarlierMissing && rec.Seq != 1 || rec.Seq == 1 && rec.Prev != zeroHash {
				return tail, damage(name)
			}
			r.FirstSeq = rec.Seq
		} else if r.LastSeq == ^uint64(0) || rec.Seq != r.LastSeq+1 || rec.Prev != r.LastHash {
			return tail, damage(name)
		}
		if expect != nil && rec.Seq == expect.Seq {
			if hash != expect.Hash {
				return tail, errors.New("audit checkpoint hash differs")
			}
			*checked = true
		}
		r.Records++
		r.LastSeq = rec.Seq
		r.LastHash = hash
		tail.size += int64(len(line))
		if complete {
			tail.size++
		} else {
			tail.newline = true
			return tail, nil
		}
	}
}
