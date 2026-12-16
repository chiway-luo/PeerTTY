package builtinssh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"
)

// A nil peer denotes the local filesystem. Only the remote side uses
// slash-separated SFTP paths, even when the local machine runs Windows.
type side struct{ peer *sftp.Client }

func (s side) join(dir, name string) string {
	if s.peer != nil {
		return path.Join(dir, name)
	}
	return filepath.Join(dir, name)
}
func (s side) base(name string) string {
	if s.peer != nil {
		return path.Base(name)
	}
	return filepath.Base(name)
}
func (s side) stat(name string) (os.FileInfo, error) {
	if s.peer != nil {
		return s.peer.Lstat(name)
	}
	return os.Lstat(name)
}
func (s side) open(name string) (io.ReadCloser, error) {
	if s.peer != nil {
		return s.peer.Open(name)
	}
	return os.Open(name)
}
func (s side) entries(dir string) ([]string, error) {
	var names []string
	if s.peer != nil {
		items, err := s.peer.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			names = append(names, item.Name())
		}
	} else {
		items, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			names = append(names, item.Name())
		}
	}
	return names, nil
}
func (s side) mkdir(dir string) error {
	if s.peer == nil {
		return os.Mkdir(dir, 0700)
	}
	return s.peer.Mkdir(dir)
}

// The peer may supply arbitrary directory entries. Never treat them as
// paths, drive letters, device names or alternate data streams.
func validLeaf(name string) bool {
	return name != "." && name != ".." && filepath.IsLocal(name) &&
		!strings.ContainsAny(name, "/\\:\x00") && strings.TrimRight(name, ". ") == name
}
func remotePath(name string) string {
	if name == "" || name == "~" {
		return "."
	}
	name = strings.TrimPrefix(name, "~/")
	if len(name) >= 3 && name[1] == ':' && (name[2] == '/' || name[2] == '\\') {
		name = "/" + strings.ReplaceAll(name, "\\", "/")
	}
	return path.Clean(name)
}
func splitPath(name string) (string, bool) {
	for _, prefix := range []string{":", "remote:"} {
		if p, ok := strings.CutPrefix(name, prefix); ok {
			return remotePath(p), true
		}
	}
	return name, false
}

func Copy(ctx context.Context, client *ssh.Client, recursive bool, paths []string) error {
	if len(paths) < 2 {
		return errors.New("用法 peertty cp [-r] <源路径>... <目标路径>")
	}
	target, upload := splitPath(paths[len(paths)-1])
	if target == "" {
		return errors.New("请指定目标路径")
	}
	var sources []string
	for _, arg := range paths[:len(paths)-1] {
		name, remote := splitPath(arg)
		if remote == upload || name == "" {
			return errors.New("请在本地与远端之间复制，远端路径以 : 开头")
		}
		sources = append(sources, name)
	}
	peer, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true))
	if err != nil {
		return err
	}
	defer peer.Close()
	return transfer{ctx: ctx, peer: peer}.copy(upload, recursive, sources, target)
}

type transfer struct {
	ctx   context.Context
	peer  *sftp.Client
	limit *rate.Limiter
}

func (t transfer) copy(upload, recursive bool, sources []string, target string) error {
	src, dst := side{t.peer}, side{}
	if upload {
		src, dst = dst, src
	}
	info, err := dst.stat(target)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := info != nil && info.IsDir()
	if len(sources) > 1 && !dir {
		return errors.New("复制多个文件时，目标必须是已有目录")
	}
	for _, name := range sources {
		dest := target
		if dir {
			base := src.base(name)
			if !validLeaf(base) {
				return fmt.Errorf("请指定明确的文件或目录名 %q", name)
			}
			dest = dst.join(target, base)
		}
		if err := t.entry(src, dst, name, dest, recursive, 0); err != nil {
			return fmt.Errorf("%q → %q: %w", name, dest, err)
		}
	}
	return nil
}
func (t transfer) entry(src, dst side, name, dest string, recursive bool, depth int) error {
	if err := t.ctx.Err(); err != nil {
		return err
	}
	if depth > 128 {
		return errors.New("目录层级超过 128 层")
	}
	info, err := src.stat(name)
	if err != nil {
		return err
	}
	target, err := dst.stat(dest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info.IsDir() {
		if !recursive {
			return errors.New("复制目录请加 -r")
		}
		if target != nil && !target.IsDir() {
			return errors.New("目标不是普通目录")
		}
		if target == nil {
			if err := dst.mkdir(dest); err != nil {
				return err
			}
		}
		names, err := src.entries(name)
		if err != nil {
			return err
		}
		for _, leaf := range names {
			if !validLeaf(leaf) {
				return fmt.Errorf("不安全的文件名 %q", leaf)
			}
			if err := t.entry(src, dst, src.join(name, leaf), dst.join(dest, leaf), true, depth+1); err != nil {
				return fmt.Errorf("%q: %w", leaf, err)
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() || target != nil && !target.Mode().IsRegular() {
		return errors.New("只支持普通文件和目录，不跟随符号链接")
	}
	f, err := src.open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	var reader io.Reader = f
	if t.limit != nil {
		reader = limitedReader{t.ctx, f, t.limit}
	}
	mode := info.Mode().Perm() & 0700
	if target != nil {
		mode = target.Mode().Perm()
	}
	// Do not grant execute permission on downloads from an untrusted peer.
	if dst.peer == nil && target == nil {
		mode = 0600
	}
	return dst.writeFile(dest, reader, info.Size(), mode)
}

type limitedReader struct {
	ctx context.Context
	r   io.Reader
	l   *rate.Limiter
}

func (l limitedReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p[:min(len(p), l.l.Burst())])
	if n > 0 {
		if wait := l.l.WaitN(l.ctx, n); wait != nil {
			return 0, wait
		}
	}
	return n, err
}

// Put a complete file in place only after a successful close. A dropped
// connection must not truncate a pre-existing destination.
func (s side) writeFile(dest string, r io.Reader, size int64, mode os.FileMode) error {
	var file interface {
		io.WriteCloser
		Chmod(os.FileMode) error
	}
	var commit func() error
	var cleanup func()
	if s.peer == nil {
		tmp, err := os.CreateTemp(filepath.Dir(dest), ".peertty-*")
		if err != nil {
			return err
		}
		file = tmp
		cleanup = func() { _ = os.Remove(tmp.Name()) }
		commit = func() error { return os.Rename(tmp.Name(), dest) }
	} else {
		name := path.Join(path.Dir(dest), ".peertty-"+rand.Text())
		tmp, err := s.peer.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
		if err != nil {
			return err
		}
		file = tmp
		cleanup = func() { _ = s.peer.Remove(name) }
		commit = func() error {
			if _, ok := s.peer.HasExtension("posix-rename@openssh.com"); ok {
				return s.peer.PosixRename(name, dest)
			}
			return s.peer.Rename(name, dest)
		}
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			cleanup()
			return err
		}
	}
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()
	n, err := io.Copy(file, r)
	if err == nil && n != size {
		err = errors.New("复制时源文件大小发生变化")
	}
	if err == nil {
		err = file.Chmod(mode)
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err = commit(); err == nil {
		cleanup = nil
	}
	return err
}
