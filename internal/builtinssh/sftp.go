package builtinssh

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"golang.org/x/time/rate"
)

// SFTP keeps its own local and remote directories. Commands are never
// evaluated by a shell, and no option can change the approved destination.
func SFTP(ctx context.Context, client *ssh.Client, in *os.File, out, diag io.Writer, args []string) error {
	flags := flag.NewFlagSet("sftp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	batch := flags.String("b", "", "")
	kbps := flags.Int("l", 0, "")
	requests := flags.Int("R", 16, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *kbps < 0 || *requests < 1 || *requests > 256 {
		return errors.New("内置 SFTP 支持 -b 文件或 -、-l Kbit/s、-R 1–256，其他选项请在配对前切换系统模式")
	}
	if *batch != "" && *batch != "-" {
		f, err := os.Open(*batch)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	if in == nil {
		return errors.New("SFTP 缺少输入")
	}
	local, err := os.Getwd()
	if err != nil {
		return err
	}
	peer, err := sftp.NewClient(client, sftp.MaxConcurrentRequestsPerFile(*requests), sftp.UseConcurrentWrites(true))
	if err != nil {
		return err
	}
	defer peer.Close()
	remote, err := peer.Getwd()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = peer.Wait(); cancel() }()
	shell := fileShell{transfer: transfer{ctx: ctx, peer: peer}, out: out, local: local, remote: remote, home: remote}
	if *kbps > 0 {
		speed := float64(*kbps) * 1000 / 8
		shell.limit = rate.NewLimiter(rate.Limit(speed), int(min(speed, 32768)))
	}
	interactive := *batch == "" && term.IsTerminal(int(in.Fd()))
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for {
		if interactive {
			fmt.Fprint(out, "sftp> ")
		}
		// Reading from the console may block even after the grant expires.
		ready := make(chan bool, 1)
		go func() { ready <- scan.Scan() }()
		select {
		case <-ctx.Done():
			return errors.New("SFTP 连接已结束")
		case ok := <-ready:
			if !ok {
				return scan.Err()
			}
		}
		words, err := fileWords(scan.Text())
		if err == nil && len(words) > 0 {
			switch words[0] {
			case "bye", "quit", "exit":
				return nil
			}
			err = shell.command(words[0], words[1:])
		}
		if err != nil {
			if !interactive {
				return err
			}
			fmt.Fprintln(diag, display(err.Error()))
		}
	}
}

func fileWords(line string) ([]string, error) {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return nil, nil
	}
	var words []string
	var token strings.Builder
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '\'' || r == '"'):
			quote = r
		case quote == 0 && unicode.IsSpace(r):
			if token.Len() > 0 {
				words = append(words, token.String())
				token.Reset()
			}
		default:
			token.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, errors.New("路径的引号未闭合")
	}
	if token.Len() > 0 {
		words = append(words, token.String())
	}
	return words, nil
}
func display(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '�'
	}, s)
}

type fileShell struct {
	transfer
	out                 io.Writer
	local, remote, home string
}

func (s fileShell) here(name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(s.local, name)
}
func (s fileShell) there(name string) string {
	if name == "~" || strings.HasPrefix(name, "~/") {
		return path.Join(s.home, remotePath(name))
	}
	p := remotePath(name)
	if path.IsAbs(p) {
		return p
	}
	return path.Join(s.remote, p)
}

const fileHelp = "pwd · lpwd · cd 目录 · lcd 目录 · ls [路径] · mkdir 目录 · rename 旧名 新名 · rm 文件 · rmdir 目录 · get/put [-r] 源 [目标] · bye"

func (s *fileShell) command(cmd string, args []string) error {
	c := s.peer
	switch cmd {
	case "help", "?":
		fmt.Fprintln(s.out, fileHelp)
		return nil
	case "pwd":
		fmt.Fprintln(s.out, display(s.remote))
		return nil
	case "lpwd":
		fmt.Fprintln(s.out, display(s.local))
		return nil
	case "ls":
		if len(args) > 1 {
			break
		}
		dir := s.remote
		if len(args) == 1 {
			dir = s.there(args[0])
		}
		entries, err := c.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, item := range entries {
			fmt.Fprintln(s.out, display(item.Name()))
		}
		return nil
	case "get", "put":
		recursive := len(args) > 0 && (args[0] == "-r" || args[0] == "-R")
		if recursive {
			args = args[1:]
		}
		if len(args) != 1 && len(args) != 2 {
			break
		}
		source, dest := s.there, s.here
		if cmd == "put" {
			source, dest = dest, source
		}
		target := "."
		if len(args) == 2 {
			target = args[1]
		}
		return s.copy(cmd == "put", recursive, []string{source(args[0])}, dest(target))
	case "rename":
		if len(args) == 2 {
			return c.Rename(s.there(args[0]), s.there(args[1]))
		}
	case "cd", "lcd", "mkdir", "rm", "rmdir":
		if len(args) != 1 {
			break
		}
		p := s.there(args[0])
		switch cmd {
		case "mkdir":
			return c.Mkdir(p)
		case "rm", "rmdir":
			fi, err := c.Lstat(p)
			if err != nil {
				return err
			}
			if (cmd == "rmdir") != fi.IsDir() {
				return errors.New("请用 rm 删除文件，rmdir 删除空目录")
			}
			if fi.IsDir() {
				return c.RemoveDirectory(p)
			}
			return c.Remove(p)
		case "cd":
			fi, err := c.Stat(p)
			if err != nil {
				return err
			}
			if !fi.IsDir() {
				return errors.New("远端路径不是目录")
			}
			real, err := c.RealPath(p)
			if err == nil {
				s.remote = real
			}
			return err
		case "lcd":
			p = s.here(args[0])
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			if !fi.IsDir() {
				return errors.New("本地路径不是目录")
			}
			s.local = p
			return nil
		}
	}
	return errors.New(fileHelp)
}
