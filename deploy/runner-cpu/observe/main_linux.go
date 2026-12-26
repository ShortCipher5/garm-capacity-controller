// Read-only evidence for a separately approved disposable DIR host.
// No writer, credentials, process control, mutation or dispatch interface.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/runnercpu"
	"golang.org/x/sys/unix"
)

var pathPattern = regexp.MustCompile(`^0::/(garm[a-z0-9]{1,48}\.slice)/(machine-dir(\\x2d|-)[a-f0-9]{28}\.scope)/guests/([a-zA-Z0-9][a-zA-Z0-9-]{0,62})/payload(/|$)`)
var blocked = errors.New("BLOCKED · require approved disposable host, stable workload PIDs, current weighted readback and matching guest quotas")

type counter struct {
	Inode                             uint64
	QuotaMillis, UsageUS, ThrottledUS int64
}
type capture struct {
	AtMS          int64
	Policy, Boot  string
	AppliedMillis int64
	Slices        []counter
	Guest         []counter
	Lane          []int
}

func read(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(blocked)
	}
	return strings.TrimSpace(string(raw))
}
func number(raw string) int64 {
	n, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || n < 0 {
		panic(blocked)
	}
	return n
}
func inode(path string) uint64 {
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() {
		panic(blocked)
	}
	return st.Sys().(*syscall.Stat_t).Ino
}
func measure(path string, expected int64) counter {
	c := counter{inode(path), expected, -1, -1}
	quota := func() bool {
		return read(path+"/cpu.max") == fmt.Sprintf("%d 100000", expected*100) && read(path+"/cpu.max.burst") == "0"
	}
	if !quota() {
		panic(blocked)
	}
	for _, line := range strings.Split(read(path+"/cpu.stat"), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "usage_usec":
			c.UsageUS = number(fields[1])
		case "throttled_usec":
			c.ThrottledUS = number(fields[1])
		}
	}
	if c.UsageUS < 0 || c.ThrottledUS < 0 || !quota() || inode(path) != c.Inode {
		panic(blocked)
	}
	return c
}

func sample(args []string) capture {
	digest := sha256.Sum256([]byte(read("/proc/sys/kernel/random/boot_id")))
	boot := hex.EncodeToString(digest[:])
	r := runnercpu.ReadReport(boot)
	if r == nil || !r.ValidShares() || len(r.Shares) < 2 {
		panic(blocked)
	}
	c := capture{AtMS: time.Now().UnixMilli(), Policy: r.Policy, Boot: boot, AppliedMillis: r.Applied}
	seen := map[int]bool{}
	for i, p := range r.DIR {
		v := measure("/sys/fs/cgroup/"+p.Name, r.Shares[i])
		if v.Inode != p.Inode {
			panic(blocked)
		}
		c.Slices = append(c.Slices, v)
	}
	for _, arg := range args {
		pair := strings.Split(arg, ",")
		if len(pair) != 2 {
			panic(blocked)
		}
		pid, q := number(pair[0]), number(pair[1])
		if pid < 1 || pid > 1<<31-1 || q < 10 || q > 4096000 || q%10 != 0 {
			panic(blocked)
		}
		fd, err := unix.PidfdOpen(int(pid), 0)
		if err != nil {
			panic(blocked)
		}
		defer unix.Close(fd)
		file := fmt.Sprintf("/proc/%d/cgroup", pid)
		before := read(file)
		m := pathPattern.FindStringSubmatch(before)
		if m == nil {
			panic(blocked)
		}
		lane := -1
		for i, p := range r.DIR {
			if p.Name == m[1] {
				lane = i
			}
		}
		if lane < 0 || seen[lane] {
			panic(blocked)
		}
		seen[lane] = true
		guest := filepath.Join("/sys/fs/cgroup", m[1], m[2], "guests", m[4])
		c.Guest = append(c.Guest, measure(guest, q))
		c.Lane = append(c.Lane, lane)
		if n, e := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); e != nil || n != 0 || read(file) != before {
			panic(blocked)
		}
	}
	if !reflect.DeepEqual(r, runnercpu.ReadReport(boot)) {
		panic(blocked)
	}
	return c
}

func main() {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, blocked)
			os.Exit(2)
		}
	}()
	if len(os.Args) != 4 || os.Args[1] != "--approved-disposable" {
		panic(blocked)
	}
	if json.NewEncoder(os.Stdout).Encode(sample(os.Args[2:])) != nil {
		panic(blocked)
	}
}
