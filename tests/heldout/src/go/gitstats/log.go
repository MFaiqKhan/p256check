package gitstats

import (
	"bufio"
	"bytes"
	"os/exec"
	"strconv"
	"strings"
)

// Commit is one line of git log. SHA1 is the git object id, not a hash we compute.
type Commit struct {
	SHA1   string
	Author string
	Desc   string
}

func Log(repo string, n int) ([]Commit, error) {
	out, err := exec.Command("git", "-C", repo, "log", "-n", strconv.Itoa(n), "--format=%H%x09%an%x09%s").Output()
	if err != nil {
		return nil, err
	}
	var commits []Commit
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), "\t", 3)
		if len(f) == 3 {
			commits = append(commits, Commit{SHA1: f[0], Author: f[1], Desc: f[2]})
		}
	}
	return commits, sc.Err()
}
