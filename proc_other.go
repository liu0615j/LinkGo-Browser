//go:build !windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func hideConsole(cmd *exec.Cmd) {}

func showMessageBox(title, msg string) {
	fmt.Fprintln(os.Stderr, title+": "+msg)
}

// confirmBox 非 Windows（开发用）：在终端问一句，默认否。
func confirmBox(title, msg string) bool {
	fmt.Fprintf(os.Stderr, "%s\n%s\n输入 y 确认，其它取消: ", title, msg)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y")
}
