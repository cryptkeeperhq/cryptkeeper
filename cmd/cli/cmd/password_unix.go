//go:build unix

package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func readPasswordPrompt(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	termios, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err == nil {
		oldState := *termios
		termios.Lflag &^= unix.ECHO
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, termios)
		defer func() {
			_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, &oldState)
			fmt.Fprintln(os.Stderr)
		}()
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
