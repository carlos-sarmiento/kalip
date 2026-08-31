package kalipinit

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenRegularFileNoSymlinksRejectsFIFOWithoutBlocking(t *testing.T) {
	path := t.TempDir() + "/protected-fifo"
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		file, err := openRegularFileNoSymlinks(path)
		if file != nil {
			_ = file.Close()
		}
		result <- err
	}()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(time.Second):
		// Unblock a regressed blocking reader before failing so the test does
		// not leave a wedged goroutine behind.
		writer, _ := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if writer >= 0 {
			_ = unix.Close(writer)
		}
		t.Fatal("protected FIFO open blocked")
	}
}
