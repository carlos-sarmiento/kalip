package kalipinit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	requestTimeout   = 35 * time.Second
	maxRenderedBytes = 1024 * 1024
	maxTokenBytes    = 4096
	staleHeader      = "X-Kalip-Stale"
	defaultFileMode  = os.FileMode(0o660)
	directoryMode    = 0o770
)

type stagedFile struct {
	directory       *os.File
	temporary       string
	destination     string
	destinationPath string
	url             string
	stale           bool
}

// Install fetches every configured file before atomically replacing any
// destination. A later installation failure can leave an earlier replacement
// installed, but Install always returns an error so an exec-mode application
// never starts with a partial set.
func Install(ctx context.Context, cfg Config) error {
	return InstallWithMode(ctx, cfg, defaultFileMode)
}

// InstallWithMode installs every configured file with the requested safe
// owner/group access mode.
func InstallWithMode(ctx context.Context, cfg Config, fileMode os.FileMode) error {
	if err := validateFileMode(fileMode); err != nil {
		return err
	}
	client := &http.Client{
		Timeout: requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return install(ctx, cfg, client, fileMode)
}

// ParseFileMode parses the safe octal modes accepted by the command-line
// interface.
func ParseFileMode(value string) (os.FileMode, error) {
	if len(value) != 4 || value[0] != '0' {
		return 0, errors.New("must be an octal mode: 0600, 0640, or 0660")
	}
	parsed, err := strconv.ParseUint(value, 8, 32)
	if err != nil {
		return 0, errors.New("must be an octal mode: 0600, 0640, or 0660")
	}
	mode := os.FileMode(parsed)
	if err := validateFileMode(mode); err != nil {
		return 0, err
	}
	return mode, nil
}

func validateFileMode(fileMode os.FileMode) error {
	switch fileMode {
	case 0o600, 0o640, 0o660:
		return nil
	default:
		return errors.New("must be one of 0600, 0640, or 0660")
	}
}

func install(ctx context.Context, cfg Config, client *http.Client, fileMode os.FileMode) error {
	if len(cfg.Files) == 0 {
		return errors.New("no files configured")
	}

	credentials := make(map[string]string)
	staged := make([]stagedFile, 0, len(cfg.Files))
	defer func() {
		for _, file := range staged {
			if file.temporary != "" {
				_ = unix.Unlinkat(int(file.directory.Fd()), file.temporary, 0)
			}
			if file.directory != nil {
				_ = file.directory.Close()
			}
		}
	}()

	for _, file := range cfg.Files {
		token, ok := credentials[file.TokenFile]
		if !ok {
			var err error
			token, err = readToken(file.TokenFile)
			if err != nil {
				return fmt.Errorf("credential %s: %w", file.TokenFile, err)
			}
			credentials[file.TokenFile] = token
		}

		prepared, err := stage(ctx, client, file, token, fileMode)
		if err != nil {
			return err
		}
		staged = append(staged, prepared)
	}

	for index := range staged {
		file := &staged[index]
		directoryFD := int(file.directory.Fd())
		if err := unix.Renameat(directoryFD, file.temporary, directoryFD, file.destination); err != nil {
			return fmt.Errorf("install %s: %w; one or more earlier files may already be installed", file.destinationPath, err)
		}
		file.temporary = ""
		if err := file.directory.Sync(); err != nil {
			return fmt.Errorf("sync destination directory for %s: %w", file.destinationPath, err)
		}
	}
	if cfg.Warnings != nil {
		for _, file := range staged {
			if file.stale {
				_, _ = fmt.Fprintf(cfg.Warnings, "kalip-init: warning: %s was served from Kalip's last synced checkout because its Git server was unreachable; the configuration may be out of date\n", file.url)
			}
		}
	}
	return nil
}

func stage(ctx context.Context, client *http.Client, file File, token string, fileMode os.FileMode) (stagedFile, error) {
	directory := filepath.Dir(file.Destination)
	directoryFile, err := openOrCreateDirectory(directory)
	if err != nil {
		return stagedFile{}, fmt.Errorf("prepare destination for %s: %w", file.Destination, err)
	}
	keepDirectory := false
	defer func() {
		if !keepDirectory {
			_ = directoryFile.Close()
		}
	}()

	temporary, temporaryName, err := createTemporary(directoryFile, filepath.Base(file.Destination), fileMode)
	if err != nil {
		return stagedFile{}, fmt.Errorf("prepare destination for %s: %w", file.Destination, err)
	}
	keep := false
	defer func() {
		_ = temporary.Close()
		if !keep {
			_ = unix.Unlinkat(int(directoryFile.Fd()), temporaryName, 0)
		}
	}()

	if err := temporary.Chmod(fileMode); err != nil {
		return stagedFile{}, fmt.Errorf("set permissions for %s: %w", file.Destination, err)
	}
	stale, err := download(ctx, client, file.URL, token, temporary)
	if err != nil {
		return stagedFile{}, fmt.Errorf("fetch %s: %w", file.URL, err)
	}
	if err := temporary.Sync(); err != nil {
		return stagedFile{}, fmt.Errorf("flush %s: %w", file.Destination, err)
	}
	if err := temporary.Close(); err != nil {
		return stagedFile{}, fmt.Errorf("close %s: %w", file.Destination, err)
	}
	keep = true
	keepDirectory = true
	return stagedFile{
		directory:       directoryFile,
		temporary:       temporaryName,
		destination:     filepath.Base(file.Destination),
		destinationPath: file.Destination,
		url:             file.URL,
		stale:           stale,
	}, nil
}

func download(ctx context.Context, client *http.Client, source, token string, destination io.Writer) (bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return false, errors.New("request could not be created")
	}
	request.Header.Set("Accept", "application/yaml, text/yaml, application/json, text/plain")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("User-Agent", "kalip-init/1")

	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false, errors.New("request timed out or was canceled")
		}
		return false, errors.New("request failed")
	}
	defer response.Body.Close()

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return false, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxRenderedBytes {
		return false, errors.New("response exceeds the 1 MiB limit")
	}

	written, err := io.Copy(destination, io.LimitReader(response.Body, maxRenderedBytes+1))
	if err != nil {
		return false, errors.New("response could not be read")
	}
	if written == 0 {
		return false, errors.New("response is empty")
	}
	if written > maxRenderedBytes {
		return false, errors.New("response exceeds the 1 MiB limit")
	}
	return response.Header.Get(staleHeader) == "true", nil
}

func readToken(path string) (string, error) {
	file, err := openRegularFileNoSymlinks(path)
	if err != nil {
		return "", errors.New("file is unreadable or contains a symlinked path component")
	}
	defer file.Close()

	payload, err := io.ReadAll(io.LimitReader(file, maxTokenBytes+1))
	if err != nil {
		return "", errors.New("file could not be read")
	}
	if len(payload) == 0 {
		return "", errors.New("file is empty")
	}
	if len(payload) > maxTokenBytes {
		return "", errors.New("file exceeds the 4096-byte limit")
	}
	if !utf8.Valid(payload) {
		return "", errors.New("file is not valid UTF-8")
	}
	for _, character := range string(payload) {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return "", errors.New("file contains whitespace or control characters")
		}
	}
	return string(payload), nil
}

// openOrCreateDirectory walks an absolute path from an already-open root and
// refuses every symlinked component. All later temporary-file and rename
// operations are relative to the returned directory descriptor, so replacing a
// path component after validation cannot redirect an installation elsewhere.
func openOrCreateDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("destination directory must be a clean absolute path")
	}

	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	current := os.NewFile(uintptr(rootFD), "/")
	if current == nil {
		_ = unix.Close(rootFD)
		return nil, errors.New("open filesystem root: invalid descriptor")
	}

	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		if component == "" {
			continue
		}
		parentFD := int(current.Fd())
		nextFD, openErr := unix.Openat(parentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		created := false
		if errors.Is(openErr, unix.ENOENT) {
			mkdirErr := unix.Mkdirat(parentFD, component, directoryMode)
			if mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				_ = current.Close()
				return nil, fmt.Errorf("create directory component %q: %w", component, mkdirErr)
			}
			created = mkdirErr == nil
			nextFD, openErr = unix.Openat(parentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			_ = current.Close()
			return nil, fmt.Errorf("open directory component %q without following symlinks: %w", component, openErr)
		}
		if created {
			if chmodErr := unix.Fchmod(nextFD, directoryMode); chmodErr != nil {
				_ = unix.Close(nextFD)
				_ = current.Close()
				return nil, fmt.Errorf("set directory permissions for %q: %w", component, chmodErr)
			}
			if syncErr := current.Sync(); syncErr != nil {
				_ = unix.Close(nextFD)
				_ = current.Close()
				return nil, fmt.Errorf("sync parent after creating %q: %w", component, syncErr)
			}
		}

		next := os.NewFile(uintptr(nextFD), component)
		if next == nil {
			_ = unix.Close(nextFD)
			_ = current.Close()
			return nil, fmt.Errorf("open directory component %q: invalid descriptor", component)
		}
		_ = current.Close()
		current = next
	}
	return current, nil
}

func createTemporary(directory *os.File, destinationBase string, fileMode os.FileMode) (*os.File, string, error) {
	for range 100 {
		random := make([]byte, 12)
		if _, err := rand.Read(random); err != nil {
			return nil, "", fmt.Errorf("generate temporary filename: %w", err)
		}
		name := "." + destinationBase + ".kalip-init-" + hex.EncodeToString(random)
		descriptor, err := unix.Openat(
			int(directory.Fd()),
			name,
			unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW,
			uint32(fileMode.Perm()),
		)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		file := os.NewFile(uintptr(descriptor), name)
		if file == nil {
			_ = unix.Close(descriptor)
			_ = unix.Unlinkat(int(directory.Fd()), name, 0)
			return nil, "", errors.New("temporary file descriptor is invalid")
		}
		return file, name, nil
	}
	return nil, "", errors.New("could not allocate a unique temporary filename")
}
