package perimeter

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// packageDockerfile builds the gateway from source and copies it into a minimal static image.
const packageDockerfile = `FROM golang:1.27 AS build
RUN CGO_ENABLED=0 go install github.com/Alejogalim/sentinel/cmd/sentinel-perimeter@latest

FROM gcr.io/distroless/static
COPY --from=build /go/bin/sentinel-perimeter /sentinel-perimeter
ENTRYPOINT ["/sentinel-perimeter", "-config", "/etc/sentinel/perimeter.yaml"]
`

// packageCompose runs the gateway with its admin port bound to loopback on the host.
const packageCompose = `services:
  perimeter:
    build: .
    ports:
      - "8000:8000"
      - "127.0.0.1:7701:7701"
    extra_hosts: ["host.docker.internal:host-gateway"]
    volumes:
      - ./perimeter.yaml:/etc/sentinel/perimeter.yaml:ro
`

// packageFiles names the files a package contains.
var packageFiles = []string{"perimeter.yaml", "Dockerfile", "docker-compose.yml"}

// WritePackage writes perimeter.yaml, Dockerfile and docker-compose.yml for self-hosting into dir (created if missing).
// It writes nothing and returns an error wrapping fs.ErrExist when any of the three files is already there.
func WritePackage(dir string, cfg Config) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("perimeter: package: %w", err)
	}
	cfg.Admin = "0.0.0.0:7701" // container-internal; compose maps it to loopback on the host
	yml, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("perimeter: package: %w", err)
	}
	files := map[string][]byte{
		"perimeter.yaml":     yml,
		"Dockerfile":         []byte(packageDockerfile),
		"docker-compose.yml": []byte(packageCompose),
	}

	// Check all three targets first: if any is taken, write nothing at all.
	for _, name := range packageFiles {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("perimeter: package: %s: %w", name, fs.ErrExist)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("perimeter: package: %w", err)
		}
	}

	created := make([]*os.File, 0, len(packageFiles))
	cleanup := func() {
		for _, f := range created {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}
	for _, name := range packageFiles {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			cleanup()
			return fmt.Errorf("perimeter: package: %w", err)
		}
		created = append(created, f)
	}
	for i, name := range packageFiles {
		if _, err := created[i].Write(files[name]); err != nil {
			cleanup()
			return fmt.Errorf("perimeter: package: %w", err)
		}
	}
	for _, f := range created {
		if err := f.Close(); err != nil {
			return fmt.Errorf("perimeter: package: %w", err)
		}
	}
	return nil
}
