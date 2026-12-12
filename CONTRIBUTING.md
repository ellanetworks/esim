# Contributing

## Build

### From source

```sh
npm install --prefix ui
npm run build --prefix ui
go build -o esim -ldflags "-s -w -X github.com/ellanetworks/esim/version.GitCommit=$(git rev-parse HEAD)" ./cmd/esim
```

### Container Image

```sh
rockcraft pack
```

### Snap

```sh
snapcraft pack
```

### Documentation

```sh
uvx --with-requirements requirements-docs.txt zensical build --strict
```

## Run

```sh
./esim --config esim.yaml
```

## Test

```sh
go test ./...
npm test --prefix ui
```

The UI end-to-end tests build the UI and Ella eSIM, and run it locally. They need Playwright's Chromium:

```sh
npx --prefix ui playwright install chromium
npm run test:e2e --prefix ui
```
