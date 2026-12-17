package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

//go:embed all:dist-eim
var distEIM embed.FS

func FS() fs.FS {
	return sub(dist, "dist")
}

func EIMFS() fs.FS {
	return sub(distEIM, "dist-eim")
}

func sub(fsys embed.FS, dir string) fs.FS {
	s, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err)
	}

	return s
}
