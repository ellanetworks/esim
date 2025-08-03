package main

import (
	"flag"
	"log"
	"os"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/logger"
)

const (
	DefaultLoggingLevel = "info"
)

func main() {
	log.SetOutput(os.Stderr)

	configFilePtr := flag.String("config", "", "The config file to be provided to the server")

	flag.Parse()

	if *configFilePtr == "" {
		log.Fatalf("No config file provided. Use `-config` to provide a config file")
	}

	cfg, err := config.Validate(*configFilePtr)
	if err != nil {
		log.Fatalf("Couldn't validate config file: %s", err)
	}

	err = logger.ConfigureLogging(DefaultLoggingLevel)
	if err != nil {
		log.Fatalf("Couldn't configure logging: %s", err)
	}

	dbInstance, err := db.NewDatabase(cfg.DB.Path)
	if err != nil {
		log.Fatalf("Could not create new database")
	}

	err = api.Start(dbInstance, cfg.TLS.Cert, cfg.TLS.Key)
	if err != nil {
		log.Fatalf("Couldn't start API server: %s", err)
	}

	select {}
}
