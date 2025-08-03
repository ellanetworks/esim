package logger

import (
	"fmt"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	log    *zap.Logger
	APILog *zap.Logger
	DBLog  *zap.Logger
)

// ConfigureLogging sets the log level at startup.
func ConfigureLogging(systemLevel string) error {
	zapLevel, err := zapcore.ParseLevel(systemLevel)
	if err != nil {
		return fmt.Errorf("failed to parse log level: %v", err)
	}
	return setupLogger(zapLevel)
}

func setupLogger(level zapcore.Level) error {
	encoderConfig := zap.NewProductionEncoderConfig()
	encoderConfig.TimeKey = "timestamp"
	encoderConfig.EncodeTime = zapcore.RFC3339TimeEncoder
	encoderConfig.LevelKey = "level"
	encoderConfig.CallerKey = "caller"
	encoderConfig.EncodeCaller = zapcore.ShortCallerEncoder
	encoderConfig.MessageKey = "message"
	encoderConfig.StacktraceKey = ""

	config := zap.Config{
		Level:            zap.NewAtomicLevelAt(level),
		Development:      false,
		Encoding:         "console",
		DisableCaller:    false,
		EncoderConfig:    encoderConfig,
		OutputPaths:      []string{"stdout"},
		ErrorOutputPaths: []string{"stderr"},
	}

	newLogger, err := config.Build()
	if err != nil {
		return fmt.Errorf("failed to create logger: %v", err)
	}

	log = newLogger
	APILog = log.With(zap.String("component", "API"))
	DBLog = log.With(zap.String("component", "DB"))
	return nil
}
