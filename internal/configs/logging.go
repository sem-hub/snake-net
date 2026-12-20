package configs

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/fatih/color"
)

const (
	LevelTrace = slog.Level(-8)
	LevelFatal = slog.Level(12)
)

var (
	loggers   map[string]*ColorLogger
	loggersMu sync.Mutex
)

type ColorLogger struct {
	slog.Logger
}

func (l *ColorLogger) logIfEnabled(level slog.Level, msg string, args ...any) {
	ctx := context.Background()
	if l.Enabled(ctx, level) {
		l.Log(ctx, level, msg, args...)
	}
}

func (l *ColorLogger) Debug(msg string, args ...any) {
	l.logIfEnabled(slog.LevelDebug, msg, args...)
}

func (l *ColorLogger) Info(msg string, args ...any) {
	l.logIfEnabled(slog.LevelInfo, msg, args...)
}

func (l *ColorLogger) Warn(msg string, args ...any) {
	l.logIfEnabled(slog.LevelWarn, msg, args...)
}

func (l *ColorLogger) Error(msg string, args ...any) {
	l.logIfEnabled(slog.LevelError, msg, args...)
}

func (l *ColorLogger) TraceEnabled() bool {
	return l.Enabled(context.Background(), LevelTrace)
}

func (l *ColorLogger) DebugEnabled() bool {
	return l.Enabled(context.Background(), slog.LevelDebug)
}

type ColorHandlerOptions struct {
	slog.HandlerOptions
	Module  string
	NoColor bool
}

type ColorHandler struct {
	slog.Handler
	logOutput *log.Logger
	module    string
	noColor   bool
}

func NewColorHandler(out io.Writer, opts ColorHandlerOptions) *ColorHandler {
	h := &ColorHandler{
		Handler:   slog.NewTextHandler(out, &opts.HandlerOptions),
		logOutput: log.New(out, "", 0),
	}
	h.module = opts.Module
	h.noColor = opts.NoColor

	return h
}
func (l *ColorLogger) Trace(msg string, args ...any) {
	l.logIfEnabled(LevelTrace, msg, args...)
}

func (l *ColorLogger) Fatal(msg string, args ...any) {
	ctx := context.Background()
	l.Log(ctx, LevelFatal, msg, args...)
	// Duplicate the log message to stdout if writing to a file
	if configFile.Log.File != "" {
		fmt.Fprintln(os.Stdout, "FATAL:", msg, args)
	}
	os.Exit(1)
}

func (h *ColorHandler) Handle(ctx context.Context, r slog.Record) error {
	level := r.Level.String() + ":"

	if !h.noColor {
		switch r.Level {
		case LevelTrace:
			level = color.GreenString("TRACE:")
		case slog.LevelDebug:
			level = color.MagentaString(level)
		case slog.LevelInfo:
			level = color.BlueString(level)
		case slog.LevelWarn:
			level = color.YellowString(level)
		case slog.LevelError:
			level = color.RedString(level)
		case LevelFatal:
			level = color.RedString("FATAL:")
		}
	} else {
		switch r.Level {
		case LevelTrace:
			level = "TRACE:"
		case LevelFatal:
			level = "FATAL:"
		}
	}

	fields := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		fields = append(fields, a)
		return true
	})

	b := ""
	for _, attr := range fields {
		if attr.Key == "level" {
			if attr.Value.Kind() == slog.KindString {
				levelName := attr.Value.String()
				switch levelName {
				case "DEBUG-4":
					levelName = "TRACE"
				case "DEBUG+8":
					levelName = "FATAL"
				}
				b += fmt.Sprintf("%s=%s ", attr.Key, levelName)
			}
		} else {
			b += fmt.Sprintf("%s=%v ", attr.Key, attr.Value.Any())
		}
	}

	timeStr := r.Time.Format("[15:04:05.000]")
	if h.noColor {
		h.logOutput.Println(timeStr, level, h.module, r.Message, b)
		return nil
	} else {
		msg := color.CyanString(r.Message)
		h.logOutput.Println(timeStr, color.YellowString(h.module), level, msg, color.WhiteString(string(b)))
	}

	return nil
}

func (h *ColorHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ColorHandler{
		Handler:   h.Handler.WithAttrs(attrs),
		logOutput: h.logOutput,
	}
}

func (h *ColorHandler) WithGroup(name string) slog.Handler {
	return &ColorHandler{
		Handler:   h.Handler.WithGroup(name),
		logOutput: h.logOutput,
	}
}

func getLevelByString(levelStr string) slog.Level {
	switch strings.ToLower(levelStr) {
	case "trace":
		return LevelTrace
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	case "fatal":
		return LevelFatal
	default:
		return slog.LevelError
	}
}

func getLenvelByModule(module string) slog.Level {
	switch module {
	case "main":
		return getLevelByString(configFile.Log.Main)
	case "network":
		return getLevelByString(configFile.Log.Network)
	case "tun":
		return getLevelByString(configFile.Log.Tun)
	case "route":
		return getLevelByString(configFile.Log.Route)
	case "protocol":
		return getLevelByString(configFile.Log.Protocol)
	case "clients":
		return getLevelByString(configFile.Log.Clients)
	case "crypt":
		return getLevelByString(configFile.Log.Crypt)
	case "transport":
		return getLevelByString(configFile.Log.Transport)
	case "socks5":
		return getLevelByString(configFile.Log.Socks5)
	case "icmp":
		return getLevelByString(configFile.Log.ICMP)
	case "firewall":
		return getLevelByString(configFile.Log.Firewall)
	default:
		// XXX log.Debug here
		if configFile.Main.DefaultLog == "" {
			return slog.LevelInfo
		} else {
			return getLevelByString(configFile.Main.DefaultLog)
		}
	}
}

func ReinitLogger(module string) *ColorLogger {
	loggersMu.Lock()
	delete(loggers, module)
	loggersMu.Unlock()
	return GetLogger(module)
}

func GetLogger(module string) *ColorLogger {
	loggersMu.Lock()
	defer loggersMu.Unlock()
	if loggers == nil {
		loggers = make(map[string]*ColorLogger)
	}
	if logger, exists := loggers[module]; exists {
		return logger
	}
	level := getLenvelByModule(module)
	var out io.Writer
	noColor := false
	if configFile.Log.NoColor {
		noColor = true
	}
	if configFile.Log.File != "" {
		f, err := os.OpenFile(configFile.Log.File, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("Failed to open log file: %v", err)
		}
		out = f
		noColor = true
	} else {
		out = os.Stderr
	}
	logger := slog.New(
		NewColorHandler(
			out,
			ColorHandlerOptions{
				HandlerOptions: slog.HandlerOptions{
					Level: level,
				},
				Module:  module,
				NoColor: noColor,
			},
		),
	)
	newLogger := &ColorLogger{*logger}
	newLogger.Debug("Initializing logger for module", "module", module, "level", level.String())

	loggers[module] = newLogger
	return newLogger
}
