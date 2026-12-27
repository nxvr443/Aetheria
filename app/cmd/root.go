package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	appLogo = `
░█▀█░█▀▀░▀█▀░█░█░█▀▀░█▀▄░▀█▀░█▀█
░█▀█░█▀▀░░█░░█▀█░█▀▀░█▀▄░░█░░█▀█
░▀░▀░▀▀▀░░▀░░▀░▀░▀▀▀░▀░▀░▀▀▀░▀░▀
`
	appDesc = "Aetheria - stealth QUIC transport with intelligent voice & WebRTC morphing"

	appLogLevelEnv           = "AETHERIA_LOG_LEVEL"
	appLogFormatEnv          = "AETHERIA_LOG_FORMAT"
	appDisableUpdateCheckEnv = "AETHERIA_DISABLE_UPDATE_CHECK"
	appACMEDirEnv            = "AETHERIA_ACME_DIR"
)

var (
	// These values will be injected by the build system
	appVersion   = "Unknown"
	appDate      = "Unknown"
	appType      = "Unknown" // aka channel
	appToolchain = "Unknown"
	appCommit    = "Unknown"
	appPlatform  = "Unknown"
	appArch      = "Unknown"
	libVersion   = "Unknown"

	appVersionLong = fmt.Sprintf("Version:\t%s\n"+
		"BuildDate:\t%s\n"+
		"BuildType:\t%s\n"+
		"Toolchain:\t%s\n"+
		"CommitHash:\t%s\n"+
		"Platform:\t%s\n"+
		"Architecture:\t%s\n"+
		"Libraries:\tquic-go=%s",
		appVersion, appDate, appType, appToolchain, appCommit, appPlatform, appArch, libVersion)

	appAboutLong = fmt.Sprintf("%s\n%s\n\n%s", appLogo, appDesc, appVersionLong)
)

var (
	logger       *zap.Logger
	defaultViper *viper.Viper
)

// Flags
var (
	cfgFile            string
	logLevel           string
	logFormat          string
	disableUpdateCheck bool
	webrtcTraceFile    string
	webrtcTraceMax     int
)

var rootCmd = &cobra.Command{
	Use:   "aetheria",
	Short: appDesc,
	Long:  appAboutLong,
	Run:   runRootCmd,
}

var logLevelMap = map[string]zapcore.Level{
	"debug": zapcore.DebugLevel,
	"info":  zapcore.InfoLevel,
	"warn":  zapcore.WarnLevel,
	"error": zapcore.ErrorLevel,
}

var logFormatMap = map[string]zapcore.EncoderConfig{
	"console": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.CapitalColorLevelEncoder,
		EncodeTime:     zapcore.RFC3339TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
	"json": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.EpochMillisTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func runRootCmd(cmd *cobra.Command, args []string) {
	err := defaultViper.ReadInConfig()
	if err == nil {
		configFile := defaultViper.ConfigFileUsed()
		// 1. Auto-detect server mode if 'listen' is configured
		if defaultViper.IsSet("listen") {
			logger.Info("auto-detected server configuration", zap.String("config", configFile))
			runServer(defaultViper)
			return
		}
		// 2. Auto-detect client mode if 'server' is configured
		if defaultViper.IsSet("server") {
			logger.Info("auto-detected client configuration", zap.String("config", configFile))
			runClient(defaultViper)
			return
		}
		// 3. Fallback heuristic: in server config, auth is a map/object (e.g. auth: {type: password})
		if authVal := defaultViper.Get("auth"); authVal != nil {
			if _, isMap := authVal.(map[string]interface{}); isMap {
				logger.Info("auto-detected server configuration (auth object)", zap.String("config", configFile))
				runServer(defaultViper)
				return
			}
		}
		// Default to client mode if config is present but ambiguous
		runClient(defaultViper)
		return
	}

	// If user explicitly passed -c, report the read failure
	if cfgFile != "" {
		logger.Fatal("failed to read config file", zap.String("config", cfgFile), zap.Error(err))
		return
	}

	// No config file found and no subcommand passed: print friendly banner and quick usage
	fmt.Print(appAboutLong)
	fmt.Println("\nNo configuration file found in current directory, ~/.aetheria, or /etc/aetheria.")
	fmt.Println("\nAvailable commands:")
	fmt.Println("  aetheria server -c <config.yaml>   Run Aetheria in Server mode")
	fmt.Println("  aetheria client -c <config.yaml>   Run Aetheria in Client mode")
	fmt.Println("  aetheria status                    Check server and service status")
	fmt.Println("  aetheria quick-setup               Interactive setup wizard")
	fmt.Println("  aetheria --help                    Show full help & all subcommands")
	fmt.Println()
}

func init() {
	initFlags()
	cobra.MousetrapHelpText = "" // Disable the mousetrap so Windows users can run the exe directly by double-clicking
	cobra.OnInitialize(initConfig)
	cobra.OnInitialize(initLogger) // initLogger must come after initConfig as it depends on config
}

func initFlags() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file")
	rootCmd.PersistentFlags().StringVarP(&logLevel, "log-level", "l", envOrDefaultString(appLogLevelEnv, "HYSTERIA_LOG_LEVEL", "info"), "log level")
	rootCmd.PersistentFlags().StringVarP(&logFormat, "log-format", "f", envOrDefaultString(appLogFormatEnv, "HYSTERIA_LOG_FORMAT", "console"), "log format")
	rootCmd.PersistentFlags().BoolVar(&disableUpdateCheck, "disable-update-check", envOrDefaultBool(appDisableUpdateCheckEnv, "HYSTERIA_DISABLE_UPDATE_CHECK", false), "disable update check (not recommended)")
	rootCmd.PersistentFlags().StringVar(&webrtcTraceFile, "webrtc-trace", "", "write real WebRTC wire packet dissection trace to file")
	rootCmd.PersistentFlags().IntVar(&webrtcTraceMax, "webrtc-trace-max", 0, "maximum packets recorded in live WebRTC wire trace")
}

func initConfig() {
	defaultViper = viper.New()
	if cfgFile != "" {
		defaultViper.SetConfigFile(cfgFile)
	} else {
		defaultViper.SetConfigName("config")
		defaultViper.SetConfigType("yaml")
		viper.SupportedExts = append([]string{"yaml", "yml"}, viper.SupportedExts...)
		defaultViper.AddConfigPath(".")
		defaultViper.AddConfigPath("$HOME/.aetheria")
		defaultViper.AddConfigPath("/etc/aetheria/")
		defaultViper.AddConfigPath("$HOME/.hysteria")
		defaultViper.AddConfigPath("/etc/hysteria/")
	}
}

func initLogger() {
	level, ok := logLevelMap[strings.ToLower(logLevel)]
	if !ok {
		fmt.Printf("unsupported log level: %s\n", logLevel)
		os.Exit(1)
	}
	enc, ok := logFormatMap[strings.ToLower(logFormat)]
	if !ok {
		fmt.Printf("unsupported log format: %s\n", logFormat)
		os.Exit(1)
	}
	c := zap.Config{
		Level:             zap.NewAtomicLevelAt(level),
		DisableCaller:     true,
		DisableStacktrace: true,
		Encoding:          strings.ToLower(logFormat),
		EncoderConfig:     enc,
		OutputPaths:       []string{"stderr"},
		ErrorOutputPaths:  []string{"stderr"},
	}
	var err error
	logger, err = c.Build()
	if err != nil {
		fmt.Printf("failed to initialize logger: %s\n", err)
		os.Exit(1)
	}
}

func envOrDefaultString(key string, args ...string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	if len(args) == 0 {
		return ""
	}
	if len(args) == 1 {
		return args[0] // def
	}
	// args[0] is legacyKey, args[1] is def
	if args[0] != "" {
		if v := os.Getenv(args[0]); v != "" {
			return v
		}
	}
	return args[1]
}

func envOrDefaultBool(key string, args ...interface{}) bool {
	if v := os.Getenv(key); v != "" {
		b, _ := strconv.ParseBool(v)
		return b
	}
	if len(args) == 0 {
		return false
	}
	if len(args) == 1 {
		if b, ok := args[0].(bool); ok {
			return b
		}
	}
	if len(args) >= 2 {
		if legacyKey, ok := args[0].(string); ok && legacyKey != "" {
			if v := os.Getenv(legacyKey); v != "" {
				b, _ := strconv.ParseBool(v)
				return b
			}
		}
		if b, ok := args[1].(bool); ok {
			return b
		}
	}
	return false
}
